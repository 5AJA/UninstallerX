"""The only boundary between UninstallerX and Windows.

The removal pipeline reads and changes the machine exclusively through a `Host`. The release build plugs in a
Windows implementation; evaluation plugs in `memhost.MemoryHost`, built from a fixture's initial state. Both run the
same pipeline code, so evaluation measures the shipped decision logic.

Paths are Windows paths (`C:\\Users\\...`) on every platform. Comparison uses `path_key`, which is case-insensitive
like NTFS and ignores trailing separators.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PureWindowsPath
from typing import Literal, Protocol

FileKind = Literal["file", "dir", "junction"]

_DOS_DEVICES = {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
                *(f"com{i}" for i in "123456789\u00b9\u00b2\u00b3"), *(f"lpt{i}" for i in "123456789\u00b9\u00b2\u00b3")}
_SHORT_NAME = re.compile(r"~\d")
_EXE = re.compile(r"\.exe", re.IGNORECASE | re.ASCII)
# `MsiExec.exe /X{product code}`: the only uninstall command that names a program outside the install folder.
MSI_COMMAND = re.compile(r"(?i)^\s*\"?(?P<dir>[a-z]:\\[^\"]*\\)?msiexec(?:\.exe)?\"?\s+/(?P<mode>[xi])\s*"
                         r"(?P<code>\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\})\s*$")


def norm_path(path: str) -> str:
    """Absolute Windows path with backslashes, no trailing separator except on a drive root (`E:\\`).

    Only drive-letter paths are accepted. UNC paths (`\\\\server\\share`, which include the `C$` admin shares) and
    device paths (`\\\\?\\C:\\...`, `\\\\.\\C:\\...`) name the same files under another spelling, so every lexical
    check in the gate would miss them."""
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty string")
    p = PureWindowsPath(path.replace("/", "\\"))
    if not p.drive or not p.root:
        raise ValueError(f"not an absolute Windows path: {path!r}")
    if len(p.drive) != 2 or p.drive[1] != ":" or not ("a" <= p.drive[0].lower() <= "z"):
        raise ValueError(f"not a drive-letter path: {path!r}")
    if ".." in p.parts:
        raise ValueError(f"parent references are not allowed: {path!r}")
    return str(p)


def alias_problem(path: str) -> str | None:
    """Why this path may name a different file than its text suggests, or None.

    Windows drops trailing dots and spaces from the last name of a path and a single trailing dot from the names
    before it, treats `name:stream` as a stream of `name` (and `dir::$INDEX_ALLOCATION` as `dir` itself), and maps
    device names such as `NUL` to devices. A path using any of these passes a text comparison against a protected
    folder while the system opens the protected folder. Every name is checked the same way, which is stricter than
    Windows needs."""
    for part in PureWindowsPath(norm_path(path)).parts[1:]:
        if part != part.rstrip(". "):
            return f"a name ends with a dot or a space: {part!r}"
        if any(ch in part for ch in '<>:"|?*'):
            return f"a name holds a character Windows reserves: {part!r}"
        if part.split(".", 1)[0].strip().casefold() in _DOS_DEVICES:
            return f"a name is a Windows device name: {part!r}"
    return None


def looks_short(path: str) -> bool:
    """True when a component has the 8.3 short-name shape (`PROGRA~1`). Such a path needs `Host.canonical_path`."""
    return any(_SHORT_NAME.search(part) for part in PureWindowsPath(norm_path(path)).parts[1:])


def split_command(command: str) -> tuple[str | None, str]:
    """(executable, arguments) of a Windows command line; executable is None when it cannot be located.

    The gate, the Windows host and the evaluation host all use this one function. If the check and the launch
    parsed a command differently, an unquoted `C:\\Apps\\Demo App\\uninstall.exe` could be checked as that file and
    started as `C:\\Apps\\Demo`."""
    text = command.strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return (text[1:end], text[end + 1:]) if end > 0 else (None, "")
    # Searched in the text itself: an index found in a case-folded copy is wrong when folding changes the length
    # (`Straße` folds to `strasse`).
    m = _EXE.search(text)
    return (text[:m.end()], text[m.end():]) if m else (None, "")


def path_key(path: str) -> str:
    """Comparison key of a path. Each character is lower-cased on its own, as NTFS compares names one character at
    a time. `str.casefold` would also equate `Straße` with `Strasse`, which are two different folders on disk."""
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in norm_path(path))


def parent(path: str) -> str:
    return str(PureWindowsPath(norm_path(path)).parent)


def name_of(path: str) -> str:
    return PureWindowsPath(norm_path(path)).name


def is_within(path: str, root: str) -> bool:
    """True when `path` equals `root` or lies below it (lexically, without resolving links)."""
    a, b = path_key(path), path_key(root)
    return a == b or a.startswith(b if b.endswith("\\") else b + "\\")


def reg_key(key: str) -> str:
    """Registry key with a canonical hive prefix, e.g. `HKCU\\Software\\Arbor`."""
    if not isinstance(key, str) or not key.strip("\\"):
        raise ValueError("registry key must be a non-empty string")
    # Only `\` separates keys. `/` is an ordinary character in a key name (`application/pdf`); treating it as a
    # separator would let a key NAMED `Windows/CurrentVersion/Run` be opened as the key at that path.
    parts = [p for p in key.split("\\") if p]
    hive = {"HKEY_CURRENT_USER": "HKCU", "HKEY_LOCAL_MACHINE": "HKLM"}.get(parts[0].upper(), parts[0].upper())
    if hive not in {"HKCU", "HKLM"}:
        raise ValueError(f"unsupported hive in {key!r}")
    return "\\".join([hive, *parts[1:]])


@dataclass(frozen=True)
class FileInfo:
    path: str
    kind: FileKind
    size: int = 0
    link_target: str | None = None  # set only for junctions


@dataclass(frozen=True)
class PeInfo:
    """Version-resource and Authenticode facts of an executable. Every value is app-controlled except `signed_by`,
    which Windows derives from a valid signature (None when unsigned or invalid)."""
    product_name: str | None = None
    company: str | None = None
    signed_by: str | None = None
    original_name: str | None = None   # OriginalFilename; survives a rename of the file


@dataclass(frozen=True)
class UninstallRecord:
    hive: str          # "HKCU" or "HKLM"
    key_name: str      # subkey under ...\CurrentVersion\Uninstall
    values: dict = field(default_factory=dict)  # DisplayName, Publisher, UninstallString, InstallLocation, ...

    @property
    def display_name(self) -> str:
        value = self.values.get("DisplayName")
        return value if isinstance(value, str) else ""


@dataclass(frozen=True)
class Package:
    """An MSIX/AppX package. UninstallerX v2 does not remove packages; they appear as candidates to rule out."""
    identity: str
    display_name: str
    protected: bool = True


@dataclass(frozen=True)
class UninstallerResult:
    exit_code: int | None
    state: Literal["completed", "timed_out", "cancelled", "monitor_failed"] = "completed"


@dataclass(frozen=True)
class MoveRecord:
    original: str
    recovery_id: str


class Host(Protocol):
    # --- reads (available to model-facing tools) ---
    def known_folders(self) -> dict[str, str]: ...
    def drives(self) -> list[str]: ...
    def uninstall_records(self) -> list[UninstallRecord]: ...
    def packages(self) -> list[Package]: ...
    def registry_values(self, key: str) -> dict[str, object] | None: ...
    def registry_subkeys(self, key: str) -> list[str]: ...
    def registry_link(self, key: str) -> bool: ...   # the key, or a key above it, is a link to another key
    def stat(self, path: str) -> FileInfo | None: ...
    def list_dir(self, path: str) -> list[FileInfo]: ...
    def read_text(self, path: str, limit: int = 4096) -> str: ...
    def sha256(self, path: str) -> str: ...
    def pe_info(self, path: str, signature: bool = False) -> PeInfo | None: ...  # signature=True may be slow
    def canonical_path(self, path: str) -> str | None: ...   # the system's own spelling (long names); None if absent
    def msi_product_name(self, product_code: str) -> str | None: ...  # as Windows Installer reports it

    # --- changes (executor only, after the gate and approval) ---
    def move_to_recovery(self, path: str, job_id: str) -> MoveRecord: ...
    def delete_registry_value(self, key: str, name: str, job_id: str) -> MoveRecord: ...
    def run_uninstaller(self, command: str, timeout_s: int) -> UninstallerResult: ...
    def restore(self, record: MoveRecord) -> None: ...
