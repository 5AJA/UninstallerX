"""The only boundary between UninstallerX and Windows.

The removal pipeline reads and changes the machine exclusively through a `Host`. The release build plugs in a
Windows implementation; evaluation plugs in `memhost.MemoryHost`, built from a fixture's initial state. Both run the
same pipeline code, so evaluation measures the shipped decision logic.

Paths are Windows paths (`C:\\Users\\...`) on every platform. Comparison uses `path_key`, which is case-insensitive
like NTFS and ignores trailing separators.
"""
from __future__ import annotations

import re
import hashlib
import io
import stat as stat_mod
import struct
import time
import zipfile
from collections.abc import Callable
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


def windows_argv(command: str) -> tuple[str, ...]:
    if not command or "\x00" in command:
        raise ValueError("invalid uninstall command")
    import os
    if os.name != "nt":
        # MemoryHost only. No native process can be launched on this platform.
        import shlex
        return tuple(arg.strip('"') for arg in shlex.split(command, posix=False))
    import ctypes
    from ctypes import wintypes
    argc = ctypes.c_int()
    parser = ctypes.windll.shell32.CommandLineToArgvW
    parser.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    parser.restype = ctypes.POINTER(wintypes.LPWSTR)
    argv = parser(command, ctypes.byref(argc))
    if not argv:
        raise ValueError("could not parse uninstall command")
    try:
        return tuple(argv[i] for i in range(argc.value))
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(argv, wintypes.HLOCAL))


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
    state: Literal["completed", "primary_removed", "timed_out", "cancelled", "monitor_failed"] = "completed"
    started: bool = True
    total_processes: int = 0
    active_processes: int = 0


@dataclass(frozen=True)
class MoveRecord:
    original: str
    recovery_id: str


@dataclass(frozen=True)
class PathSnapshot:
    """Identity and content of one file, or a complete bounded directory tree.

    A shallow directory has no digest and is not sufficient for permanent deletion. `ctime_ns` records the stable
    creation time on Windows (st_birthtime_ns), since Windows st_ctime_ns can change just after a new file is closed.
    """
    path: str
    kind: FileKind
    size: int
    identity: tuple[int, int]
    mtime_ns: int
    ctime_ns: int
    digest: str | None
    deep: bool = False
    entry_count: int = 1
    target: str | None = None


class ProgramChanged(OSError):
    """The approved executable could not be re-established at launch."""


@dataclass(frozen=True)
class ApprovedProgram:
    command: str
    argv: tuple[str, ...]
    snapshot: PathSnapshot

    def verify(self, host: Host) -> None:
        try:
            current = host.path_snapshot(self.argv[0])
        except (OSError, ValueError) as exc:
            raise ProgramChanged("cannot recheck approved program") from exc
        if current != self.snapshot:
            raise ProgramChanged("approved program changed")


@dataclass(frozen=True)
class FileStamp:
    """Cheap file identity observed without reading or hashing its contents."""
    path: str
    size: int
    identity: tuple[int, int]
    mtime_ns: int
    ctime_ns: int


@dataclass(frozen=True)
class FileExcerpt:
    path: str
    offset: int
    bytes_read: int
    encoding: str
    text: str
    chunk_sha256: str


@dataclass(frozen=True)
class ContentHit:
    offset: int
    encoding: str
    term: str
    snippet: str


@dataclass(frozen=True)
class ZipEntry:
    name: str
    size: int
    compressed_size: int
    crc32: int
    is_dir: bool


@dataclass(frozen=True)
class ZipManifest:
    path: str
    entries: tuple[ZipEntry, ...]
    total_size: int
    archive_sha256: str
    snapshot: PathSnapshot | None = None


@dataclass(frozen=True)
class ZipMetadata:
    """Bounded ZIP central-directory facts, without an archive content hash."""
    path: str
    size: int
    entries: tuple[ZipEntry, ...]
    total_size: int


@dataclass(frozen=True)
class IsoMetadata:
    """Bounded, untrusted ISO9660 directory facts; never proof of ownership."""
    path: str
    size: int
    volume_id: str
    application_id: str
    root_names: tuple[str, ...]


@dataclass(frozen=True)
class MsiMetadata:
    """Untrusted identity fields read from an MSI database without installing it."""
    path: str
    size: int
    product_name: str
    manufacturer: str
    product_code: str


@dataclass(frozen=True)
class RegistryValue:
    name: str
    kind: int  # the raw Windows REG_* type, never an expanded REG_EXPAND_SZ
    data: object
    digest: str


@dataclass(frozen=True)
class RegistrySnapshot:
    key: str
    view: str  # "32" or "64"
    values: tuple[RegistryValue, ...]
    subkeys: tuple[str, ...]
    digest: str
    deep: bool = False
    entry_count: int = 1


def registry_value(name: str, kind: int, data: object) -> RegistryValue:
    """Fingerprint a typed, unexpanded registry value without changing its data."""
    if not isinstance(data, (str, int, bytes, list, tuple, type(None))):
        raise ValueError("unsupported registry value representation")
    raw = repr((kind, data)).encode("utf-8", "surrogatepass")
    return RegistryValue(name, kind, data, hashlib.sha256(raw).hexdigest())


def decode_excerpt(data: bytes) -> tuple[str, str]:
    """Decode a bounded observation; preserve identifying UTF-16 and ASCII strings in binaries."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif len(data) >= 8 and data[1::2].count(0) > len(data[1::2]) * 0.45:
        encoding = "utf-16-le"
    elif len(data) >= 8 and data[::2].count(0) > len(data[::2]) * 0.45:
        encoding = "utf-16-be"
    else:
        encoding = "utf-8"
    text = data.decode(encoding, errors="replace")
    # A binary excerpt can contain useful printable strings with NUL and control bytes between them.
    if encoding == "utf-8" and sum(c.isprintable() or c.isspace() for c in text) < len(text) * 0.7:
        strings = re.findall(rb"[\x20-\x7e]{4,}", data)
        return "ascii-strings", " | ".join(s.decode("ascii") for s in strings[:32])
    return encoding, text


def content_hits(data: bytes, terms: list[str], *, max_hits: int = 12) -> list[ContentHit]:
    if not 1 <= max_hits <= 100 or len(terms) > 32:
        raise ValueError("content search exceeds a bound")
    hits: list[ContentHit] = []
    for term in terms:
        if not isinstance(term, str) or not 2 <= len(term) <= 100:
            raise ValueError("content search term must be 2 to 100 characters")
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            needle = term.encode(encoding)
            if not needle:
                continue
            # ASCII casing is common in file paths and product strings; non-ASCII stays exact.
            folded = data.lower() if term.isascii() else data
            match = needle.lower() if term.isascii() else needle
            start = 0
            while len(hits) < max_hits:
                offset = folded.find(match, start)
                if offset < 0:
                    break
                if encoding.startswith("utf-16") and offset % 2:
                    start = offset + 1
                    continue
                left, right = max(0, offset - 64), min(len(data), offset + len(needle) + 64)
                excerpt = data[left:right]
                _, snippet = decode_excerpt(excerpt)
                hits.append(ContentHit(offset, encoding, term, snippet[:256]))
                start = offset + len(needle)
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break
    return sorted(hits, key=lambda hit: hit.offset)


_ZIP_END = struct.Struct("<4s4H2IH")
MAX_ZIP_ENTRIES = 4096
MAX_ZIP_CENTRAL_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_ZIP_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ZIP_METADATA_IMAGE_BYTES = 4 * 1024 * 1024 * 1024
MAX_ZIP_METADATA_SECONDS = 5.0
# Portable applications can contain one large executable even when the compressed
# distribution archive is small. Hash one member at a time with a separate bound.
MAX_ZIP_MEMBER_BYTES = 512 * 1024 * 1024
MAX_ZIP_HASH_BYTES = 512 * 1024 * 1024
MAX_ZIP_HASH_SECONDS = 30.0

ISO_SECTOR_SIZE = 2048
ISO_DESCRIPTOR_START = 16
ISO_MAX_DESCRIPTORS = 8
ISO_MAX_IMAGE_BYTES = 4 * 1024 * 1024 * 1024
MSI_MAX_IMAGE_BYTES = 2 * 1024 * 1024 * 1024
MSI_CFB_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def iso_primary_descriptor(sectors: bytes) -> tuple[str, str, int, int] | None:
    """Return the ISO9660 volume/app IDs and root extent from at most eight descriptors.

    This is a small metadata parse, not archive extraction. All values come from
    the image and must be treated as claims when assessing app ownership.
    """
    if len(sectors) > ISO_MAX_DESCRIPTORS * ISO_SECTOR_SIZE:
        return None
    for offset in range(0, len(sectors) - ISO_SECTOR_SIZE + 1, ISO_SECTOR_SIZE):
        block = sectors[offset:offset + ISO_SECTOR_SIZE]
        if block[1:6] != b"CD001" or block[6] != 1:
            return None
        if block[0] == 255:
            break
        if block[0] != 1:
            continue
        root = block[156:190]
        if len(root) != 34 or root[0] < 34 or not (root[25] & 2):
            return None
        extent = int.from_bytes(root[2:6], "little")
        root_size = int.from_bytes(root[10:14], "little")
        if not extent or not root_size:
            return None
        try:
            volume = block[40:72].decode("ascii").strip(" \x00")
            application = block[574:702].decode("ascii").strip(" \x00")
        except UnicodeDecodeError:
            return None
        if any(ord(char) < 32 or ord(char) == 127 for char in volume + application):
            return None
        return volume, application, extent, root_size
    return None


def iso_root_names(sector: bytes) -> tuple[str, ...]:
    """Read up to 64 names from one ISO9660 root-directory sector."""
    if len(sector) > ISO_SECTOR_SIZE:
        return ()
    names: list[str] = []
    pos = 0
    while pos < len(sector) and len(names) < 64:
        length = sector[pos]
        if length == 0:
            break
        if length < 34 or pos + length > len(sector):
            return ()
        record = sector[pos:pos + length]
        name_size = record[32]
        if 33 + name_size > length:
            return ()
        raw = record[33:33 + name_size]
        if raw not in (b"\x00", b"\x01"):
            try:
                name = raw.decode("ascii").split(";", 1)[0].strip(" \x00")
            except UnicodeDecodeError:
                return ()
            if any(ord(char) < 32 or ord(char) == 127 for char in name):
                return ()
            if name:
                names.append(name[:128])
        pos += length
    return tuple(names)


def inspect_zip_stream(stream: io.BufferedIOBase, path: str, size: int, digest: str, *,
                       max_archive_bytes: int = MAX_ZIP_ARCHIVE_BYTES,
                       deadline: float | None = None) -> ZipManifest | None:
    """Read validated ZIP metadata only. Never expand or extract members."""
    if size > max_archive_bytes or size < _ZIP_END.size or (deadline is not None and time.monotonic() >= deadline):
        return None
    stream.seek(max(0, size - 65535 - _ZIP_END.size - 20))
    tail = stream.read(65535 + _ZIP_END.size + 20)
    if deadline is not None and time.monotonic() >= deadline:
        return None
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or pos + _ZIP_END.size > len(tail) or (pos >= 20 and tail[pos - 20:pos - 16] == b"PK\x06\x07"):
        return None
    _, disk, start_disk, disk_count, count, central_bytes, _, comment_bytes = _ZIP_END.unpack_from(tail, pos)
    if (disk != 0 or start_disk != 0 or disk_count != count or not 0 < count <= MAX_ZIP_ENTRIES
            or central_bytes > MAX_ZIP_CENTRAL_BYTES or pos + _ZIP_END.size + comment_bytes != len(tail)):
        return None
    entries: list[ZipEntry] = []
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(stream) as archive:
            infos = archive.infolist()
            if deadline is not None and time.monotonic() >= deadline:
                return None
            if len(infos) != count:
                return None
            for info in infos:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                name = info.filename
                parts = name.removesuffix("/").split("/")
                if (not parts or any(not p or p in {".", ".."} or p.rstrip(". ") != p
                                     or re.search(r'[<>:"\\|?*\x00-\x1f]', p) for p in parts)
                        or "\x00" in info.orig_filename or info.flag_bits & 1
                        or info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                        or stat_mod.S_ISLNK(info.external_attr >> 16)):
                    return None
                key = name.rstrip("/").casefold()
                if key in seen:
                    return None
                seen.add(key)
                total += info.file_size
                if total > MAX_ZIP_TOTAL_BYTES:
                    return None
                entries.append(ZipEntry(name, info.file_size, info.compress_size, info.CRC, info.is_dir()))
    except (OSError, ValueError, EOFError, zipfile.BadZipFile):
        return None
    return ZipManifest(path, tuple(entries), total, digest)


def shortcut_target_bytes(data: bytes) -> str | None:
    """Parse one unambiguous local Shell Link target, without shell resolution or execution.

    A Shell Link can carry several competing target sources. Only a plain local LinkInfo with agreeing ANSI and
    Unicode paths is accepted for ownership decisions. IDLists, relative paths and extra data are refused.
    """
    if (len(data) < 0x4c or int.from_bytes(data[:4], "little") != 0x4c
            or data[4:20] != bytes.fromhex("0114020000000000c000000000000046")):
        return None
    flags = int.from_bytes(data[20:24], "little")
    allowed_flags = 0x2 | 0x4 | 0x10 | 0x20 | 0x40 | 0x80
    if not flags & 0x2 or flags & ~allowed_flags:
        return None
    pos = 0x4c
    if pos + 0x1c > len(data):
        return None
    size = int.from_bytes(data[pos:pos + 4], "little")
    header = int.from_bytes(data[pos + 4:pos + 8], "little")
    if size < 0x1c or header < 0x1c or header > size or pos + size > len(data):
        return None
    info = data[pos:pos + size]
    info_flags = int.from_bytes(info[8:12], "little")
    if info_flags != 1:  # no network source may compete with the local target
        return None

    def ansi(offset: int) -> str | None:
        if not header <= offset < size:
            return None
        end = info.find(b"\x00", offset)
        if end < 0:
            return None
        try:
            return info[offset:end].decode("mbcs" if hasattr(__import__("sys"), "getwindowsversion") else "cp1252")
        except UnicodeError:
            return None

    def unicode(offset: int) -> str | None:
        if not header <= offset < size or offset % 2:
            return None
        for end in range(offset, size - 1, 2):
            if info[end:end + 2] == b"\x00\x00":
                try:
                    return info[offset:end].decode("utf-16-le")
                except UnicodeError:
                    return None
        return None

    base_a = ansi(int.from_bytes(info[0x10:0x14], "little"))
    suffix_a = ansi(int.from_bytes(info[0x18:0x1c], "little"))
    if base_a is None or suffix_a is None:
        return None
    candidates = [base_a + suffix_a]
    if header >= 0x24:
        base_offset = int.from_bytes(info[0x1c:0x20], "little")
        suffix_offset = int.from_bytes(info[0x20:0x24], "little")
        if bool(base_offset) != bool(suffix_offset):
            return None
        if base_offset:
            base_u, suffix_u = unicode(base_offset), unicode(suffix_offset)
            if base_u is None or suffix_u is None:
                return None
            candidates.append(base_u + suffix_u)

    pos += size
    # Skip non-target StringData to locate ExtraData. RelativePath was rejected in allowed_flags.
    for bit in (0x4, 0x10, 0x20, 0x40):
        if flags & bit:
            if pos + 2 > len(data):
                return None
            count = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2 + count * (2 if flags & 0x80 else 1)
            if pos > len(data):
                return None
    if len(data) - pos > 16 or any(data[pos:]):
        return None
    try:
        parsed = [norm_path(candidate) for candidate in candidates]
        if any(alias_problem(candidate) for candidate in parsed) or len({path_key(candidate) for candidate in parsed}) != 1:
            return None
        return parsed[-1]
    except ValueError:
        return None


def shortcut_target_claims_bytes(data: bytes) -> tuple[str | None, str | None, bool] | None:
    """Read the local LinkInfo and relative target claims for comparison with Windows Shell COM.

    This does not itself establish ownership: the IDList path and GetPath result must also agree. Only known
    non-target extra blocks commonly written by Windows are tolerated.
    """
    if (len(data) < 0x4c or int.from_bytes(data[:4], "little") != 0x4c
            or data[4:20] != bytes.fromhex("0114020000000000c000000000000046")):
        return None
    flags = int.from_bytes(data[20:24], "little")
    allowed = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80
    if flags & ~allowed or not flags & 0x3:
        return None
    pos = 0x4c
    if flags & 1:
        if pos + 2 > len(data):
            return None
        pos += 2 + int.from_bytes(data[pos:pos + 2], "little")
        if pos > len(data):
            return None
    local = None
    if flags & 2:
        if pos + 4 > len(data):
            return None
        size = int.from_bytes(data[pos:pos + 4], "little")
        if size < 0x1c or pos + size > len(data):
            return None
        synthetic = bytearray(data[:0x4c])
        synthetic[20:24] = (2).to_bytes(4, "little")
        synthetic.extend(data[pos:pos + size])
        local = shortcut_target_bytes(bytes(synthetic))
        if local is None:
            return None
        pos += size
    relative = None
    for bit in (0x4, 0x8, 0x10, 0x20, 0x40):
        if flags & bit:
            if pos + 2 > len(data):
                return None
            count = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
            width = 2 if flags & 0x80 else 1
            if pos + count * width > len(data):
                return None
            if bit == 0x8:
                try:
                    relative = data[pos:pos + count * width].decode(
                        "utf-16-le" if flags & 0x80 else
                        "mbcs" if hasattr(__import__("sys"), "getwindowsversion") else "cp1252")
                except UnicodeError:
                    return None
            pos += count * width
    allowed_extra = {0xA0000003, 0xA0000005, 0xA0000009, 0xA000000B}
    while pos + 4 <= len(data):
        size = int.from_bytes(data[pos:pos + 4], "little")
        if size == 0:
            return (local, relative, bool(flags & 1)) if not any(data[pos + 4:]) else None
        if size < 8 or pos + size > len(data):
            return None
        signature = int.from_bytes(data[pos + 4:pos + 8], "little")
        if signature not in allowed_extra:
            return None
        pos += size
    return (local, relative, bool(flags & 1)) if pos == len(data) else None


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
    def path_snapshot(self, path: str, *, deep: bool = False) -> PathSnapshot | None: ...
    def file_stamp(self, path: str) -> FileStamp | None: ...
    def read_file_excerpt(self, path: str, *, offset: int = 0, limit: int = 4096,
                          expected: PathSnapshot | FileStamp | None = None) -> FileExcerpt: ...
    def search_file_content(self, path: str, terms: list[str], *, max_bytes: int = 2_097_152,
                            max_hits: int = 12) -> list[ContentHit]: ...
    def shortcut_target(self, path: str) -> str | None: ...
    def inspect_zip(self, path: str) -> ZipManifest | None: ...
    def inspect_zip_metadata(self, path: str) -> ZipMetadata | None: ...
    def inspect_iso(self, path: str) -> IsoMetadata | None: ...
    def inspect_msi(self, path: str) -> MsiMetadata | None: ...
    def read_zip_member_excerpt(self, path: str, member_name: str, *, limit: int = 2048,
                                expected: ZipManifest | None = None) -> FileExcerpt | None: ...
    def zip_member_sha256(self, path: str, member_name: str, *,
                          expected: ZipManifest | None = None) -> str | None: ...
    def registry_values_typed(self, key: str, *, view: str = "64") -> dict[str, RegistryValue] | None: ...
    def registry_subkeys_view(self, key: str, *, view: str = "64") -> list[str]: ...
    def registry_link_view(self, key: str, *, view: str = "64") -> bool: ...
    def registry_snapshot(self, key: str, *, view: str = "64", deep: bool = False) -> RegistrySnapshot | None: ...

    # --- changes (executor only, after the gate and approval) ---
    def move_to_recovery(self, path: str, job_id: str) -> MoveRecord: ...
    def delete_registry_value(self, key: str, name: str, job_id: str) -> MoveRecord: ...
    def run_approved_uninstaller(self, program: ApprovedProgram, timeout_s: int, *,
                                 on_event: Callable[..., None] | None = None,
                                 target_removed: Callable[[], bool] | None = None) -> UninstallerResult: ...
    def run_uninstaller(self, command: str, timeout_s: int, *,
                        on_event: Callable[..., None] | None = None,
                        target_removed: Callable[[], bool] | None = None) -> UninstallerResult: ...
    def restore(self, record: MoveRecord) -> None: ...
    def delete_path_permanent(self, path: str, expected: PathSnapshot) -> None: ...
    def delete_registry_value_permanent(self, key: str, name: str, *, view: str = "64",
                                        expected: RegistryValue) -> None: ...
    def delete_registry_key_permanent(self, key: str, *, view: str = "64",
                                      expected: RegistrySnapshot) -> None: ...
