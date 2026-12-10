"""Host implementation for a real Windows PC (release build). Windows only.

Behaviour the pipeline relies on, and how this module provides it:
- `stat` does not follow the final junction (`os.lstat`), so the gate can see reparse points.
- `move_to_recovery` renames inside the same folder tree (`<parent>\\.uninstallerx-recovery\\<job>\\...`), so a junction
  is moved as a link and never followed. Nothing is deleted.
- Every change is journaled under `<app>\\.local\\recovery\\<job>.json` before it happens, for `restore`.
- `restore` does not trust that journal. An entry is carried out only if it has the shape of something this program
  writes: a move back out of `<parent>\\.uninstallerx-recovery\\<job>\\`, or a value under `HKCU\\Software`.
- This program runs with administrator rights. Helper programs are started from the system folder the Windows API
  reports, never from a path taken from the environment, and with an environment cleared of code-loading variables.

Status: written 2026-11-29 without a Windows test run. Hardened 2026-12-07, also without one. Verify in a VM.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import os
import re
import stat as stat_mod
import subprocess
import threading
import time
import uuid
import winreg
from collections.abc import Callable
from ctypes import wintypes
from pathlib import Path

from .hostapi import (MSI_COMMAND, FileInfo, MoveRecord, Package, PeInfo, UninstallRecord, UninstallerResult,
                      alias_problem, is_within, looks_short, norm_path, parent, reg_key, split_command)
from .names import reserved_entry
from .win_process import run_vendor

UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
HIVES = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
RECOVERY_DIR = ".uninstallerx-recovery"
MAX_RECORDS = 5000   # installation records read; HKLM first, so records written without admin rights cannot crowd it out
_JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")   # a job id becomes a file name and a folder name
# `.uninstallerx-recovery`, or with a number when something that is not a plain folder already has that name.
_RECOVERY_NAME = re.compile(re.escape(RECOVERY_DIR) + r"(-[1-9])?$")
# Reparse tags that redirect a path. Other reparse points (OneDrive cloud files, dedup, app execution aliases) keep
# their file or folder kind.
_REDIRECTING_TAGS = {0xA0000003, 0xA000000C}  # IO_REPARSE_TAG_MOUNT_POINT (junction), IO_REPARSE_TAG_SYMLINK
_NAME_SURROGATE = 0x20000000   # tag bit Windows sets on every reparse point that stands for another named file
# Variables that make PowerShell or the .NET runtime load code or settings from places a standard user can write.
_INHERITED_UNSAFE = ("COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "__COMPAT_LAYER")   # removed from this process
_UNSAFE_ENVIRONMENT = _INHERITED_UNSAFE + ("PSMODULEPATH", "PSEXECUTIONPOLICYPREFERENCE", "__PSLOCKDOWNPOLICY")
_REG_OPTION_OPEN_LINK = getattr(winreg, "REG_OPTION_OPEN_LINK", 0x8)   # open a link key itself, not its target
_REG_LINK = getattr(winreg, "REG_LINK", 6)
_KNOWN = {  # KNOWNFOLDERID values
    "USERPROFILE": "{5E6C858F-0E22-4760-9AFE-EA3317B67173}",
    "DESKTOP": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "DOWNLOADS": "{374DE290-123F-4565-9164-39C4925E467B}",
    "DOCUMENTS": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "APPDATA": "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}",
    "LOCALAPPDATA": "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}",
    "PROGRAMS": "{5CD7AEE2-2219-4A67-B85D-6C9CE15660CB}",
    "PROGRAMFILES": "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
    "PROGRAMFILESX86": "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
    "PROGRAMDATA": "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}",
    "WINDOWS": "{F38BF404-1D43-42F2-9305-67DE0B28FC23}",
    "SYSTEM32": "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}",
}


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", wintypes.BYTE * 8)]


def _guid(text: str) -> _GUID:
    g = _GUID()
    ctypes.oledll.ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(g))
    return g


def _known_folder(fid: str) -> str | None:
    path = ctypes.c_wchar_p()
    shell = ctypes.windll.shell32
    shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_GUID), wintypes.DWORD, wintypes.HANDLE,
                                           ctypes.POINTER(ctypes.c_wchar_p)]
    if shell.SHGetKnownFolderPath(ctypes.byref(_guid(fid)), 0, None, ctypes.byref(path)) != 0:
        return None
    try:
        return path.value
    finally:
        ctypes.windll.ole32.CoTaskMemFree(path)


def _version_strings(path: str) -> tuple[str | None, str | None, str | None]:
    """(ProductName, CompanyName, OriginalFilename) from the version resource."""
    ver = ctypes.windll.version
    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return None, None, None
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return None, None, None
    ptr, length = ctypes.c_void_p(), wintypes.UINT()
    if not ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)) or not length.value:
        return None, None, None
    lang, codepage = ctypes.cast(ptr, ctypes.POINTER(wintypes.WORD * 2)).contents
    out = []
    for field in ("ProductName", "CompanyName", "OriginalFilename"):
        sub = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{field}"
        p, n = ctypes.c_void_p(), wintypes.UINT()
        if ver.VerQueryValueW(buf, sub, ctypes.byref(p), ctypes.byref(n)) and n.value:
            out.append(ctypes.wstring_at(p, n.value - 1) or None)
        else:
            out.append(None)
    return out[0], out[1], out[2]


def _system_directory() -> str | None:
    """`C:\\Windows\\System32` as the Windows API reports it. Environment variables such as `SystemRoot` are not used:
    a standard user can set them for their own session, and this program runs with administrator rights."""
    buf = ctypes.create_unicode_buffer(260)
    try:
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    except (OSError, AttributeError):
        return None
    return buf.value if 0 < n < 260 else None


def harden_process_environment() -> None:
    """Remove code-loading variables from this process and pin the system locations, once, at start.

    Everything this program starts inherits its environment: the app's uninstaller, Windows Installer, the model
    server. The environment of an elevated process is built from the user's own variables, which need no rights to
    set. An uninstaller built on .NET would load whatever `COR_PROFILER_PATH` names."""
    for name in list(os.environ):
        if name.upper().startswith(_INHERITED_UNSAFE):
            del os.environ[name]
    system32 = _system_directory()
    if system32:
        os.environ["SystemRoot"] = os.environ["windir"] = os.path.dirname(system32)
    # Registry values of type REG_EXPAND_SZ are expanded with this environment, so the folder variables an
    # installation record may use are set from what the Windows API reports.
    for variable, name in (("ProgramFiles", "PROGRAMFILES"), ("ProgramFiles(x86)", "PROGRAMFILESX86"),
                           ("ProgramData", "PROGRAMDATA")):
        try:
            folder = _known_folder(_KNOWN[name])
        except (OSError, AttributeError):
            folder = None
        if folder:
            os.environ[variable] = folder


def _clean_environment(system32: str, extra: dict[str, str]) -> dict[str, str]:
    """Environment for a helper program: code-loading variables removed, system locations pinned."""
    env = {k.upper(): v for k, v in os.environ.items() if not k.upper().startswith(_UNSAFE_ENVIRONMENT)}
    windows = os.path.dirname(system32)
    powershell = os.path.join(system32, "WindowsPowerShell", "v1.0")
    env.update({"SYSTEMROOT": windows, "WINDIR": windows, "PSMODULEPATH": os.path.join(powershell, "Modules"),
                "PATH": os.pathsep.join([system32, windows, powershell])})
    env.update(extra)
    return env


# The signature cmdlet is loaded from PowerShell's own folder by full path and called by its module-qualified name.
# Left to automatic loading, PowerShell looks in the user's Documents\WindowsPowerShell\Modules first, where a
# standard user can place a module that defines a command of the same name.
_SIGNER_SCRIPT = (
    "$ErrorActionPreference='Stop'; "
    "Import-Module -Name ($PSHOME + '\\Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1'); "
    "$a = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $env:UX_INSPECT; "
    # `Valid` is judged with the trust stores of the current user, and a standard user can add a root certificate to
    # their own store. The chain is therefore built once more in the machine context, which only administrators can
    # change. Expired signing certificates are normal (the signature carries a timestamp), so validity dates are
    # not checked here; revocation is not looked up, to stay offline. If the chain API itself fails, the verdict of
    # Get-AuthenticodeSignature stands.
    "$ok = $false; "
    "if ($a.Status -eq 'Valid') { $ok = $true; try { "
    "$c = [System.Security.Cryptography.X509Certificates.X509Chain]::new($true); "
    "$c.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck; "
    "$c.ChainPolicy.VerificationFlags = "
    "[System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreNotTimeValid; "
    "$ok = $c.Build($a.SignerCertificate) } catch { $ok = $true } }; "
    # The name is printed as Base64 of its UTF-8 bytes: redirected PowerShell output uses the console code page
    # (CP949 on Korean Windows), which would garble a signer name that is not ASCII.
    "if ($ok) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("
    "$a.SignerCertificate.GetNameInfo('SimpleName',$false))) }")


def _signer(path: str) -> str | None:
    """Simple name of a valid Authenticode signer, via Windows PowerShell. None when unsigned, invalid, or when the
    check itself could not run (the gate then treats the file as unsigned)."""
    system32 = _system_directory()
    if not system32:
        return None
    ps = os.path.join(system32, "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", _SIGNER_SCRIPT],
                                env=_clean_environment(system32, {"UX_INSPECT": path}), capture_output=True,
                                timeout=30, cwd=system32, stdin=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    try:
        name = base64.b64decode(result.stdout.strip(), validate=True).decode("utf-8").strip()
    except (binascii.Error, ValueError):
        return None
    return name or None


class WindowsHost:
    def __init__(self, app_root: Path, closing: threading.Event | None = None) -> None:
        harden_process_environment()
        self.app_root = app_root
        self.closing = closing or threading.Event()
        self._folders: dict[str, str] | None = None
        self._journal_dir = app_root / ".local" / "recovery"

    # ---------------------------------------------------------------- reads
    def known_folders(self) -> dict[str, str]:
        if self._folders is None:
            out = {}
            for name, fid in _KNOWN.items():
                p = _known_folder(fid)
                if p:
                    try:
                        out[name] = norm_path(p)
                    except ValueError:   # a folder Windows reports in a form this program does not handle
                        continue
            buf = ctypes.create_unicode_buffer(1024)
            if ctypes.windll.kernel32.GetTempPathW(1024, buf):
                long_buf = ctypes.create_unicode_buffer(1024)  # TEMP is often a short 8.3 path (WDAGUT~1)
                try:
                    if ctypes.windll.kernel32.GetLongPathNameW(buf.value, long_buf, 1024):
                        out["TEMP"] = norm_path(long_buf.value)
                    else:
                        out["TEMP"] = norm_path(buf.value)
                except ValueError:
                    pass
            # GetTempPath answers from the TMP/TEMP variables, which a standard user sets for their own session.
            # Only the usual place (inside LocalAppData) is accepted; anything else is replaced by that place.
            local = out.get("LOCALAPPDATA")
            if "TEMP" in out and local and not self._inside(out["TEMP"], local):
                usual = norm_path(os.path.join(local, "Temp"))
                if os.path.isdir(usual):
                    out["TEMP"] = usual
                else:
                    del out["TEMP"]
            # When OneDrive redirects Desktop or Downloads, the original folders under the profile may still hold
            # files. They are searched and protected like the redirected ones.
            profile = out.get("USERPROFILE")
            for key, leaf in (("DESKTOP", "Desktop"), ("DOWNLOADS", "Downloads")):
                default = norm_path(os.path.join(profile, leaf)) if profile else None
                if default and os.path.isdir(default) and default.casefold() != out.get(key, "").casefold():
                    out[key + "_DEFAULT"] = default
            # This program's own folder (audit log, recovery journal, model): never searched, never changed.
            try:
                me = norm_path(str(self.app_root))
                if parent(me) != me and not any(is_within(folder, me) for folder in out.values()):
                    out["SELF"] = me
            except ValueError:
                pass
            self._folders = out
        return dict(self._folders)

    @staticmethod
    def _inside(path: str, root: str) -> bool:
        a, b = os.path.normcase(os.path.normpath(path)), os.path.normcase(os.path.normpath(root))
        return a == b or a.startswith(b.rstrip("\\/") + os.sep)

    def drives(self) -> list[str]:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        out = []
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(65 + i)}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                    out.append(root)
        return out

    def uninstall_records(self) -> list[UninstallRecord]:
        out, seen = [], set()
        for hive_name in ("HKLM", "HKCU"):
            hive = HIVES[hive_name]
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                try:
                    root = winreg.OpenKey(hive, UNINSTALL, 0, winreg.KEY_READ | view)
                except FileNotFoundError:
                    continue
                with root:
                    i = 0
                    while len(out) < MAX_RECORDS:
                        try:
                            name = winreg.EnumKey(root, i)
                        except OSError as exc:
                            if getattr(exc, "winerror", None) == 259:  # ERROR_NO_MORE_ITEMS
                                break
                            raise
                        i += 1
                        try:
                            with winreg.OpenKey(root, name, 0, winreg.KEY_READ | view) as k:
                                values = self._values(k)
                        except FileNotFoundError:
                            continue
                        if not isinstance(values.get("DisplayName"), str) or values.get("SystemComponent") == 1:
                            continue
                        key = (hive_name, name.casefold())
                        if key not in seen:
                            seen.add(key)
                            out.append(UninstallRecord(hive_name, name, values))
        return out

    def packages(self) -> list[Package]:
        return []  # v2 does not remove MSIX packages

    @staticmethod
    def _values(key) -> dict[str, object]:
        out, i = {}, 0
        while True:
            try:
                name, data, kind = winreg.EnumValue(key, i)
            except OSError as exc:
                if getattr(exc, "winerror", None) == 259:  # ERROR_NO_MORE_ITEMS
                    return out
                raise
            if kind == winreg.REG_EXPAND_SZ and isinstance(data, str):
                data = winreg.ExpandEnvironmentStrings(data)
            out[name] = data
            i += 1

    def _open(self, key: str, access=winreg.KEY_READ):
        k = reg_key(key)
        hive, _, sub = k.partition("\\")
        return winreg.OpenKey(HIVES[hive], sub, 0, access)

    def registry_link(self, key: str) -> bool:
        """True when the key, or a key above it, is a registry symbolic link. A standard user can make
        `HKCU\\Software\\App` a link to another of their keys; opened the normal way, the other key answers."""
        k = reg_key(key)
        hive, _, sub = k.partition("\\")
        parts = [p for p in sub.split("\\") if p]
        for i in range(1, len(parts) + 1):
            try:
                handle = winreg.OpenKey(HIVES[hive], "\\".join(parts[:i]), _REG_OPTION_OPEN_LINK, winreg.KEY_QUERY_VALUE)
            except OSError:
                return False   # not there or not readable: the caller's own open fails the same way
            with handle:
                try:
                    _, kind = winreg.QueryValueEx(handle, "SymbolicLinkValue")
                except OSError:
                    continue
                if kind == _REG_LINK:
                    return True
        return False

    def registry_values(self, key: str) -> dict[str, object] | None:
        try:
            with self._open(key) as k:
                return self._values(k)
        except FileNotFoundError:
            return None

    def registry_subkeys(self, key: str) -> list[str]:
        try:
            with self._open(key) as k:
                out, i = [], 0
                while True:
                    try:
                        out.append(winreg.EnumKey(k, i))
                    except OSError as exc:
                        if getattr(exc, "winerror", None) == 259:  # ERROR_NO_MORE_ITEMS
                            return out
                        raise
                    i += 1
        except FileNotFoundError:
            return []

    @staticmethod
    def _info(p: str, st: os.stat_result) -> FileInfo:
        attrs = getattr(st, "st_file_attributes", 0)
        tag = getattr(st, "st_reparse_tag", 0)
        redirects = attrs & stat_mod.FILE_ATTRIBUTE_REPARSE_POINT and (tag in _REDIRECTING_TAGS or tag & _NAME_SURROGATE)
        if redirects or stat_mod.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(p)
            except (OSError, ValueError):   # ValueError: a redirecting reparse point that is not a symlink or junction
                target = None
            return FileInfo(p, "junction", 0, target)
        return FileInfo(p, "dir" if stat_mod.S_ISDIR(st.st_mode) else "file", st.st_size)

    def stat(self, path: str) -> FileInfo | None:
        try:
            p = norm_path(path)
            return self._info(p, os.lstat(p))
        except (OSError, ValueError):
            return None

    def list_dir(self, path: str) -> list[FileInfo]:
        base = norm_path(path)
        out = []
        with os.scandir(base) as it:
            for e in it:
                try:  # on Windows this stat comes with the directory entry, no extra system call
                    out.append(self._info(os.path.join(base, e.name), e.stat(follow_symlinks=False)))
                except OSError as exc:
                    raise OSError(f"cannot inspect directory entry: {os.path.join(base, e.name)}") from exc
        return out

    def read_text(self, path: str, limit: int = 4096) -> str:
        with open(norm_path(path), "rb") as fh:
            return fh.read(limit * 4).decode("utf-8", errors="replace")[:limit]

    def sha256(self, path: str) -> str:
        h = hashlib.sha256()
        with open(norm_path(path), "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    def pe_info(self, path: str, signature: bool = False) -> PeInfo | None:
        p = norm_path(path)
        if not os.path.isfile(p):
            return None
        try:
            product, company, *rest = _version_strings(p)
        except (OSError, ValueError, ctypes.ArgumentError):
            product, company, rest = None, None, []
        return PeInfo(product, company, _signer(p) if signature else None, rest[0] if rest else None)

    def canonical_path(self, path: str) -> str | None:
        """The path with every short (8.3) name replaced by the real name, or None when nothing is there. Links are
        not resolved; the gate looks for them separately."""
        try:
            p = norm_path(path)
        except ValueError:
            return None
        if not os.path.lexists(p):
            return None
        buf = ctypes.create_unicode_buffer(1024)
        try:
            n = ctypes.windll.kernel32.GetLongPathNameW(p, buf, 1024)
        except (OSError, AttributeError):
            n = 0
        if not n or n >= 1024:
            # The system gave no answer. A path with a short-name shape is then not known to be the real spelling.
            return None if looks_short(p) else p
        try:
            return norm_path(buf.value)
        except ValueError:
            return p

    def msi_product_name(self, product_code: str) -> str | None:
        """The product name Windows Installer holds for a product code, or None when it knows no such product."""
        try:
            query = ctypes.windll.msi.MsiGetProductInfoW
            query.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
            query.restype = wintypes.UINT
            for prop in ("InstalledProductName", "ProductName"):
                size = wintypes.DWORD(1024)
                buf = ctypes.create_unicode_buffer(size.value)
                if query(product_code.upper(), prop, buf, ctypes.byref(size)) == 0 and buf.value:
                    return buf.value
        except (OSError, AttributeError):
            pass
        return None

    # ---------------------------------------------------------------- changes
    @staticmethod
    def _check_job(job_id: str) -> None:
        if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
            raise OSError("invalid job id")

    def _read_journal(self, job_id: str) -> list:
        self._check_job(job_id)
        path = self._journal_dir / f"{job_id}.json"
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise OSError(f"recovery journal for {job_id} is not readable: {exc}") from exc
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise OSError(f"recovery journal for {job_id} is malformed")
        return entries

    def _journal(self, job_id: str, entry: dict) -> None:
        self._check_job(job_id)
        self._journal_dir.mkdir(parents=True, exist_ok=True)
        path = self._journal_dir / f"{job_id}.json"
        entries = self._read_journal(job_id) if path.exists() else []
        entries.append(entry)
        tmp = path.with_suffix(".tmp")
        try:
            # A completed rename is not a useful recovery record if its contents are still only in the process or
            # filesystem cache when the machine stops. Flush the replacement before any protected item is changed.
            with tmp.open("w", encoding="utf-8") as fh:
                json.dump(entries, fh, indent=1)  # ASCII only: any file name can be written
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass  # a failed cleanup must not hide the original journal failure

    def _plain_chain(self, path: str) -> None:
        """Raise unless every folder above `path` is a plain folder. Called immediately before a rename or a launch,
        so that a folder swapped for a junction after the gate's check is still caught."""
        cur = parent(norm_path(path))
        while True:
            info = self.stat(cur)
            if info is None or info.kind != "dir":
                raise OSError(f"a folder above the target cannot be verified as a plain folder: {cur}")
            up = parent(cur)
            if up == cur:
                return
            cur = up

    def _recovery_dir(self, src: str, job_id: str) -> Path:
        """Create and return `<parent>\\.uninstallerx-recovery\\<job>`. A junction planted under either name would
        send the moved item somewhere else, so both must be plain folders. When the usual name is taken by a file
        or a link (an app can plant one beside itself to stop its own removal), `-1` to `-9` are tried; whatever
        was planted is left untouched."""
        problem = None
        for suffix in ("", *(f"-{i}" for i in range(1, 10))):
            root = Path(parent(src)) / (RECOVERY_DIR + suffix)
            try:
                for folder in (root, root / job_id):
                    try:
                        os.mkdir(folder)
                    except FileExistsError:
                        pass
                    info = self.stat(str(folder))
                    if info is None or info.kind != "dir":
                        raise OSError(f"recovery folder is not a plain folder: {folder}")
                return root / job_id
            except OSError as exc:
                problem = exc
                if not os.path.lexists(root):   # the folder could not be created at all: other names will not help
                    break
        raise OSError(str(problem))

    def move_to_recovery(self, path: str, job_id: str) -> MoveRecord:
        self._check_job(job_id)
        src = norm_path(path)
        if parent(src) == src:
            raise OSError("cannot move a drive root")
        why = alias_problem(src)
        if why:
            raise OSError(f"not the system's own spelling of a path: {why}")
        self._plain_chain(src)
        dest_dir = self._recovery_dir(src, job_id)
        dest = dest_dir / Path(src).name
        n = 1
        while os.path.lexists(dest):   # also a link whose target is gone
            dest = dest_dir / f"{Path(src).name}.{n}"
            n += 1
        rid = f"{job_id}-{uuid.uuid4().hex[:12]}"
        try:
            self._journal(job_id, {"recovery_id": rid, "kind": "path", "original": src, "moved_to": str(dest)})
        except Exception:
            self._prune_recovery(dest_dir)
            raise
        try:
            for attempt in range(12):  # same volume rename; a junction is renamed as a link
                try:
                    self._plain_chain(str(dest))   # also covers every folder above `src`
                    os.rename(src, dest)
                    break
                except PermissionError:
                    if attempt == 11 or self.closing.is_set():
                        raise
                    time.sleep(0.5)
        except OSError:
            self._prune_recovery(dest_dir)  # nothing was moved: do not leave an empty recovery folder behind
            raise
        return MoveRecord(src, rid)

    @staticmethod
    def _prune_recovery(job_dir: Path) -> None:
        """Remove a job's recovery folder, then the recovery root, when they are empty.

        Only `rmdir` is used, which refuses a folder that still holds anything, and only on folders this program
        created (`<parent>\\.uninstallerx-recovery\\<job>` and `<parent>\\.uninstallerx-recovery`)."""
        if not _RECOVERY_NAME.fullmatch(job_dir.parent.name):
            return
        for folder in (job_dir, job_dir.parent):
            try:
                os.rmdir(folder)
            except OSError:
                return

    def delete_registry_value(self, key: str, name: str, job_id: str) -> MoveRecord:
        if self.registry_link(key):
            raise OSError("the registry key is a link to another key")
        with self._open(key, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            data, vtype = winreg.QueryValueEx(k, name)
            rid = f"{job_id}-{uuid.uuid4().hex[:12]}"
            backup = data.hex() if isinstance(data, bytes) else data
            self._journal(job_id, {"recovery_id": rid, "kind": "value", "key": reg_key(key), "name": name,
                                   "type": vtype, "data": backup, "bytes": isinstance(data, bytes)})
            winreg.DeleteValue(k, name)
        return MoveRecord(f"{reg_key(key)}\\{name}", rid)

    def run_uninstaller(self, command: str, timeout_s: int) -> UninstallerResult:
        msi = MSI_COMMAND.match(command)
        if msi:   # always the system's own Windows Installer, whatever path the record wrote
            system32 = _system_directory() or self.known_folders().get("SYSTEM32")
            if not system32:
                raise OSError("the Windows system folder could not be determined")
            argv = (system32 + "\\msiexec.exe", f"/{msi.group('mode')}{msi.group('code')}")
        else:
            # The program is located by the same function the gate used, so the file that was checked is the file
            # that starts. Only the arguments are split by Windows' own rules.
            exe, rest = split_command(command)
            try:
                argv = (norm_path(exe or ""), *_split_command("x " + rest)[1:])
            except ValueError as exc:
                raise OSError(f"uninstall command cannot be started: {exc}") from exc
            self._plain_chain(argv[0])
            info = self.stat(argv[0])
            if info is None or info.kind != "file":
                raise OSError("the uninstaller is not a plain file")
        run = run_vendor(argv, cwd=Path(argv[0]).parent, closing=self.closing, on_event=lambda *a, **k: None,
                         timeout=timeout_s)
        return UninstallerResult(run.exit_code, run.state)

    def _check_entry(self, job_id: str, entry: dict) -> None:
        """Raise unless a journal entry is one this program could have written for this job.

        The journal is a file. Whoever can edit it would otherwise decide what a program with administrator rights
        moves and which registry values it writes."""
        kind = entry.get("kind")
        if kind == "path":
            original, moved = entry.get("original"), entry.get("moved_to")
            if not isinstance(original, str) or not isinstance(moved, str):
                raise OSError("malformed journal entry")
            try:
                original, moved = norm_path(original), norm_path(moved)
                problem = alias_problem(original) or alias_problem(moved)
            except ValueError as exc:
                raise OSError(f"journal entry holds an invalid path: {exc}") from exc
            if problem:
                raise OSError(f"journal entry holds an ambiguous path: {problem}")
            name, kept = Path(original).name, Path(moved)
            job_dir = kept.parent
            if job_dir.name != job_id or not _RECOVERY_NAME.fullmatch(job_dir.parent.name) \
                    or job_dir.parent.parent != Path(parent(original)) \
                    or not (kept.name == name or re.fullmatch(re.escape(name) + r"\.\d+", kept.name)):
                raise OSError("journal entry does not lead out of this job's recovery folder")
            self._plain_chain(original)
            if os.path.lexists(moved):
                self._plain_chain(moved)
        elif kind == "value":
            key, name = entry.get("key"), entry.get("name")
            if not isinstance(key, str) or not isinstance(name, str) or not isinstance(entry.get("type"), int):
                raise OSError("malformed journal entry")
            try:
                parts = reg_key(key).split("\\")
            except ValueError as exc:
                raise OSError(f"journal entry holds an invalid key: {exc}") from exc
            # The gate only ever lets values go from HKCU\Software\<app> and HKCU\Software\<publisher>\<app>.
            if len(parts) not in (3, 4) or parts[0] != "HKCU" or parts[1].casefold() != "software" \
                    or reserved_entry(parts[2:]):
                raise OSError("journal entry names a registry key this program never changes")
        else:
            raise OSError("unknown journal entry kind")

    def restore(self, record: MoveRecord) -> None:
        job = record.recovery_id.rsplit("-", 1)[0]
        entries = self._read_journal(job)
        entry = next(e for e in entries if e.get("recovery_id") == record.recovery_id)
        self._restore_entry(job, entry)

    def _restore_entry(self, job: str, entry: dict) -> None:
        """Restore exactly the journal entry already selected by the caller."""
        self._check_entry(job, entry)
        if entry["kind"] == "path":
            original, moved = norm_path(entry["original"]), norm_path(entry["moved_to"])
            job_dir = Path(moved).parent
            if not os.path.lexists(moved) and os.path.lexists(original):
                self._prune_recovery(job_dir)
                return  # the move was journaled but never happened
            if os.path.lexists(original):
                raise OSError(f"restore target already exists: {original}")
            self._plain_chain(moved)
            os.rename(moved, original)
            self._prune_recovery(job_dir)  # the now-empty recovery folders go away; non-empty ones stay
        else:
            if self.registry_link(entry["key"]):
                raise OSError("the registry key is a link to another key")
            with self._open(entry["key"], winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                try:
                    winreg.QueryValueEx(k, entry["name"])
                except FileNotFoundError:
                    pass
                else:
                    raise OSError(f"restore target already exists: {entry['key']}\\{entry['name']}")
                data = bytes.fromhex(entry["data"]) if entry.get("bytes") else entry.get("data")
                winreg.SetValueEx(k, entry["name"], 0, entry["type"], data)

    @staticmethod
    def _restore_target(entry: dict) -> str:
        if entry.get("kind") == "path":
            return str(entry.get("original"))
        return f"{entry.get('key')}\\{entry.get('name')}"

    @staticmethod
    def _journal_snapshot(entries: list[dict]) -> str:
        """Hash journal contents, rather than just the names shown in the restore approval."""
        encoded = json.dumps(entries, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def restore_plan_snapshot(self, job_id: str) -> tuple[list[str], str]:
        """A reviewed target list and the complete journal state it came from."""
        entries = self._read_journal(job_id)
        for entry in entries:
            rid = entry.get("recovery_id")
            if not isinstance(rid, str) or rid.rsplit("-", 1)[0] != job_id:
                raise OSError("recovery journal contains an entry from another job")
            self._check_entry(job_id, entry)
        try:
            snapshot = self._journal_snapshot(entries)
        except (TypeError, ValueError) as exc:
            raise OSError("recovery journal contains invalid data") from exc
        return [self._restore_target(e) for e in reversed(entries)], snapshot

    def restore_plan(self, job_id: str) -> list[str]:
        """What `restore_job` would put back, one line per item, for the person to confirm. Raises OSError when
        there is no usable journal."""
        lines = []
        for entry in reversed(self._read_journal(job_id)):
            lines.append(self._restore_target(entry))
        return lines

    def restore_job(self, job_id: str, on_event: Callable[..., None] | None = None,
                    expected_targets: list[str] | None = None, expected_snapshot: str | None = None) -> list[str]:
        """Undo journaled changes newest first, optionally reporting each attempt and outcome.

        An expected target list must match the journal snapshot exactly before any item is restored. Each attempt,
        outcome and change then uses that same entry snapshot, even if the journal file changes in the meantime.
        A failed event sink stops the restore before the next change. In particular, failure to record an attempt
        must never be followed by the change it was meant to describe.
        """
        try:
            self._check_job(job_id)
        except OSError:
            return ["invalid job id"]
        if not (self._journal_dir / f"{job_id}.json").is_file():
            return [f"no recovery journal for {job_id}"]
        try:
            journal_entries = self._read_journal(job_id)
        except OSError as exc:
            return [str(exc)]
        entries = list(reversed(journal_entries))
        actual_targets = [self._restore_target(e) for e in entries]
        if expected_targets is not None and actual_targets != expected_targets:
            problem = "restore targets changed after approval; no items restored"
            if on_event is not None:
                def digest(targets: list[str]) -> str:
                    encoded = json.dumps(targets, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
                    return hashlib.sha256(encoded).hexdigest()

                try:
                    on_event("restore_plan_changed", original_job_id=job_id,
                             expected_count=len(expected_targets), actual_count=len(actual_targets),
                             expected_sha256=digest(expected_targets), actual_sha256=digest(actual_targets))
                except Exception as exc:
                    return [problem, f"restore audit failed before the change: {exc}"]
            return [problem]
        if expected_snapshot is not None:
            try:
                actual_snapshot = self._journal_snapshot(journal_entries)
            except (TypeError, ValueError):
                actual_snapshot = None
            if actual_snapshot != expected_snapshot:
                problem = "restore journal changed after approval; no items restored"
                if on_event is not None:
                    try:
                        on_event("restore_snapshot_changed", original_job_id=job_id,
                                 expected_sha256=expected_snapshot, actual_sha256=actual_snapshot)
                    except Exception as exc:
                        return [problem, f"restore audit failed before the change: {exc}"]
                return [problem]
        problems = []
        for entry in entries:
            rid = str(entry.get("recovery_id"))
            if rid.rsplit("-", 1)[0] != job_id:   # an entry that names another job's journal is not this job's
                problems.append(f"{rid}: journal entry belongs to another job")
                continue
            target = self._restore_target(entry)
            fields = {"original_job_id": job_id, "recovery_id": rid, "target": target}
            try:
                if on_event is not None:
                    on_event("restore_attempt", **fields)
            except Exception as exc:
                problems.append(f"{rid}: restore audit failed before the change: {exc}")
                break
            try:
                self._restore_entry(job_id, entry)
            except (OSError, StopIteration, KeyError, TypeError, ValueError) as exc:
                problems.append(f"{entry.get('recovery_id')}: {exc}")
                try:
                    if on_event is not None:
                        on_event("restore_outcome", **fields, ok=False, error=str(exc))
                except Exception as audit_exc:
                    problems.append(f"{rid}: restore audit failed after the change: {audit_exc}")
                    break
            else:
                try:
                    if on_event is not None:
                        on_event("restore_outcome", **fields, ok=True)
                except Exception as audit_exc:
                    problems.append(f"{rid}: restore audit failed after the change: {audit_exc}")
                    break
        return problems


def _split_command(command: str) -> tuple[str, ...]:
    if not command or "\x00" in command:
        raise ValueError("invalid uninstall command")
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
