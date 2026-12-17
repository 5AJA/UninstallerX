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

The v2 recovery methods above remain available for legacy jobs. v3 also has permanent-delete methods; verify their
real Windows behavior in a disposable VM.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import multiprocessing
import ntpath
import os
import re
import stat as stat_mod
import subprocess
import threading
import time
import uuid
import winreg
import zipfile
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from dataclasses import replace
from pathlib import Path

from .hostapi import (ApprovedProgram, ProgramChanged, windows_argv as _split_command,
                      MSI_COMMAND, MAX_ZIP_ARCHIVE_BYTES, MAX_ZIP_METADATA_IMAGE_BYTES,
                      MAX_ZIP_METADATA_SECONDS, MAX_ZIP_MEMBER_BYTES, MAX_ZIP_HASH_SECONDS,
                      MSI_CFB_SIGNATURE, MSI_MAX_IMAGE_BYTES, MsiMetadata,
                      ISO_SECTOR_SIZE, ISO_DESCRIPTOR_START, ISO_MAX_DESCRIPTORS, ISO_MAX_IMAGE_BYTES,
                      ContentHit, FileExcerpt, FileInfo, FileStamp,
                      IsoMetadata, MoveRecord, Package, PathSnapshot, PeInfo,
                      RegistrySnapshot, RegistryValue, UninstallRecord, UninstallerResult, ZipManifest, ZipMetadata,
                      alias_problem,
                      content_hits, decode_excerpt, inspect_zip_stream, iso_primary_descriptor, iso_root_names,
                      is_within, looks_short, norm_path, parent,
                      path_key, reg_key, registry_value, shortcut_target_claims_bytes,
                      split_command)
from .names import reserved_entry
from .win_process import run_vendor

UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
HIVES = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
RECOVERY_DIR = ".uninstallerx-recovery"
MAX_RECORDS = 5000   # installation records read; HKLM first, so records written without admin rights cannot crowd it out
MAX_DIRECTORY_ENTRIES = 40000  # refuse an unbounded list before materializing a very large folder
V3_SNAPSHOT_MAX_BYTES = 512 * 1024 * 1024
V3_SNAPSHOT_MAX_SECONDS = 30.0
V3_DELETE_MAX_SECONDS = 120.0
MSI_INSPECT_MAX_SECONDS = 5.0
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
    "LOCALLOW": "{A520A1A4-1780-4FF6-BD18-167343C5AF16}",
    "PROGRAMS": "{5CD7AEE2-2219-4A67-B85D-6C9CE15660CB}",
    "PROGRAMFILES": "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
    "PROGRAMFILESX86": "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
    "PROGRAMDATA": "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}",
    "PUBLICDESKTOP": "{C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}",
    "STARTMENU": "{625B53C3-AB48-4EC1-BA1F-A1EF4146FC19}",
    "COMMONSTARTMENU": "{A4115719-D62E-491D-AA7C-E74B8BE3B067}",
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


def _msi_probe_worker(send, path: str) -> None:
    """Isolate Windows Installer's parser from the GUI and job deadline."""
    try:
        metadata = WindowsHost(Path(path).parent)._inspect_msi_direct(path)
        send.send(metadata)
    except BaseException:
        try:
            send.send(None)
        except (OSError, EOFError):
            pass
    finally:
        send.close()


def _shell_link_paths(path: str) -> tuple[str, str | None] | None:
    """Read a Shell Link's stored target and IDList path without calling IShellLink::Resolve."""
    ole = ctypes.windll.ole32
    shell = ctypes.windll.shell32
    ole.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    ole.CoInitializeEx.restype = ctypes.c_long
    initialized = ole.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
    if initialized not in (0, 1) and initialized & 0xffffffff != 0x80010106:  # RPC_E_CHANGED_MODE
        return None
    uninitialize = initialized in (0, 1)
    link = ctypes.c_void_p()
    persist = ctypes.c_void_p()
    pidl = ctypes.c_void_p()

    def method(pointer: ctypes.c_void_p, index: int, result, *args):
        table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        return ctypes.WINFUNCTYPE(result, ctypes.c_void_p, *args)(table[index])

    def release(pointer: ctypes.c_void_p) -> None:
        if pointer.value:
            method(pointer, 2, wintypes.ULONG)(pointer)

    try:
        ole.CoCreateInstance.argtypes = [ctypes.POINTER(_GUID), ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)]
        ole.CoCreateInstance.restype = ctypes.c_long
        clsid = _guid("{00021401-0000-0000-C000-000000000046}")
        iid_link = _guid("{000214F9-0000-0000-C000-000000000046}")
        iid_persist = _guid("{0000010B-0000-0000-C000-000000000046}")
        if ole.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid_link), ctypes.byref(link)) != 0:
            return None
        if method(link, 0, ctypes.c_long, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p))(
                link, ctypes.byref(iid_persist), ctypes.byref(persist)) != 0:
            return None
        if method(persist, 5, ctypes.c_long, wintypes.LPCWSTR, wintypes.DWORD)(persist, path, 0) != 0:
            return None
        raw = ctypes.create_unicode_buffer(260)  # GetPath returns at most MAX_PATH characters
        if method(link, 3, ctypes.c_long, wintypes.LPWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)(
                link, raw, 260, None, 4) != 0 or not raw.value:  # SLGP_RAWPATH
            return None
        id_path = None
        if method(link, 4, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))(link, ctypes.byref(pidl)) == 0 and pidl.value:
            shell.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR]
            shell.SHGetPathFromIDListW.restype = wintypes.BOOL
            id_buf = ctypes.create_unicode_buffer(260)
            if not shell.SHGetPathFromIDListW(pidl, id_buf) or not id_buf.value:
                return None  # Shell namespace or non-filesystem target
            id_path = id_buf.value
        return raw.value, id_path
    except (OSError, AttributeError, ValueError, ctypes.ArgumentError):
        return None
    finally:
        if pidl.value:
            ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole.CoTaskMemFree(pidl)
        release(persist)
        release(link)
        if uninitialize:
            ole.CoUninitialize()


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
                if len(out) >= MAX_DIRECTORY_ENTRIES:
                    raise OSError(f"directory entry limit exceeded: {base}")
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
        before = self.file_stamp(p)
        if before is None:
            return None
        try:
            product, company, *rest = _version_strings(p)
        except (OSError, ValueError, ctypes.ArgumentError):
            product, company, rest = None, None, []
        if self.file_stamp(p) != before:
            return None
        signer = _signer(p) if signature else None
        if self.file_stamp(p) != before:
            return None
        return PeInfo(product, company, signer, rest[0] if rest else None)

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

    # ----------------------------------------------------------- v3 observations
    @staticmethod
    def _v3_reparse(st: os.stat_result) -> bool:
        return bool(getattr(st, "st_file_attributes", 0) & stat_mod.FILE_ATTRIBUTE_REPARSE_POINT or
                    stat_mod.S_ISLNK(st.st_mode))

    @staticmethod
    def _v3_creation_ns(st: os.stat_result) -> int:
        # On current Windows Python, st_ctime is the NTFS metadata-change time and can settle just after a new
        # file is closed. Birth time is the stable creation identity used for this snapshot field.
        return getattr(st, "st_birthtime_ns", st.st_ctime_ns)

    @staticmethod
    def _v3_identity(st: os.stat_result) -> tuple[int, int, int, int, int]:
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, WindowsHost._v3_creation_ns(st))

    def _v3_plain_chain(self, path: str) -> None:
        cur = norm_path(path)
        while True:
            st = os.lstat(cur)
            if not stat_mod.S_ISDIR(st.st_mode) or self._v3_reparse(st):
                raise OSError(f"path crosses a reparse point or non-directory: {cur}")
            up = parent(cur)
            if up == cur:
                return
            cur = up

    def file_stamp(self, path: str) -> FileStamp | None:
        try:
            p = norm_path(path)
            if parent(p) != p:
                self._v3_plain_chain(parent(p))
            st = os.lstat(p)
        except (OSError, ValueError):
            return None
        if self._v3_reparse(st) or not stat_mod.S_ISREG(st.st_mode):
            return None
        return FileStamp(p, st.st_size, (st.st_dev, st.st_ino), st.st_mtime_ns,
                         self._v3_creation_ns(st))

    def _v3_file_digest(self, path: str, before: os.stat_result, *, deadline: float) -> str:
        if before.st_size > V3_SNAPSHOT_MAX_BYTES:
            raise OSError("file snapshot exceeds 512 MiB")
        if time.monotonic() >= deadline:
            raise OSError("file snapshot time limit exceeded")
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            opened = os.fstat(fh.fileno())
            if self._v3_reparse(opened) or self._v3_identity(opened) != self._v3_identity(before):
                raise OSError("file changed before it could be read")
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                if time.monotonic() >= deadline:
                    raise OSError("file snapshot time limit exceeded")
                digest.update(chunk)
            if time.monotonic() >= deadline:
                raise OSError("file snapshot time limit exceeded")
            if self._v3_identity(os.fstat(fh.fileno())) != self._v3_identity(before):
                raise OSError("file changed while it was read")
        if self._v3_identity(os.lstat(path)) != self._v3_identity(before):
            raise OSError("file changed after it was read")
        return digest.hexdigest()

    def path_snapshot(self, path: str, *, deep: bool = False,
                      _deadline: float | None = None) -> PathSnapshot | None:
        deadline = min(time.monotonic() + V3_SNAPSHOT_MAX_SECONDS,
                       _deadline if _deadline is not None else float("inf"))
        p = norm_path(path)
        if parent(p) != p:
            self._v3_plain_chain(parent(p))
        if time.monotonic() >= deadline:
            raise OSError("path snapshot time limit exceeded")
        try:
            root = os.lstat(p)
        except FileNotFoundError:
            return None
        identity = (root.st_dev, root.st_ino)
        if self._v3_reparse(root):
            target = None
            try:
                target = os.readlink(p)
            except (OSError, ValueError):
                pass
            return PathSnapshot(p, "junction", 0, identity, root.st_mtime_ns, self._v3_creation_ns(root), None,
                                target=target)
        if stat_mod.S_ISREG(root.st_mode):
            return PathSnapshot(p, "file", root.st_size, identity, root.st_mtime_ns, self._v3_creation_ns(root),
                                self._v3_file_digest(p, root, deadline=deadline))
        if not stat_mod.S_ISDIR(root.st_mode):
            raise OSError("path is neither a regular file nor a plain directory")
        if not deep:
            return PathSnapshot(p, "dir", root.st_size, identity, root.st_mtime_ns, self._v3_creation_ns(root), None)
        digest = hashlib.sha256()
        pending = [p]
        count = total = 0
        while pending:
            if time.monotonic() >= deadline:
                raise OSError("directory snapshot time limit exceeded")
            current = pending.pop()
            st = os.lstat(current)
            if self._v3_reparse(st) or not (stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISDIR(st.st_mode)):
                raise OSError("directory tree contains a reparse point or special file")
            count += 1
            if count > 4096:
                raise OSError("directory snapshot exceeds 4096 entries")
            if stat_mod.S_ISREG(st.st_mode):
                total += st.st_size
                if total > V3_SNAPSHOT_MAX_BYTES:
                    raise OSError("directory snapshot exceeds 512 MiB")
                content_digest = self._v3_file_digest(current, st, deadline=deadline)
                kind = "file"
            else:
                with os.scandir(current) as entries:
                    children = []
                    for entry in entries:
                        if time.monotonic() >= deadline:
                            raise OSError("directory snapshot time limit exceeded")
                        if count + len(pending) + len(children) >= 4096:
                            raise OSError("directory snapshot exceeds 4096 entries")
                        children.append(entry.path)
                    children.sort(key=str.lower)
                pending.extend(reversed(children))
                content_digest = ""
                kind = "dir"
            rel = current[len(p):].lstrip("\\").lower()
            digest.update(repr((rel, kind, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                self._v3_creation_ns(st), content_digest)).encode("utf-8", "surrogatepass"))
        if self._v3_identity(os.lstat(p)) != self._v3_identity(root):
            raise OSError("directory changed during snapshot")
        if time.monotonic() >= deadline:
            raise OSError("directory snapshot time limit exceeded")
        return PathSnapshot(p, "dir", root.st_size, identity, root.st_mtime_ns, self._v3_creation_ns(root),
                            digest.hexdigest(), True, count)

    def read_file_excerpt(self, path: str, *, offset: int = 0, limit: int = 4096,
                          expected: PathSnapshot | FileStamp | None = None) -> FileExcerpt:
        if not 0 <= offset or not 1 <= limit <= 16384:
            raise ValueError("excerpt offset or limit is invalid")
        if isinstance(expected, FileStamp):
            before = self.file_stamp(path)
            if before is None or before != expected:
                raise OSError("file is absent or changed")
            with open(before.path, "rb") as fh:
                opened = os.fstat(fh.fileno())
                if self._v3_reparse(opened) or self._v3_identity(opened) != (
                        before.identity[0], before.identity[1], before.size,
                        before.mtime_ns, before.ctime_ns):
                    raise OSError("file changed before excerpt")
                fh.seek(offset)
                data = fh.read(limit)
                if self._v3_identity(os.fstat(fh.fileno())) != (
                        before.identity[0], before.identity[1], before.size,
                        before.mtime_ns, before.ctime_ns):
                    raise OSError("file changed during excerpt")
            if self.file_stamp(path) != before:
                raise OSError("file changed during excerpt")
            encoding, value = decode_excerpt(data)
            return FileExcerpt(before.path, offset, len(data), encoding, value,
                               hashlib.sha256(data).hexdigest())
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or (expected is not None and before != expected):
            raise OSError("file is absent or changed")
        with open(before.path, "rb") as fh:
            st = os.fstat(fh.fileno())
            if self._v3_identity(st) != (before.identity[0], before.identity[1], before.size,
                                         before.mtime_ns, before.ctime_ns):
                raise OSError("file changed before excerpt")
            fh.seek(offset)
            data = fh.read(limit)
        if self.path_snapshot(path) != before:
            raise OSError("file changed during excerpt")
        encoding, value = decode_excerpt(data)
        return FileExcerpt(before.path, offset, len(data), encoding, value, hashlib.sha256(data).hexdigest())

    def search_file_content(self, path: str, terms: list[str], *, max_bytes: int = 2_097_152,
                            max_hits: int = 12) -> list[ContentHit]:
        if not 1 <= max_bytes <= 2_097_152:
            raise ValueError("content search exceeds 2 MiB")
        # Broad residual searches visit thousands of files. A full path_snapshot here would hash every file
        # twice, even though this search examines at most max_bytes. Hits receive a full snapshot when they
        # become observations; metadata guards are enough for this provisional read.
        p = norm_path(path)
        if parent(p) != p:
            self._v3_plain_chain(parent(p))
        before = os.lstat(p)
        if self._v3_reparse(before) or not stat_mod.S_ISREG(before.st_mode):
            raise OSError("not a plain file")
        with open(p, "rb") as fh:
            st = os.fstat(fh.fileno())
            if self._v3_reparse(st) or self._v3_identity(st) != self._v3_identity(before):
                raise OSError("file changed before content search")
            data = fh.read(max_bytes)
            if self._v3_identity(os.fstat(fh.fileno())) != self._v3_identity(before):
                raise OSError("file changed during content search")
        hits = content_hits(data, terms, max_hits=max_hits)
        if self._v3_identity(os.lstat(p)) != self._v3_identity(before):
            raise OSError("file changed during content search")
        return hits

    def shortcut_target(self, path: str) -> str | None:
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or not before.path.lower().endswith(".lnk") or before.size > 1_048_576:
            return None
        with open(before.path, "rb") as fh:
            data = fh.read(1_048_577)
        claims = shortcut_target_claims_bytes(data)
        if claims is None:
            return None
        linkinfo, relative, has_idlist = claims
        shell_paths = _shell_link_paths(before.path)
        if shell_paths is None or self.path_snapshot(path) != before:
            return None
        raw, id_path = shell_paths
        try:
            actual = norm_path(raw)
            if alias_problem(actual) or (has_idlist and id_path is None):
                return None
            if ctypes.windll.kernel32.GetDriveTypeW(actual[:3]) not in (2, 3):  # removable/fixed, never network
                return None
            if id_path is not None and path_key(norm_path(id_path)) != path_key(actual):
                return None
            if linkinfo is not None and path_key(linkinfo) != path_key(actual):
                return None
            if relative is not None:
                relative_path = norm_path(ntpath.normpath(ntpath.join(parent(before.path), relative)))
                if path_key(relative_path) != path_key(actual):
                    return None
            if linkinfo is None and id_path is None:
                return None
            return actual
        except ValueError:
            return None

    def inspect_zip(self, path: str) -> ZipManifest | None:
        info = self.stat(path)
        if info is None or info.kind != "file" or info.size > MAX_ZIP_ARCHIVE_BYTES:
            return None
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or not before.path.lower().endswith(".zip"):
            return None
        with open(before.path, "rb") as fh:
            manifest = inspect_zip_stream(fh, before.path, before.size, before.digest or "")
        return replace(manifest, snapshot=before) if manifest is not None and self.path_snapshot(path) == before else None

    def inspect_zip_metadata(self, path: str) -> ZipMetadata | None:
        """Inspect a distribution ZIP without hashing or extracting its payload."""
        try:
            stamp = self.file_stamp(path)
            if (stamp is None or not stamp.path.lower().endswith(".zip") or
                    stamp.size > MAX_ZIP_METADATA_IMAGE_BYTES):
                return None
            deadline = time.monotonic() + MAX_ZIP_METADATA_SECONDS
            with open(stamp.path, "rb") as fh:
                opened = os.fstat(fh.fileno())
                expected = (stamp.identity[0], stamp.identity[1], stamp.size,
                            stamp.mtime_ns, stamp.ctime_ns)
                if self._v3_reparse(opened) or self._v3_identity(opened) != expected:
                    return None
                manifest = inspect_zip_stream(fh, stamp.path, stamp.size, "",
                                              max_archive_bytes=MAX_ZIP_METADATA_IMAGE_BYTES,
                                              deadline=deadline)
                if self._v3_identity(os.fstat(fh.fileno())) != expected:
                    return None
            if manifest is None or time.monotonic() >= deadline or self.file_stamp(path) != stamp:
                return None
            return ZipMetadata(stamp.path, stamp.size, manifest.entries, manifest.total_size)
        except (OSError, ValueError):
            return None

    def inspect_iso(self, path: str) -> IsoMetadata | None:
        """Read ISO9660 identity hints with at most 18 KiB of image data.

        ISO contents are untrusted evidence. This neither mounts the image nor
        hashes its potentially very large payload.
        """
        try:
            p = norm_path(path)
            if not p.lower().endswith((".iso", ".img")):
                return None
            self._v3_plain_chain(parent(p))
            before = os.lstat(p)
            if (self._v3_reparse(before) or not stat_mod.S_ISREG(before.st_mode) or
                    before.st_size < (ISO_DESCRIPTOR_START + 1) * ISO_SECTOR_SIZE or
                    before.st_size > ISO_MAX_IMAGE_BYTES):
                return None
            identity = self._v3_identity(before)
            with open(p, "rb") as fh:
                opened = os.fstat(fh.fileno())
                if self._v3_reparse(opened) or self._v3_identity(opened) != identity:
                    return None
                fh.seek(ISO_DESCRIPTOR_START * ISO_SECTOR_SIZE)
                descriptors = fh.read(ISO_MAX_DESCRIPTORS * ISO_SECTOR_SIZE)
                primary = iso_primary_descriptor(descriptors)
                if primary is None:
                    return None
                volume, application, root_extent, root_size = primary
                root_offset = root_extent * ISO_SECTOR_SIZE
                read_size = min(root_size, ISO_SECTOR_SIZE)
                if root_offset + read_size > before.st_size:
                    return None
                fh.seek(root_offset)
                names = iso_root_names(fh.read(read_size))
                if self._v3_identity(os.fstat(fh.fileno())) != identity:
                    return None
            if self._v3_identity(os.lstat(p)) != identity:
                return None
            return IsoMetadata(p, before.st_size, volume, application, names)
        except (OSError, ValueError):
            return None

    def inspect_msi(self, path: str) -> MsiMetadata | None:
        """Inspect MSI metadata in a disposable process with a hard timeout.

        `msi.dll` parses untrusted installer databases synchronously. A native
        call can block despite in-process deadline checks, so only the child
        opens that database. Parent checks the file identity again afterwards.
        """
        try:
            p = norm_path(path)
            if not p.lower().endswith(".msi"):
                return None
            before = self.file_stamp(p)
            if before is None or before.size < 512 or before.size > MSI_MAX_IMAGE_BYTES:
                return None
            with open(p, "rb") as fh:
                opened = os.fstat(fh.fileno())
                if self._v3_reparse(opened) or self._v3_identity(opened) != (
                        before.identity[0], before.identity[1], before.size,
                        before.mtime_ns, before.ctime_ns):
                    return None
                if fh.read(len(MSI_CFB_SIGNATURE)) != MSI_CFB_SIGNATURE:
                    return None
            if self.file_stamp(p) != before:
                return None
            ctx = multiprocessing.get_context("spawn")
            receive, send = ctx.Pipe(duplex=False)
            process = ctx.Process(target=_msi_probe_worker, args=(send, p), daemon=True)
            started = False
            try:
                deadline = time.monotonic() + MSI_INSPECT_MAX_SECONDS
                process.start()
                started = True
                send.close()
                remaining = max(0.0, deadline - time.monotonic())
                if not receive.poll(remaining):
                    return None
                metadata = receive.recv()
                if not isinstance(metadata, MsiMetadata) or metadata.path != p or \
                        metadata.size != before.size or self.file_stamp(p) != before:
                    return None
                return metadata
            finally:
                receive.close()
                send.close()
                if started:
                    if process.is_alive():
                        process.terminate()
                    process.join(timeout=1.0)
                    if process.is_alive():
                        process.kill()
                        process.join(timeout=1.0)
                    process.close()
        except (OSError, ValueError, AttributeError, EOFError, BrokenPipeError,
                AssertionError, RuntimeError):
            return None

    def _inspect_msi_direct(self, path: str) -> MsiMetadata | None:
        """Read three installer Property rows without invoking an installation.

        Windows Installer opens the database read-only. File identity is checked
        around the native query; malformed, redirected or changing files yield
        no metadata. Calls use fixed SQL and bounded output buffers.
        """
        try:
            p = norm_path(path)
            if not p.lower().endswith(".msi"):
                return None
            before = self.file_stamp(p)
            if before is None or before.size < 512 or before.size > MSI_MAX_IMAGE_BYTES:
                return None
            with open(p, "rb") as fh:
                opened = os.fstat(fh.fileno())
                if self._v3_reparse(opened) or self._v3_identity(opened) != (
                        before.identity[0], before.identity[1], before.size,
                        before.mtime_ns, before.ctime_ns):
                    return None
                if fh.read(len(MSI_CFB_SIGNATURE)) != MSI_CFB_SIGNATURE:
                    return None
            if self.file_stamp(p) != before:
                return None
            msi = ctypes.windll.msi
            handle = wintypes.UINT
            msi.MsiOpenDatabaseW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(handle)]
            msi.MsiOpenDatabaseW.restype = wintypes.UINT
            msi.MsiDatabaseOpenViewW.argtypes = [handle, wintypes.LPCWSTR, ctypes.POINTER(handle)]
            msi.MsiDatabaseOpenViewW.restype = wintypes.UINT
            msi.MsiViewExecute.argtypes = [handle, handle]
            msi.MsiViewExecute.restype = wintypes.UINT
            msi.MsiViewFetch.argtypes = [handle, ctypes.POINTER(handle)]
            msi.MsiViewFetch.restype = wintypes.UINT
            msi.MsiRecordGetStringW.argtypes = [handle, wintypes.UINT, wintypes.LPWSTR,
                                                  ctypes.POINTER(wintypes.DWORD)]
            msi.MsiRecordGetStringW.restype = wintypes.UINT
            msi.MsiViewClose.argtypes = [handle]
            msi.MsiViewClose.restype = wintypes.UINT
            msi.MsiCloseHandle.argtypes = [handle]
            msi.MsiCloseHandle.restype = wintypes.UINT
            started = time.monotonic()
            db = handle()
            # MSIDBOPEN_READONLY is the null persistence mode, not an empty string.
            if msi.MsiOpenDatabaseW(p, None, ctypes.byref(db)) != 0:
                return None
            try:
                fields: dict[str, str] = {}
                for property_name in ("ProductName", "Manufacturer", "ProductCode"):
                    if time.monotonic() - started > MSI_INSPECT_MAX_SECONDS:
                        return None
                    view = handle()
                    sql = ("SELECT `Value` FROM `Property` WHERE `Property`='" +
                           property_name + "'")
                    if msi.MsiDatabaseOpenViewW(db, sql, ctypes.byref(view)) != 0:
                        return None
                    try:
                        if msi.MsiViewExecute(view, 0) != 0:
                            return None
                        record = handle()
                        if msi.MsiViewFetch(view, ctypes.byref(record)) != 0:
                            return None
                        try:
                            size = wintypes.DWORD(512)
                            buf = ctypes.create_unicode_buffer(513)
                            if msi.MsiRecordGetStringW(record, 1, buf, ctypes.byref(size)) != 0 or \
                                    not 0 < size.value <= 512:
                                return None
                            fields[property_name] = buf.value
                        finally:
                            msi.MsiCloseHandle(record)
                    finally:
                        msi.MsiViewClose(view)
                        msi.MsiCloseHandle(view)
                if time.monotonic() - started > MSI_INSPECT_MAX_SECONDS or self.file_stamp(p) != before:
                    return None
                return MsiMetadata(p, before.size, fields["ProductName"], fields["Manufacturer"],
                                   fields["ProductCode"])
            finally:
                msi.MsiCloseHandle(db)
        except (OSError, ValueError, AttributeError, ctypes.ArgumentError):
            return None

    def _v3_zip_member(self, path: str, member_name: str, expected: ZipManifest | None):
        # A validated manifest plus an unchanged whole-file snapshot is enough to
        # reuse its directory. Re-inspecting before every member rehashed the
        # entire archive several times during one review.
        if expected is not None:
            manifest = expected if expected.snapshot is not None and \
                self.path_snapshot(path) == expected.snapshot else None
        else:
            manifest = self.inspect_zip(path)
        if manifest is None:
            return None
        entry = next((e for e in manifest.entries if e.name == member_name and not e.is_dir), None)
        return manifest if entry is not None and entry.size <= MAX_ZIP_MEMBER_BYTES else None

    def read_zip_member_excerpt(self, path: str, member_name: str, *, limit: int = 2048,
                                expected: ZipManifest | None = None) -> FileExcerpt | None:
        if not 1 <= limit <= 16384:
            raise ValueError("ZIP excerpt limit must be 1 to 16384 bytes")
        manifest = self._v3_zip_member(path, member_name, expected)
        if manifest is None:
            return None
        try:
            with zipfile.ZipFile(manifest.path) as archive, archive.open(member_name) as member:
                data = member.read(limit)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile):
            return None
        if self.path_snapshot(path) != manifest.snapshot:
            raise OSError("ZIP changed while a member was read")
        encoding, value = decode_excerpt(data)
        return FileExcerpt(f"{manifest.path}!/{member_name}", 0, len(data), encoding, value,
                           hashlib.sha256(data).hexdigest())

    def zip_member_sha256(self, path: str, member_name: str, *, expected: ZipManifest | None = None) -> str | None:
        manifest = self._v3_zip_member(path, member_name, expected)
        if manifest is None:
            return None
        digest = hashlib.sha256()
        total = 0
        deadline = time.monotonic() + MAX_ZIP_HASH_SECONDS
        try:
            with zipfile.ZipFile(manifest.path) as archive, archive.open(member_name) as member:
                for chunk in iter(lambda: member.read(1 << 20), b""):
                    total += len(chunk)
                    if total > MAX_ZIP_MEMBER_BYTES or time.monotonic() >= deadline:
                        return None
                    digest.update(chunk)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile):
            return None
        if self.path_snapshot(path) != manifest.snapshot:
            raise OSError("ZIP changed while a member was read")
        return digest.hexdigest()

    @staticmethod
    def _v3_view(view: str) -> int:
        if view == "64":
            return winreg.KEY_WOW64_64KEY
        if view == "32":
            return winreg.KEY_WOW64_32KEY
        raise ValueError("registry view must be '32' or '64'")

    def _v3_open_registry(self, key: str, access: int, view: str):
        canonical = reg_key(key)
        hive, _, subkey = canonical.partition("\\")
        return winreg.OpenKey(HIVES[hive], subkey, _REG_OPTION_OPEN_LINK, access | self._v3_view(view))

    def registry_link_view(self, key: str, *, view: str = "64") -> bool:
        canonical = reg_key(key)
        hive, _, subkey = canonical.partition("\\")
        parts = [part for part in subkey.split("\\") if part]
        for i in range(1, len(parts) + 1):
            try:
                with winreg.OpenKey(HIVES[hive], "\\".join(parts[:i]), _REG_OPTION_OPEN_LINK,
                                    winreg.KEY_QUERY_VALUE | self._v3_view(view)) as handle:
                    try:
                        _, kind = winreg.QueryValueEx(handle, "SymbolicLinkValue")
                    except FileNotFoundError:
                        continue
                    if kind == _REG_LINK:
                        return True
            except FileNotFoundError:
                return False
        return False

    def registry_values_typed(self, key: str, *, view: str = "64") -> dict[str, RegistryValue] | None:
        if self.registry_link_view(key, view=view):
            raise OSError("registry key is or crosses a link")
        try:
            with self._v3_open_registry(key, winreg.KEY_QUERY_VALUE, view) as handle:
                values: dict[str, RegistryValue] = {}
                i = 0
                while True:
                    try:
                        name, data, kind = winreg.EnumValue(handle, i)
                    except OSError as exc:
                        if getattr(exc, "winerror", None) == 259:
                            return values
                        raise
                    if i >= 4096:
                        raise OSError("registry key exceeds 4096 values")
                    values[name] = registry_value(name, kind, data)
                    i += 1
        except FileNotFoundError:
            return None

    def registry_subkeys_view(self, key: str, *, view: str = "64") -> list[str]:
        if self.registry_link_view(key, view=view):
            raise OSError("registry key is or crosses a link")
        try:
            with self._v3_open_registry(key, winreg.KEY_ENUMERATE_SUB_KEYS, view) as handle:
                names = []
                while True:
                    try:
                        names.append(winreg.EnumKey(handle, len(names)))
                    except OSError as exc:
                        if getattr(exc, "winerror", None) == 259:
                            return names
                        raise
                    if len(names) > 4096:
                        raise OSError("registry key exceeds 4096 subkeys")
        except FileNotFoundError:
            return []

    def registry_snapshot(self, key: str, *, view: str = "64", deep: bool = False) -> RegistrySnapshot | None:
        canonical = reg_key(key)
        if self.registry_link_view(canonical, view=view):
            raise OSError("registry key is or crosses a link")
        count = [0]

        def walk(current: str, recursive: bool) -> RegistrySnapshot | None:
            if current.count("\\") > 64:
                raise OSError("registry snapshot exceeds 64 key levels")
            values_dict = self.registry_values_typed(current, view=view)
            if values_dict is None:
                return None
            values = tuple(sorted(values_dict.values(), key=lambda value: value.name.lower()))
            subkeys = tuple(sorted(self.registry_subkeys_view(current, view=view), key=str.lower))
            count[0] += 1 + len(values)
            if count[0] > 4096:
                raise OSError("registry snapshot exceeds 4096 keys and values")
            children = []
            if recursive:
                for name in subkeys:
                    child = walk(current + "\\" + name, True)
                    if child is None:
                        raise OSError("registry subtree changed during snapshot")
                    children.append(child)
            digest = hashlib.sha256(repr((current.lower(), [(v.name.lower(), v.kind, v.digest) for v in values],
                                          [(n.lower(), c.digest) for n, c in zip(subkeys, children)] if recursive
                                          else [n.lower() for n in subkeys]))
                                    .encode("utf-8", "surrogatepass")).hexdigest()
            return RegistrySnapshot(current, view, values, subkeys, digest, recursive, count[0])

        return walk(canonical, deep)

    # ---------------------------------------------------------- v3 permanent changes
    def delete_path_permanent(self, path: str, expected: PathSnapshot) -> None:
        deadline = time.monotonic() + V3_DELETE_MAX_SECONDS
        p = norm_path(path)
        if (parent(p) == p or expected.path != p or expected.kind == "junction" or
                (expected.kind == "dir" and not expected.deep) or alias_problem(p)):
            raise OSError("invalid permanent deletion snapshot")
        self._v3_plain_chain(parent(p))
        if expected.kind == "file":
            actual = self.path_snapshot(p, _deadline=deadline)
            if actual != expected:
                raise OSError("path changed since review")
            stamp = self.file_stamp(p)
            if stamp is None or (
                    stamp.path, stamp.size, stamp.identity, stamp.mtime_ns, stamp.ctime_ns) != (
                    expected.path, expected.size, expected.identity, expected.mtime_ns, expected.ctime_ns):
                raise OSError("file changed immediately before deletion")
            if time.monotonic() >= deadline:
                raise OSError("permanent deletion time limit exceeded")
            os.unlink(p)
            return
        # Build the same complete-tree digest as path_snapshot(deep=True) while
        # capturing each leaf's reviewed snapshot. This is one streaming pass,
        # followed by per-leaf rechecks during deletion; a second and third
        # full-tree hash would add no protection against changes after this pass.
        actual = self.path_snapshot(p, _deadline=deadline)
        if actual is None or actual.kind != "dir" or (
                actual.path, actual.size, actual.identity, actual.mtime_ns, actual.ctime_ns) != (
                expected.path, expected.size, expected.identity, expected.mtime_ns, expected.ctime_ns):
            raise OSError("path changed since review")
        pending = [p]
        entries = []
        directory_children = {}
        tree_digest = hashlib.sha256()
        # The reviewed snapshot is a hard ceiling. Another process may add files
        # after the first deep check; do not let the second traversal allocate or
        # hash an unbounded, attacker-grown tree before noticing the mismatch.
        entry_ceiling = min(expected.entry_count, 4096)
        while pending:
            if time.monotonic() >= deadline:
                raise OSError("permanent deletion time limit exceeded")
            current = pending.pop()
            st = os.lstat(current)
            if self._v3_reparse(st):
                raise OSError("directory tree acquired a reparse point")
            if len(entries) >= entry_ceiling:
                raise OSError("directory grew beyond reviewed snapshot before deletion")
            before = self.path_snapshot(current, _deadline=deadline)
            if before is None or before.kind not in ("file", "dir") or self._v3_identity(st) != (
                    before.identity[0], before.identity[1], before.size, before.mtime_ns, before.ctime_ns):
                raise OSError("directory changed during pre-deletion check")
            entries.append((current, before))
            if stat_mod.S_ISDIR(st.st_mode):
                if before.kind != "dir":
                    raise OSError("directory type changed during pre-deletion check")
                with os.scandir(current) as children:
                    names = []
                    for child in children:
                        if time.monotonic() >= deadline:
                            raise OSError("permanent deletion time limit exceeded")
                        if len(entries) + len(pending) + len(names) >= entry_ceiling:
                            raise OSError("directory grew beyond reviewed snapshot before deletion")
                        names.append(child.path)
                    names.sort(key=str.lower)
                    directory_children[current] = tuple(names)
                    pending.extend(reversed(names))
            elif before.kind != "file":
                raise OSError("file type changed during pre-deletion check")
            rel = current[len(p):].lstrip("\\").lower()
            tree_digest.update(repr((rel, before.kind, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
                                     self._v3_creation_ns(st), before.digest or "")).encode(
                                         "utf-8", "surrogatepass"))
        if (len(entries) != expected.entry_count or tree_digest.hexdigest() != expected.digest or
                self._v3_identity(os.lstat(p)) != (expected.identity[0], expected.identity[1],
                                                   expected.size, expected.mtime_ns, expected.ctime_ns)):
            raise OSError("directory changed before deletion")
        # A second bounded *metadata* pass narrows the race after the tree
        # digest was assembled. It catches children added to an intermediate
        # folder after that folder was first enumerated, without rehashing all
        # file contents. Per-leaf content snapshots still run before unlink.
        for current, before in entries:
            if before.kind != "dir":
                continue
            if time.monotonic() >= deadline or self.path_snapshot(current, _deadline=deadline) != before:
                raise OSError("directory changed before deletion")
            known = directory_children[current]
            names = []
            with os.scandir(current) as children:
                for child in children:
                    if time.monotonic() >= deadline:
                        raise OSError("permanent deletion time limit exceeded")
                    if len(names) >= len(known):
                        raise OSError("directory grew beyond reviewed snapshot before deletion")
                    names.append(child.path)
            if tuple(sorted(names, key=str.lower)) != known:
                raise OSError("directory changed before deletion")
        for current, before in reversed(entries):
            if time.monotonic() >= deadline:
                raise OSError("permanent deletion time limit exceeded")
            self._v3_plain_chain(parent(current))
            now = self.path_snapshot(current, _deadline=deadline)
            if before.kind == "file":
                if now != before:
                    raise OSError(f"file changed during deletion: {current}")
                os.unlink(current)
            elif before.kind == "dir":
                # A directory's mtime changes as its reviewed children are removed. Its identity must stay put,
                # and rmdir itself verifies that no new child appeared.
                if now is None or now.kind != "dir" or now.identity != before.identity:
                    raise OSError(f"directory changed during deletion: {current}")
                os.rmdir(current)
            else:
                raise OSError("directory tree contains a reparse point")

    def delete_registry_value_permanent(self, key: str, name: str, *, view: str = "64",
                                        expected: RegistryValue) -> None:
        canonical = reg_key(key)
        if self.registry_link_view(canonical, view=view):
            raise OSError("registry key is or crosses a link")
        values = self.registry_values_typed(canonical, view=view) or {}
        current = next((v for v in values.values() if v.name.lower() == name.lower()), None)
        if current is None or current != expected:
            raise OSError("registry value changed since review")
        with self._v3_open_registry(canonical, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE, view) as handle:
            data, kind = winreg.QueryValueEx(handle, name)
            if registry_value(name, kind, data) != expected or self.registry_link_view(canonical, view=view):
                raise OSError("registry value changed before deletion")
            winreg.DeleteValue(handle, name)

    def delete_registry_key_permanent(self, key: str, *, view: str = "64",
                                      expected: RegistrySnapshot) -> None:
        canonical = reg_key(key)
        if (expected.key != canonical or expected.view != view or not expected.deep or
                not canonical.lower().startswith(("hkcu\\software\\", "hklm\\software\\"))):
            raise OSError("invalid registry deletion snapshot")
        if self.registry_snapshot(canonical, view=view, deep=True) != expected:
            raise OSError("registry key changed since review")
        pending = [canonical]
        before: dict[str, RegistrySnapshot] = {}
        while pending:
            current = pending.pop()
            snap = self.registry_snapshot(current, view=view)
            if snap is None:
                raise OSError("registry subtree changed before deletion")
            before[current] = snap
            pending.extend(current + "\\" + name for name in snap.subkeys)
        if len(before) + sum(len(s.values) for s in before.values()) != expected.entry_count:
            raise OSError("registry subtree changed before deletion")
        for current in sorted(before, key=lambda item: item.count("\\"), reverse=True):
            if self.registry_link_view(current, view=view):
                raise OSError("registry subtree acquired a link")
            snap = self.registry_snapshot(current, view=view)
            if snap is None or snap.values != before[current].values or snap.subkeys:
                raise OSError(f"registry subtree changed during deletion: {current}")
            parent_key, _, leaf = current.rpartition("\\")
            with self._v3_open_registry(parent_key, winreg.KEY_ENUMERATE_SUB_KEYS | winreg.KEY_WRITE, view) as handle:
                if self.registry_link_view(parent_key, view=view):
                    raise OSError("registry key parent acquired a link")
                winreg.DeleteKeyEx(handle, leaf, self._v3_view(view), 0)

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

    @contextmanager
    def _pin_program(self, program: ApprovedProgram):
        """Keep the path stable only through CreateProcessW, never through the wait."""
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                           wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create.restype = wintypes.HANDLE
        close = kernel.CloseHandle
        close.argtypes = [wintypes.HANDLE]
        generic_read, share_read, share_write = 0x80000000, 1, 2
        open_existing, open_reparse, backup_semantics = 3, 0x00200000, 0x02000000
        with ExitStack() as pins:
            exe = Path(program.argv[0])
            # No delete sharing on the parent chain. The EXE also denies writers.
            for path in [*reversed(exe.parents[:-1]), exe]:
                is_exe = path == exe
                access = generic_read if is_exe else 0
                share = share_read if is_exe else share_read | share_write
                flags = open_reparse if is_exe else open_reparse | backup_semantics
                handle = create(str(path), access, share, None, open_existing, flags, None)
                if handle == wintypes.HANDLE(-1).value:
                    raise ProgramChanged("cannot secure the approved program")
                pins.callback(close, handle)
            program.verify(self)
            yield

    def run_approved_uninstaller(self, program: ApprovedProgram, timeout_s: int, **kwargs):
        return self.run_uninstaller(program.command, timeout_s, program=program, **kwargs)

    def run_uninstaller(self, command: str, timeout_s: int, *, on_event=None,
                        target_removed=None, program: ApprovedProgram | None = None) -> UninstallerResult:
        msi = MSI_COMMAND.match(command)
        # Keep our working directory outside the app being removed. A process that inherits the install folder as
        # its CWD can prevent Windows from deleting that folder even after the app's files are gone.
        system32 = _system_directory() or self.known_folders().get("SYSTEM32")
        if not system32:
            raise OSError("the Windows system folder could not be determined")
        if program is not None:
            argv = program.argv
        elif msi:   # always the system's own Windows Installer, whatever path the record wrote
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
        run = run_vendor(argv, cwd=Path(system32), closing=self.closing,
                         launch_guard=self._pin_program(program) if program else None,
                         on_event=on_event or (lambda *a, **k: None),
                         target_removed=target_removed,
                         timeout=timeout_s)
        return UninstallerResult(run.exit_code, run.state, run.total_processes > 0,
                                 run.total_processes, run.active_processes)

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
