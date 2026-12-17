"""Runs the Python logic of winhost.py on Linux with a fake `winreg` and patched Windows calls.

What this covers: record enumeration across hives and views, value expansion, known-folder assembly, the recovery
journal, move/restore of files and folders, registry value delete/restore for four value types, restore_job order,
uninstaller hand-off. What it cannot cover: the Windows API calls themselves (ctypes signatures, version resources,
Authenticode, junction attributes). Current v3 Windows behavior is checked by scripts/win_verify_v3.py.
"""
import base64
import ctypes
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


class FakeKey:
    def __init__(self, reg, path):
        self.reg, self.path = reg, path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def make_winreg():
    w = types.ModuleType("winreg")
    w.HKEY_CURRENT_USER, w.HKEY_LOCAL_MACHINE = "HKCU", "HKLM"
    w.KEY_READ, w.KEY_SET_VALUE, w.KEY_WOW64_64KEY, w.KEY_WOW64_32KEY, w.KEY_QUERY_VALUE = 1, 2, 256, 512, 1
    w.REG_SZ, w.REG_EXPAND_SZ, w.REG_BINARY, w.REG_DWORD, w.REG_MULTI_SZ, w.REG_LINK = 1, 2, 3, 4, 7, 6
    w.REG_OPTION_OPEN_LINK = 8
    w.store = {}   # (hive, view, subkey.casefold()) -> {name: (data, type)}; HKCU ignores the view

    def no_more_items():
        exc = OSError("no more")
        exc.winerror = 259
        raise exc

    def norm(hive, sub, access):
        view = 0 if hive == "HKCU" else (512 if access & 512 else 256)
        return (hive, view, sub.casefold().strip("\\"))

    def open_key(hive, sub, reserved=0, access=1):
        base, extra = (hive.path[:2], hive.path[2] + "\\") if isinstance(hive, FakeKey) else ((hive, None), "")
        if isinstance(hive, FakeKey):
            key = (hive.path[0], hive.path[1], (hive.path[2] + "\\" + sub.casefold()).strip("\\"))
        else:
            key = norm(hive, sub, access)
        if key not in w.store:
            raise FileNotFoundError(sub)
        return FakeKey(w, key)

    def enum_key(key, i):
        prefix = key.path[2] + "\\"
        subs = sorted({k[2][len(prefix):].split("\\")[0] for k in w.store
                       if k[:2] == key.path[:2] and k[2].startswith(prefix)})
        if i >= len(subs):
            no_more_items()
        return w.names.get((key.path[0], key.path[1], prefix + subs[i]), subs[i])

    def enum_value(key, i):
        items = list(w.store[key.path].items())
        if i >= len(items):
            no_more_items()
        name, (data, kind) = items[i]
        return name, data, kind

    def query(key, name):
        for n, v in w.store[key.path].items():
            if n.casefold() == name.casefold():
                return v
        raise FileNotFoundError(name)

    def delete(key, name):
        for n in list(w.store[key.path]):
            if n.casefold() == name.casefold():
                del w.store[key.path][n]
                return
        raise FileNotFoundError(name)

    def set_value(key, name, reserved, kind, data):
        w.store[key.path][name] = (data, kind)

    w.names = {}
    w.OpenKey, w.EnumKey, w.EnumValue, w.QueryValueEx = open_key, enum_key, enum_value, query
    w.DeleteValue, w.SetValueEx = delete, set_value
    w.ExpandEnvironmentStrings = lambda s: s.replace("%ProgramFiles%", r"C:\Program Files")

    def add(hive, view, sub, values):
        key = (hive, 0 if hive == "HKCU" else view, sub.casefold())
        w.store[key] = dict(values)
        w.names[key] = sub.split("\\")[-1]
        parts = sub.split("\\")
        for i in range(1, len(parts)):
            inner = (key[0], key[1], "\\".join(parts[:i]).casefold())
            w.store.setdefault(inner, {})
            w.names.setdefault(inner, parts[i - 1])
    w.add = add
    return w


UN = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"


class WinHostLogic(unittest.TestCase):
    def setUp(self):
        self.winreg = make_winreg()
        self._saved = {k: sys.modules.get(k) for k in ("winreg", "uninstallerx.winhost")}
        sys.modules["winreg"] = self.winreg
        sys.modules.pop("uninstallerx.winhost", None)
        import uninstallerx.winhost as winhost
        self.wh = winhost
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        # Linux paths stand in for Windows paths in the file tests.
        self.patches = [mock.patch.object(winhost, "norm_path", lambda p: os.path.normpath(p)),
                        mock.patch.object(winhost, "parent", lambda p: os.path.dirname(os.path.normpath(p))),
                        mock.patch.object(winhost, "alias_problem", lambda p: None),
                        mock.patch.object(winhost, "looks_short", lambda p: "~1" in p)]
        for p in self.patches:
            p.start()
        self.host = winhost.WindowsHost(self.root / "app")

    def tearDown(self):
        for p in self.patches:
            p.stop()
        for k, v in self._saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
        self.tmp.cleanup()

    def _symlink(self, target, link):
        try:
            os.symlink(target, link, target_is_directory=Path(target).is_dir())
        except OSError as exc:
            if sys.platform == "win32" and getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows account lacks the privilege to create symbolic links")
            raise

    # ---------------------------------------------------------------- registry reads
    @unittest.skipUnless(os.name == "nt", "requires Windows sharing modes")
    def test_approved_program_guard_releases_files_before_monitoring(self):
        from uninstallerx.hostapi import ApprovedProgram

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.dat"
            path.write_bytes(b"test data")
            program = ApprovedProgram(str(path), (str(path),), self.host.path_snapshot(str(path)))
            with self.host._pin_program(program):
                self.assertEqual(path.read_bytes(), b"test data")
                with self.assertRaises(PermissionError):
                    with path.open("ab"):
                        pass
            with path.open("ab") as stream:
                stream.write(b"more")

    def test_uninstall_records_cover_hives_and_views_and_skip_noise(self):
        w = self.winreg
        w.add("HKLM", 512, UN + r"\Google Chrome", {"DisplayName": ("Google Chrome", 1), "Publisher": ("Google LLC", 1),
                                                   "InstallLocation": (r"%ProgramFiles%\Google\Chrome\Application", 2)})
        w.add("HKLM", 256, UN + r"\{GUID-1}", {"DisplayName": ("Orbit Studio", 1), "WindowsInstaller": (1, 4)})
        w.add("HKLM", 256, UN + r"\Hidden", {"DisplayName": ("System Part", 1), "SystemComponent": (1, 4)})
        w.add("HKLM", 256, UN + r"\NoName", {"UninstallString": ("x.exe", 1)})
        w.add("HKCU", 0, UN + r"\UserApp", {"DisplayName": ("User App", 1)})
        recs = {(r.hive, r.key_name): r for r in self.host.uninstall_records()}
        self.assertEqual(set(recs), {("HKLM", "Google Chrome"), ("HKLM", "{GUID-1}"), ("HKCU", "UserApp")})
        self.assertEqual(recs[("HKLM", "Google Chrome")].values["InstallLocation"],
                         r"C:\Program Files\Google\Chrome\Application")
        self.assertEqual(recs[("HKLM", "{GUID-1}")].values["WindowsInstaller"], 1)

    def test_uninstall_record_read_failures_are_not_reported_as_no_apps(self):
        w = self.winreg
        w.add("HKLM", 512, UN + r"\First", {"DisplayName": ("First", w.REG_SZ),
                                             "Publisher": ("Vendor", w.REG_SZ)})
        w.add("HKLM", 512, UN + r"\Second", {"DisplayName": ("Second", w.REG_SZ)})
        open_key, enum_key, enum_value = w.OpenKey, w.EnumKey, w.EnumValue

        def root_denied(hive, sub, *args):
            if not isinstance(hive, FakeKey) and sub == UN:
                raise PermissionError("uninstall root denied")
            return open_key(hive, sub, *args)

        with mock.patch.object(w, "OpenKey", root_denied):
            with self.assertRaisesRegex(PermissionError, "uninstall root denied"):
                self.host.uninstall_records()

        def enumeration_interrupted(handle, index):
            if index == 1:
                raise PermissionError("uninstall enumeration interrupted")
            return enum_key(handle, index)

        with mock.patch.object(w, "EnumKey", enumeration_interrupted):
            with self.assertRaisesRegex(PermissionError, "uninstall enumeration interrupted"):
                self.host.uninstall_records()

        def entry_denied(hive, sub, *args):
            if isinstance(hive, FakeKey) and sub == "First":
                raise PermissionError("uninstall entry denied")
            return open_key(hive, sub, *args)

        with mock.patch.object(w, "OpenKey", entry_denied):
            with self.assertRaisesRegex(PermissionError, "uninstall entry denied"):
                self.host.uninstall_records()

        def values_interrupted(handle, index):
            if index == 1:
                raise PermissionError("uninstall values interrupted")
            return enum_value(handle, index)

        with mock.patch.object(w, "EnumValue", values_interrupted):
            with self.assertRaisesRegex(PermissionError, "uninstall values interrupted"):
                self.host.uninstall_records()

        def entry_disappeared(hive, sub, *args):
            if isinstance(hive, FakeKey) and sub == "First":
                raise FileNotFoundError("uninstall entry disappeared")
            return open_key(hive, sub, *args)

        with mock.patch.object(w, "OpenKey", entry_disappeared):
            self.assertEqual([r.display_name for r in self.host.uninstall_records()], ["Second"])

    def test_registry_values_and_subkeys(self):
        self.winreg.add("HKCU", 0, r"Software\Google\Chrome", {"Theme": ("dark", 1)})
        self.assertEqual(self.host.registry_values(r"HKCU\Software\Google\Chrome"), {"Theme": "dark"})
        self.assertIsNone(self.host.registry_values(r"HKCU\Software\Nope"))
        self.assertEqual(self.host.registry_subkeys(r"HKCU\Software"), ["Google"])
        self.assertEqual(self.host.registry_subkeys(r"HKCU\Software\Nope"), [])

    def test_registry_access_denied_is_not_reported_as_empty(self):
        key = r"HKCU\Software\Google\Chrome"
        with mock.patch.object(self.winreg, "OpenKey", side_effect=PermissionError("access denied")):
            with self.assertRaisesRegex(PermissionError, "access denied"):
                self.host.registry_values(key)
            with self.assertRaisesRegex(PermissionError, "access denied"):
                self.host.registry_subkeys(key)

    def test_registry_enumeration_failure_is_not_reported_as_complete(self):
        key = r"HKCU\Software\Vendor\App"
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"First": ("one", 1), "Second": ("two", 1)})
        enum_value, enum_key = self.winreg.EnumValue, self.winreg.EnumKey

        def values(handle, index):
            if index == 1:
                raise PermissionError("value enumeration interrupted")
            return enum_value(handle, index)

        def subkeys(handle, index):
            if index == 1:
                raise PermissionError("subkey enumeration interrupted")
            return enum_key(handle, index)

        self.winreg.add("HKCU", 0, r"Software\Vendor\Other", {})
        with mock.patch.object(self.winreg, "EnumValue", values):
            with self.assertRaisesRegex(PermissionError, "value enumeration interrupted"):
                self.host.registry_values(key)
        with mock.patch.object(self.winreg, "EnumKey", subkeys):
            with self.assertRaisesRegex(PermissionError, "subkey enumeration interrupted"):
                self.host.registry_subkeys(r"HKCU\Software\Vendor")

    def test_value_delete_and_restore_keep_data_and_type(self):
        w = self.winreg
        samples = {"s": ("dark", w.REG_SZ), "d": (5, w.REG_DWORD), "b": (b"\x01\xff", w.REG_BINARY),
                   "m": (["a", "b"], w.REG_MULTI_SZ)}
        w.add("HKCU", 0, r"Software\Silverline Labs\Orbit Studio", samples)
        key = r"HKCU\Software\Silverline Labs\Orbit Studio"
        records = [self.host.delete_registry_value(key, name, "job-1") for name in samples]
        self.assertEqual(self.host.registry_values(key), {})
        self.assertEqual(records[0].original, key + "\\s")
        self.assertEqual(self.host.restore_job("job-1"), [])
        stored = w.store[("HKCU", 0, r"software\silverline labs\orbit studio")]
        self.assertEqual(stored, samples)
        self.assertEqual(self.host.restore_job("job-1"), [f"{r.recovery_id}: restore target already exists: {key}\\{n}"
                                                          for r, n in zip(reversed(records), reversed(list(samples)))])

    # ---------------------------------------------------------------- files
    def test_move_and_restore_file_and_folder(self):
        data = self.root / "data" / "Orbit Studio"
        (data / "Cache").mkdir(parents=True)
        (data / "Cache" / "cache.bin").write_bytes(b"abc")
        log = self.root / "data" / "OrbitStudio-update.log"
        log.write_text("log", encoding="utf-8")
        r1 = self.host.move_to_recovery(str(data), "job-2")
        r2 = self.host.move_to_recovery(str(log), "job-2")
        self.assertFalse(data.exists() or log.exists())
        moved = self.root / "data" / self.wh.RECOVERY_DIR / "job-2"
        self.assertEqual(sorted(p.name for p in moved.iterdir()), ["Orbit Studio", "OrbitStudio-update.log"])
        self.assertNotEqual(r1.recovery_id, r2.recovery_id)
        self.assertEqual(self.host.restore_job("job-2"), [])
        self.assertEqual((data / "Cache" / "cache.bin").read_bytes(), b"abc")
        self.assertEqual(log.read_text(encoding="utf-8"), "log")
        self.assertFalse((self.root / "data" / self.wh.RECOVERY_DIR).exists(), "empty recovery folder left behind")

    def test_recovery_folder_stays_while_it_still_holds_something(self):
        base = self.root / "data"
        base.mkdir()
        for name in ("a.txt", "b.txt", "c.txt"):
            (base / name).write_text(name, encoding="utf-8")
        ra = self.host.move_to_recovery(str(base / "a.txt"), "job-A")
        rb = self.host.move_to_recovery(str(base / "b.txt"), "job-A")
        rc = self.host.move_to_recovery(str(base / "c.txt"), "job-B")
        root = base / self.wh.RECOVERY_DIR
        self.host.restore(ra)
        self.assertTrue((root / "job-A" / "b.txt").is_file(), "job folder removed while an item was still inside")
        self.host.restore(rb)
        self.assertFalse((root / "job-A").exists())
        self.assertTrue((root / "job-B" / "c.txt").is_file(), "another job's folder was touched")
        self.host.restore(rc)
        self.assertFalse(root.exists())
        self.assertEqual(sorted(p.name for p in base.iterdir()), ["a.txt", "b.txt", "c.txt"])

    def test_prune_only_touches_recovery_folders(self):
        other = self.root / "data" / "not-recovery" / "job-A"
        other.mkdir(parents=True)
        self.wh.WindowsHost._prune_recovery(other)
        self.assertTrue(other.is_dir())
        keep = self.root / "data" / self.wh.RECOVERY_DIR / "job-A"
        keep.mkdir(parents=True)
        (keep / "left.txt").write_text("x", encoding="utf-8")
        self.wh.WindowsHost._prune_recovery(keep)
        self.assertTrue((keep / "left.txt").is_file())

    def test_same_name_twice_and_restore_refusing_to_overwrite(self):
        f = self.root / "data" / "notes.txt"
        f.parent.mkdir(parents=True)
        f.write_text("one", encoding="utf-8")
        first = self.host.move_to_recovery(str(f), "job-3")
        f.write_text("two", encoding="utf-8")
        second = self.host.move_to_recovery(str(f), "job-3")
        self.assertNotEqual(first.recovery_id, second.recovery_id)
        f.write_text("three", encoding="utf-8")
        with self.assertRaises(OSError):
            self.host.restore(first)
        self.assertEqual(f.read_text(encoding="utf-8"), "three")
        self.assertEqual(len(self.host.restore_job("job-3")), 2)
        kept = self.root / "data" / self.wh.RECOVERY_DIR / "job-3"
        self.assertEqual(len(list(kept.iterdir())), 2, "unrestored items must stay in the recovery folder")
        self.assertEqual(self.host.restore_job("job-unknown"), ["no recovery journal for job-unknown"])

    def test_failed_move_leaves_a_journal_entry_that_restore_skips(self):
        f = self.root / "data" / "busy.bin"
        f.parent.mkdir(parents=True)
        f.write_bytes(b"x")
        with mock.patch.object(self.wh.os, "rename", side_effect=PermissionError("in use")), \
                mock.patch.object(self.wh.time, "sleep", lambda s: None):
            with self.assertRaises(PermissionError):
                self.host.move_to_recovery(str(f), "job-4")
        self.assertTrue(f.exists())
        self.assertFalse((self.root / "data" / self.wh.RECOVERY_DIR).exists(), "failed move left an empty folder")
        self.assertEqual(self.host.restore_job("job-4"), [])

    def test_journal_flush_failure_stops_move_and_cleans_empty_recovery_folder(self):
        f = self.root / "data" / "notes.bin"
        f.parent.mkdir(parents=True)
        f.write_bytes(b"important")
        with mock.patch.object(self.wh.os, "fsync", side_effect=OSError("disk write failed")):
            with self.assertRaisesRegex(OSError, "disk write failed"):
                self.host.move_to_recovery(str(f), "job-flush-file")
        self.assertEqual(f.read_bytes(), b"important")
        self.assertFalse((self.root / "data" / self.wh.RECOVERY_DIR).exists())
        self.assertFalse((self.root / "app" / ".local" / "recovery" / "job-flush-file.json").exists())
        self.assertFalse((self.root / "app" / ".local" / "recovery" / "job-flush-file.tmp").exists())

    def test_journal_flush_failure_keeps_registry_value(self):
        key = r"HKCU\Software\Vendor\App"
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Theme": ("dark", self.winreg.REG_SZ)})
        with mock.patch.object(self.wh.os, "fsync", side_effect=OSError("disk write failed")):
            with self.assertRaisesRegex(OSError, "disk write failed"):
                self.host.delete_registry_value(key, "Theme", "job-flush-value")
        self.assertEqual(self.host.registry_values(key), {"Theme": "dark"})
        self.assertFalse((self.root / "app" / ".local" / "recovery" / "job-flush-value.json").exists())
        self.assertFalse((self.root / "app" / ".local" / "recovery" / "job-flush-value.tmp").exists())

    def test_rename_is_retried_after_a_sharing_violation(self):
        f = self.root / "data" / "held.bin"
        f.parent.mkdir(parents=True)
        f.write_bytes(b"x")
        real, calls = os.rename, {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] < 3:
                raise PermissionError("sharing violation")
            real(src, dst)

        with mock.patch.object(self.wh.os, "rename", flaky), mock.patch.object(self.wh.time, "sleep", lambda s: None):
            self.host.move_to_recovery(str(f), "job-5")
        self.assertEqual(calls["n"], 3)
        self.assertFalse(f.exists())

    def test_stat_and_list_dir(self):
        d = self.root / "x"
        (d / "sub").mkdir(parents=True)
        (d / "f.txt").write_text("hello", encoding="utf-8")
        self.assertEqual(self.host.stat(str(d)).kind, "dir")
        self.assertEqual(self.host.stat(str(d / "f.txt")).size, 5)
        self.assertIsNone(self.host.stat(str(d / "nope")))
        self.assertEqual(sorted((os.path.basename(i.path), i.kind) for i in self.host.list_dir(str(d))),
                         [("f.txt", "file"), ("sub", "dir")])
        self.assertEqual(self.host.read_text(str(d / "f.txt")), "hello")
        self.assertEqual(len(self.host.sha256(str(d / "f.txt"))), 64)

    def test_list_dir_surfaces_an_unreadable_entry(self):
        class BrokenEntry:
            name = "hidden.docx"

            def stat(self, *, follow_symlinks):
                raise PermissionError("entry cannot be inspected")

        class Scan:
            def __enter__(self):
                return iter([BrokenEntry()])

            def __exit__(self, *args):
                return False

        with mock.patch.object(self.wh.os, "scandir", return_value=Scan()):
            with self.assertRaisesRegex(OSError, "cannot inspect directory entry"):
                self.host.list_dir(str(self.root))

    def test_list_dir_refuses_to_materialize_more_than_its_entry_limit(self):
        folder = self.root / "many"
        folder.mkdir()
        for index in range(3):
            (folder / f"item-{index}").write_bytes(b"x")
        with mock.patch.object(self.wh, "MAX_DIRECTORY_ENTRIES", 2):
            with self.assertRaisesRegex(OSError, "directory entry limit exceeded"):
                self.host.list_dir(str(folder))

    # ---------------------------------------------------------------- patched Windows calls
    def test_known_folders_add_original_desktop_when_redirected(self):
        profile = self.root / "Users" / "u"
        (profile / "Desktop").mkdir(parents=True)
        (profile / "Downloads").mkdir()
        redirected = self.root / "Users" / "u" / "OneDrive" / "Desktop"
        table = {"USERPROFILE": str(profile), "DESKTOP": str(redirected), "DOWNLOADS": str(profile / "Downloads")}
        by_id = {fid: table.get(name) for name, fid in self.wh._KNOWN.items()}

        class Kernel:
            @staticmethod
            def GetTempPathW(n, buf):
                buf.value = "/tmp/SHORT~1/"
                return 1

            @staticmethod
            def GetLongPathNameW(src, buf, n):
                buf.value = "/tmp/long-name/"
                return 1

        with mock.patch.object(self.wh, "_known_folder", lambda fid: by_id.get(fid)), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=Kernel), create=True):
            folders = self.host.known_folders()
        self.assertEqual(folders["DESKTOP_DEFAULT"], str(profile / "Desktop"))
        self.assertNotIn("DOWNLOADS_DEFAULT", folders)
        self.assertEqual(folders["TEMP"], os.path.normpath("/tmp/long-name"))
        self.assertNotIn("PROGRAMS", folders)

    def test_pe_info_tolerates_unreadable_version_data(self):
        f = self.root / "a.exe"
        f.write_bytes(b"MZ")
        with mock.patch.object(self.wh, "_version_strings", side_effect=OSError("bad resource")):
            self.assertEqual(self.host.pe_info(str(f)), self.wh.PeInfo(None, None, None))
        with mock.patch.object(self.wh, "_version_strings", return_value=("DemoMemo Portable", None)), \
                mock.patch.object(self.wh, "_signer", return_value="Google LLC") as signer:
            self.assertEqual(self.host.pe_info(str(f)).product_name, "DemoMemo Portable")
            signer.assert_not_called()
            self.assertEqual(self.host.pe_info(str(f), signature=True).signed_by, "Google LLC")
        self.assertIsNone(self.host.pe_info(str(self.root / "missing.exe")))

    def test_uninstaller_hand_off(self):
        seen = {}

        def run_vendor(argv, **kw):
            seen["argv"], seen["cwd"], seen["timeout"] = argv, kw["cwd"], kw["timeout"]
            seen["target_removed"] = kw["target_removed"]
            kw["on_event"]("uninstaller_started", pid=17, elapsed_s=0.0)
            return types.SimpleNamespace(exit_code=19, state="completed", total_processes=1,
                                         active_processes=0)

        app = self.root / "apps" / "Demo App"
        app.mkdir(parents=True)
        (app / "setup.exe").write_bytes(b"MZ")
        exe = str(app / "setup.exe")
        split_args = lambda c: tuple(c.split())   # stands in for CommandLineToArgvW, used for the arguments only
        target_check = lambda: False
        with mock.patch.object(self.wh, "_system_directory", return_value="/win/System32"), \
                mock.patch.object(self.wh, "_split_command", split_args), \
                mock.patch.object(self.wh, "run_vendor", run_vendor):
            events = []
            result = self.host.run_uninstaller(f'"{exe}" --uninstall --system-level', 600,
                                               on_event=lambda event, **fields: events.append((event, fields)),
                                               target_removed=target_check)
            self.assertEqual(result.exit_code, 19)
            self.assertTrue(result.started)
            self.assertEqual(result.active_processes, 0)
            self.assertEqual(events, [("uninstaller_started", {"pid": 17, "elapsed_s": 0.0})])
            self.assertIs(seen["target_removed"], target_check)
            self.assertEqual(seen["argv"], (exe, "--uninstall", "--system-level"))
            self.assertEqual(str(seen["cwd"]), str(Path("/win/System32")))
            # An unquoted path with a space starts the file the gate checked, not `...\\Demo`.
            (self.root / "apps" / "Demo").write_bytes(b"MZ planted")
            self.host.run_uninstaller(f"{exe} /S", 600)
            self.assertEqual(seen["argv"], (exe, "/S"))
            # Windows Installer removal always uses the system's msiexec, whatever path the record wrote.
            for written in ("MsiExec.exe", r"D:\Windows\System32\msiexec.exe"):
                self.host.run_uninstaller(written + " /X{11111111-2222-3333-4444-555555555555}", 600)
                self.assertEqual(seen["argv"], ("/win/System32\\msiexec.exe",
                                                "/X{11111111-2222-3333-4444-555555555555}"))
            with self.assertRaises(OSError):
                self.host.run_uninstaller(f'"{app / "missing.exe"}" /S', 600)
            with self.assertRaises(OSError):
                self.host.run_uninstaller("no-program-here /S", 600)
        with mock.patch.object(self.wh, "_system_directory", return_value="/win/System32"), \
                mock.patch.object(self.wh, "_split_command", split_args), \
                mock.patch.object(self.wh, "run_vendor", lambda argv, **kw: types.SimpleNamespace(exit_code=None,
                                                                                                state="timed_out",
                                                                                                total_processes=2,
                                                                                                active_processes=1)):
            result = self.host.run_uninstaller(f'"{exe}"', 1)
            self.assertIsNone(result.exit_code)
            self.assertEqual(result.state, "timed_out")
            self.assertTrue(result.started)
            self.assertEqual(result.active_processes, 1)

    def test_uninstaller_launcher_zero_does_not_hide_incomplete_vendor_run(self):
        exe = self.root / "apps" / "setup.exe"
        exe.parent.mkdir()
        exe.write_bytes(b"MZ")
        for state in ("timed_out", "cancelled", "monitor_failed"):
            with self.subTest(state=state), \
                    mock.patch.object(self.wh, "_system_directory", return_value="/win/System32"), \
                    mock.patch.object(self.wh, "_split_command", lambda c: ("x",)), \
                    mock.patch.object(self.wh, "run_vendor", return_value=types.SimpleNamespace(exit_code=0,
                                                                                                   state=state,
                                                                                                   total_processes=2,
                                                                                                   active_processes=1)):
                result = self.host.run_uninstaller(f'"{exe}"', 1)
                self.assertEqual(result.exit_code, 0)
                self.assertEqual(result.state, state)


    # ---------------------------------------------------------------- attacks on the host itself
    # A POSIX symlink stands in for a junction: `_info` reports both as "junction".
    def _journal_file(self, job, entries):
        folder = self.root / "app" / ".local" / "recovery"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{job}.json").write_text(entries if isinstance(entries, str) else json.dumps(entries),
                                            encoding="utf-8")

    def _check_recovery_folder_with_planted_entry(self, planted):
        """A link under the recovery name would redirect the move; a file there would stop it. Neither is touched:
        the item goes to `.uninstallerx-recovery-1` and comes back from there."""
        base = self.root / f"data-{planted}"
        elsewhere = self.root / f"elsewhere-{planted}"
        base.mkdir()
        elsewhere.mkdir()
        (base / "app.txt").write_text("x", encoding="utf-8")
        usual = base / self.wh.RECOVERY_DIR
        if planted == "link":
            self._symlink(elsewhere, usual)
        elif planted == "job-link":
            usual.mkdir()
            self._symlink(elsewhere, usual / "job-1")
        else:
            usual.write_text("planted", encoding="utf-8")
        rec = self.host.move_to_recovery(str(base / "app.txt"), "job-1")
        self.assertEqual(list(elsewhere.iterdir()), [], "the item was sent through the planted link")
        self.assertTrue((base / (self.wh.RECOVERY_DIR + "-1") / "job-1" / "app.txt").is_file(), planted)
        self.assertTrue(os.path.lexists(usual), "the planted entry was removed")
        self.host.restore(rec)
        self.assertEqual((base / "app.txt").read_text(encoding="utf-8"), "x")
        self.assertFalse((base / (self.wh.RECOVERY_DIR + "-1")).exists(), "empty fallback folder left behind")

    def test_recovery_folder_planted_as_a_link_is_not_used(self):
        for planted in ("link", "job-link"):
            with self.subTest(planted=planted):
                self._check_recovery_folder_with_planted_entry(planted)

    def test_recovery_folder_planted_as_a_file_is_not_used(self):
        self._check_recovery_folder_with_planted_entry("file")

    def test_dangling_link_with_the_same_name_in_the_recovery_folder(self):
        base = self.root / "data"
        base.mkdir()
        (base / "app.txt").write_text("x", encoding="utf-8")
        job = base / self.wh.RECOVERY_DIR / "job-1"
        job.mkdir(parents=True)
        self._symlink(self.root / "gone", job / "app.txt")   # exists() is False for it, yet the name is taken
        rec = self.host.move_to_recovery(str(base / "app.txt"), "job-1")
        self.assertTrue((job / "app.txt.1").is_file())
        self.assertTrue(os.path.islink(job / "app.txt"))
        self.host.restore(rec)
        self.assertTrue((base / "app.txt").is_file())

    def test_no_usable_recovery_name_stops_the_move(self):
        base = self.root / "data"
        base.mkdir()
        (base / "app.txt").write_text("x", encoding="utf-8")
        for suffix in ("", *(f"-{i}" for i in range(1, 10))):
            (base / (self.wh.RECOVERY_DIR + suffix)).write_text("planted", encoding="utf-8")
        with self.assertRaises(OSError):
            self.host.move_to_recovery(str(base / "app.txt"), "job-1")
        self.assertTrue((base / "app.txt").is_file())

    def test_folder_above_the_target_swapped_for_a_link_is_refused(self):
        victim = self.root / "real" / "victim"
        (victim / "App").mkdir(parents=True)
        self._symlink(victim, self.root / "link")
        with self.assertRaises(OSError):
            self.host.move_to_recovery(str(self.root / "link" / "App"), "job-1")
        self.assertTrue((victim / "App").is_dir())
        self.assertFalse((victim / self.wh.RECOVERY_DIR).exists(), "a recovery folder was created through the link")

    def test_move_refuses_an_unverifiable_parent_before_creating_recovery(self):
        base = self.root / "data"
        base.mkdir()
        item = base / "app.txt"
        item.write_text("x", encoding="utf-8")
        real_stat = self.host.stat

        def hidden(path):
            if os.path.normcase(path) == os.path.normcase(str(base)):
                return None  # lstat failed even though the folder exists
            return real_stat(path)

        with mock.patch.object(self.host, "stat", side_effect=hidden):
            with self.assertRaisesRegex(OSError, "cannot be verified"):
                self.host.move_to_recovery(str(item), "job-hidden-parent")
        self.assertTrue(item.is_file())
        self.assertFalse((base / self.wh.RECOVERY_DIR).exists())

    def test_a_link_itself_is_still_moved_as_a_link_and_restored(self):
        target, base = self.root / "target", self.root / "data"
        target.mkdir()
        base.mkdir()
        (target / "keep.txt").write_text("k", encoding="utf-8")
        self._symlink(target, base / "link")
        rec = self.host.move_to_recovery(str(base / "link"), "job-1")
        self.assertFalse(os.path.lexists(base / "link"))
        self.assertTrue((target / "keep.txt").is_file())
        self.host.restore(rec)
        self.assertTrue(os.path.islink(base / "link"))

    def test_job_ids_cannot_leave_the_journal_folder(self):
        f = self.root / "data" / "a.txt"
        f.parent.mkdir()
        f.write_text("x", encoding="utf-8")
        self._journal_file("victim", [])
        for bad in ("../recovery/victim", "..", "a/b", "a\\b", "", "job:1", "job 1", "x" * 80, ".hidden", "job-1\n"):
            self.assertEqual(self.host.restore_job(bad), ["invalid job id"], bad)
            with self.assertRaises(OSError, msg=bad):
                self.host.move_to_recovery(str(f), bad)
            with self.assertRaises(OSError, msg=bad):
                self.host.restore_plan(bad)
        self.assertTrue(f.is_file())

    def test_forged_journal_cannot_move_files_outside_the_recovery_shape(self):
        base, rec = self.root / "data", self.wh.RECOVERY_DIR
        (base / rec / "job-9").mkdir(parents=True)
        (base / rec / "job-other").mkdir()
        (self.root / "attacker" / rec / "job-9").mkdir(parents=True)
        (self.root / "system").mkdir()
        files = {"secret": self.root / "victim.txt", "dll": self.root / "attacker" / rec / "job-9" / "evil.dll",
                 "other": base / rec / "job-other" / "x.txt", "name": base / rec / "job-9" / "x.txt"}
        for f in files.values():
            f.write_text("data", encoding="utf-8")
        forged = [
            ("moved_to is any file", str(base / "stolen.txt"), str(files["secret"])),
            ("recovery folder is not beside the original", str(self.root / "system" / "evil.dll"), str(files["dll"])),
            ("another job's folder", str(base / "x.txt"), str(files["other"])),
            ("renamed on the way back", str(base / "autorun.inf"), str(files["name"])),
        ]
        self._journal_file("job-9", [{"recovery_id": f"job-9-{i:012d}", "kind": "path", "original": o, "moved_to": m}
                                     for i, (_, o, m) in enumerate(forged)])
        problems = self.host.restore_job("job-9")
        self.assertEqual(len(problems), len(forged), problems)
        for (why, original, moved) in forged:
            self.assertTrue(os.path.exists(moved), why)
            self.assertFalse(os.path.exists(original), why)

    def test_forged_journal_cannot_restore_through_a_link(self):
        base, rec = self.root / "data", self.wh.RECOVERY_DIR
        victim = self.root / "victim-profile"
        victim.mkdir()
        (victim / "secret.txt").write_text("s", encoding="utf-8")
        (base / rec).mkdir(parents=True)
        self._symlink(victim, base / rec / "job-9")
        self._journal_file("job-9", [{"recovery_id": "job-9-000000000001", "kind": "path",
                                      "original": str(base / "secret.txt"),
                                      "moved_to": str(base / rec / "job-9" / "secret.txt")}])
        self.assertEqual(len(self.host.restore_job("job-9")), 1)
        self.assertTrue((victim / "secret.txt").is_file())
        self.assertFalse((base / "secret.txt").exists(), "a file was pulled out of another folder through a link")

    def test_forged_journal_cannot_write_registry_values_elsewhere(self):
        w = self.winreg
        keys = [("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "evil"),
                ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "evil"),
                ("HKCU", r"Software\Microsoft\Command Processor", "AutoRun"),
                ("HKCU", r"Software\Microsoft", "x"), ("HKCU", r"Software\Classes", "x"),
                ("HKCU", r"Software\Policies\Vendor", "x"), ("HKCU", "Environment", "windir"),
                ("HKCU", "Software", "x"), ("HKCU", r"Software\Vendor\App\Deeper", "x")]
        for hive, sub, _ in keys:
            w.add(hive, 256, sub, {})
        self._journal_file("job-9", [{"recovery_id": f"job-9-{i:012d}", "kind": "value", "key": f"{hive}\\{sub}",
                                      "name": name, "type": 1, "data": "calc.exe", "bytes": False}
                                     for i, (hive, sub, name) in enumerate(keys)])
        problems = self.host.restore_job("job-9")
        self.assertEqual(len(problems), len(keys), problems)
        self.assertTrue(all(not values for values in w.store.values()), "a forged journal entry wrote a registry value")

    def test_journal_entry_naming_another_job_is_not_replayed(self):
        f = self.root / "data" / "notes.txt"
        f.parent.mkdir()
        f.write_text("x", encoding="utf-8")
        rec = self.host.move_to_recovery(str(f), "job-real")
        self._journal_file("job-9", [{"recovery_id": rec.recovery_id, "kind": "path", "original": str(f),
                                      "moved_to": str(f.parent / self.wh.RECOVERY_DIR / "job-real" / "notes.txt")}])
        self.assertEqual(len(self.host.restore_job("job-9")), 1)
        self.assertFalse(f.exists(), "restoring one job replayed an entry of another")
        self.assertEqual(self.host.restore_job("job-real"), [])

    def test_unreadable_journals_are_reported_not_raised(self):
        for i, content in enumerate(("not json", '{"kind": "path"}', "[1, 2]", '[{"kind": "weird", "recovery_id": "x"}]',
                                     '[{"kind": "path", "recovery_id": "job-b3-1", "original": 5, "moved_to": null}]')):
            self._journal_file(f"job-b{i}", content)
            problems = self.host.restore_job(f"job-b{i}")
            self.assertTrue(problems and all(isinstance(x, str) for x in problems), content)

    def test_restore_plan_lists_what_would_come_back(self):
        f = self.root / "data" / "notes.txt"
        f.parent.mkdir()
        f.write_text("x", encoding="utf-8")
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Theme": ("dark", 1)})
        self.host.move_to_recovery(str(f), "job-p")
        self.host.delete_registry_value(r"HKCU\Software\Vendor\App", "Theme", "job-p")
        self.assertEqual(self.host.restore_plan("job-p"), [r"HKCU\Software\Vendor\App\Theme", str(f)])
        with self.assertRaises(OSError):
            self.host.restore_plan("job-none")

    def test_restore_refuses_targets_added_after_approval(self):
        folder = self.root / "data"
        folder.mkdir()
        first, later = folder / "first.txt", folder / "later.txt"
        first.write_text("first", encoding="utf-8")
        later.write_text("later", encoding="utf-8")
        self.host.move_to_recovery(str(first), "job-stale")
        approved = self.host.restore_plan("job-stale")
        self.host.move_to_recovery(str(later), "job-stale")
        events = []
        problems = self.host.restore_job("job-stale", on_event=lambda event, **fields: events.append((event, fields)),
                                         expected_targets=approved)
        self.assertEqual(problems, ["restore targets changed after approval; no items restored"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "restore_plan_changed")
        self.assertEqual((events[0][1]["expected_count"], events[0][1]["actual_count"]), (1, 2))
        self.assertNotIn("first.txt", repr(events))
        self.assertNotIn("later.txt", repr(events))
        self.assertFalse(first.exists())
        self.assertFalse(later.exists())

    def test_restore_snapshot_accepts_unchanged_multi_entry_journal(self):
        folder = self.root / "data"
        folder.mkdir()
        files = [folder / "a.txt", folder / "b.txt"]
        for f in files:
            f.write_text(f.name, encoding="utf-8")
            self.host.move_to_recovery(str(f), "job-full-snapshot")
        targets, snapshot = self.host.restore_plan_snapshot("job-full-snapshot")
        self.assertEqual(targets, [str(files[1]), str(files[0])])
        self.assertEqual(self.host.restore_job("job-full-snapshot", expected_targets=targets,
                                               expected_snapshot=snapshot), [])
        self.assertTrue(all(f.is_file() for f in files))

    def test_restore_snapshot_refuses_same_target_with_changed_moved_file_or_id(self):
        folder = self.root / "data"
        folder.mkdir()
        for suffix in ("moved_to", "recovery_id"):
            job = f"job-changed-{suffix}"
            f = folder / f"{suffix}.txt"
            f.write_text("approved data", encoding="utf-8")
            self.host.move_to_recovery(str(f), job)
            targets, snapshot = self.host.restore_plan_snapshot(job)
            journal = self.root / "app" / ".local" / "recovery" / f"{job}.json"
            entry = json.loads(journal.read_text(encoding="utf-8"))[0]
            original_kept = Path(entry["moved_to"])
            if suffix == "moved_to":
                alternate = original_kept.with_name(original_kept.name + ".1")
                alternate.write_text("different data", encoding="utf-8")
                entry["moved_to"] = str(alternate)
            else:
                entry["recovery_id"] = f"{job}-ffffffffffff"
            self._journal_file(job, [entry])
            events = []
            problems = self.host.restore_job(job, expected_targets=targets, expected_snapshot=snapshot,
                                             on_event=lambda event, **fields: events.append((event, fields)))
            self.assertEqual(problems, ["restore journal changed after approval; no items restored"])
            self.assertEqual([e for e, _ in events], ["restore_snapshot_changed"])
            self.assertFalse(f.exists())
            self.assertEqual(original_kept.read_text(encoding="utf-8"), "approved data")

    def test_restore_snapshot_refuses_same_target_with_changed_registry_data(self):
        key = r"HKCU\Software\Vendor\App"
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Theme": ("dark", self.winreg.REG_SZ)})
        self.host.delete_registry_value(key, "Theme", "job-changed-data")
        targets, snapshot = self.host.restore_plan_snapshot("job-changed-data")
        journal = self.root / "app" / ".local" / "recovery" / "job-changed-data.json"
        entry = json.loads(journal.read_text(encoding="utf-8"))[0]
        entry["data"] = "wrong value"
        self._journal_file("job-changed-data", [entry])
        problems = self.host.restore_job("job-changed-data", expected_targets=targets, expected_snapshot=snapshot)
        self.assertEqual(problems, ["restore journal changed after approval; no items restored"])
        self.assertEqual(self.host.registry_values(key), {})

    def test_restore_plan_change_audit_failure_still_prevents_mutation(self):
        folder = self.root / "data"
        folder.mkdir()
        first, later = folder / "first.txt", folder / "later.txt"
        first.write_text("first", encoding="utf-8")
        later.write_text("later", encoding="utf-8")
        self.host.move_to_recovery(str(first), "job-stale-audit")
        approved = self.host.restore_plan("job-stale-audit")
        self.host.move_to_recovery(str(later), "job-stale-audit")

        def broken(event, **fields):
            raise OSError("audit unavailable")

        problems = self.host.restore_job("job-stale-audit", on_event=broken, expected_targets=approved)
        self.assertEqual(problems[0], "restore targets changed after approval; no items restored")
        self.assertIn("restore audit failed", problems[1])
        self.assertFalse(first.exists())
        self.assertFalse(later.exists())

    def test_restore_uses_the_entry_recorded_at_attempt_even_if_journal_changes(self):
        folder = self.root / "data"
        folder.mkdir()
        first, later = folder / "first.txt", folder / "later.txt"
        first.write_text("first", encoding="utf-8")
        later.write_text("later", encoding="utf-8")
        first_record = self.host.move_to_recovery(str(first), "job-snapshot")
        self.host.move_to_recovery(str(later), "job-snapshot")
        journal = self.root / "app" / ".local" / "recovery" / "job-snapshot.json"
        first_entry, later_entry = json.loads(journal.read_text(encoding="utf-8"))
        journal.write_text(json.dumps([first_entry]), encoding="utf-8")
        events = []

        def swap_after_attempt(event, **fields):
            events.append((event, fields["target"]))
            if event == "restore_attempt":
                journal.write_text(json.dumps([later_entry | {"recovery_id": first_record.recovery_id}]),
                                   encoding="utf-8")

        problems = self.host.restore_job("job-snapshot", on_event=swap_after_attempt,
                                         expected_targets=[str(first)])
        self.assertEqual(problems, [])
        self.assertEqual(events, [("restore_attempt", str(first)), ("restore_outcome", str(first))])
        self.assertTrue(first.is_file())
        self.assertFalse(later.exists())

    def test_restore_events_trace_targets_without_recording_value_data(self):
        f = self.root / "data" / "notes.txt"
        f.parent.mkdir()
        f.write_text("notes", encoding="utf-8")
        key = r"HKCU\Software\Vendor\App"
        secret = "private-token-123"
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Token": (secret, self.winreg.REG_SZ)})
        self.host.move_to_recovery(str(f), "job-events")
        self.host.delete_registry_value(key, "Token", "job-events")
        events = []

        def record(event, **fields):
            events.append((event, fields))

        self.assertEqual(self.host.restore_job("job-events", on_event=record), [])
        self.assertEqual([e for e, _ in events], ["restore_attempt", "restore_outcome",
                                                   "restore_attempt", "restore_outcome"])
        self.assertEqual([fields["target"] for event, fields in events if event == "restore_attempt"],
                         [key + r"\Token", str(f)])
        self.assertTrue(all(fields["original_job_id"] == "job-events" for _, fields in events))
        self.assertTrue(all(fields.get("ok") is True for event, fields in events if event == "restore_outcome"))
        self.assertNotIn(secret, repr(events), "registry value data leaked into restore audit events")
        self.assertTrue(f.is_file())
        self.assertEqual(self.host.registry_values(key), {"Token": secret})

    def test_restore_audit_failure_before_change_stops_every_restore(self):
        base = self.root / "data"
        base.mkdir()
        files = [base / "a.txt", base / "b.txt"]
        for f in files:
            f.write_text("x", encoding="utf-8")
            self.host.move_to_recovery(str(f), "job-audit-fail")

        def broken(event, **fields):
            raise OSError("audit unavailable")

        problems = self.host.restore_job("job-audit-fail", on_event=broken)
        self.assertEqual(len(problems), 1)
        self.assertIn("restore audit failed before the change", problems[0])
        self.assertTrue(all(not f.exists() for f in files), "restore continued after audit failed")
        self.assertEqual(self.host.restore_job("job-audit-fail"), [])
        self.assertTrue(all(f.is_file() for f in files))

    def test_restore_failure_emits_outcome_without_registry_value_data(self):
        key = r"HKCU\Software\Vendor\App"
        secret = "private-token-123"
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Token": (secret, self.winreg.REG_SZ)})
        self.host.delete_registry_value(key, "Token", "job-conflict")
        self.winreg.add("HKCU", 0, r"Software\Vendor\App", {"Token": ("newer-value", self.winreg.REG_SZ)})
        events = []

        def record(event, **fields):
            events.append((event, fields))

        problems = self.host.restore_job("job-conflict", on_event=record)
        self.assertEqual(len(problems), 1)
        self.assertEqual([event for event, _ in events], ["restore_attempt", "restore_outcome"])
        self.assertEqual(events[1][1]["target"], key + r"\Token")
        self.assertIs(events[1][1]["ok"], False)
        self.assertIn("restore target already exists", events[1][1]["error"])
        self.assertNotIn(secret, repr(events))
        self.assertEqual(self.host.registry_values(key), {"Token": "newer-value"})

    def test_signature_helper_ignores_the_callers_environment(self):
        seen = {}

        class Kernel:
            @staticmethod
            def GetSystemDirectoryW(buf, n):
                buf.value = r"C:\Windows\System32"
                return len(buf.value)

        def fake_run(argv, **kw):
            seen.update(argv=argv, **kw)
            return types.SimpleNamespace(returncode=seen.get("code", 0), stdout=seen.get("out", b"R29vZ2xlIExMQw==\r\n"))

        hostile = {"SystemRoot": r"C:\Evil", "windir": r"C:\Evil", "Path": r"C:\Evil", "COR_ENABLE_PROFILING": "1",
                   "COR_PROFILER_PATH": r"C:\Evil\p.dll", "CORECLR_PROFILER": "{x}", "COMPlus_Version": "evil",
                   "DOTNET_STARTUP_HOOKS": r"C:\Evil\h.dll", "__COMPAT_LAYER": "RunAsInvoker",
                   "PSModulePath": r"C:\Users\me\Documents\WindowsPowerShell\Modules", "__PSLockdownPolicy": "4"}
        with mock.patch.dict(os.environ, hostile), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=Kernel), create=True), \
                mock.patch.object(self.wh.subprocess, "CREATE_NO_WINDOW", 0, create=True), \
                mock.patch.object(self.wh.subprocess, "run", fake_run):
            self.assertEqual(self.wh._signer(r"C:\Apps\x.exe"), "Google LLC")
            env = seen["env"]
            self.assertTrue(seen["argv"][0].startswith(r"C:\Windows\System32"), seen["argv"][0])
            self.assertIn(r"Microsoft.PowerShell.Security\Get-AuthenticodeSignature", seen["argv"][-1])
            self.assertIn("Import-Module -Name ($PSHOME", seen["argv"][-1])
            self.assertEqual(env["UX_INSPECT"], r"C:\Apps\x.exe")
            self.assertEqual(len({k.upper() for k in env}), len(env), "a variable appears twice under two spellings")
            self.assertFalse([k for k in env if k.startswith(("COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "__"))])
            self.assertFalse([k for k, v in env.items() if "Evil" in v or "Documents" in v], env)
            self.assertTrue(env["PSMODULEPATH"].startswith(r"C:\Windows\System32"))
            self.assertIn("ToBase64String", seen["argv"][-1])
            # the name travels as Base64 of UTF-8, so a Korean console code page cannot garble it
            seen["out"] = base64.b64encode("주식회사 예시".encode("utf-8")) + b"\r\n"
            self.assertEqual(self.wh._signer(r"C:\Apps\x.exe"), "주식회사 예시")
            for bad in (b"Google LLC\r\n", b"\xc1\xd6\xbd\xc4", b"", b"!!!!"):   # not what the script prints
                seen["out"] = bad
                self.assertIsNone(self.wh._signer(r"C:\Apps\x.exe"), bad)
            seen["out"], seen["code"] = b"R29vZ2xlIExMQw==", 1   # the helper failed: no name, treated as unsigned
            self.assertIsNone(self.wh._signer(r"C:\Apps\x.exe"))

    def test_signature_helper_needs_the_system_folder_from_windows(self):
        class Kernel:
            @staticmethod
            def GetSystemDirectoryW(buf, n):
                return 0

        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\Evil"}), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=Kernel), create=True), \
                mock.patch.object(self.wh.subprocess, "run", side_effect=AssertionError("must not start anything")):
            self.assertIsNone(self.wh._signer(r"C:\Apps\x.exe"))

    def test_every_redirecting_reparse_point_counts_as_a_link(self):
        import stat as stat_mod
        info = self.wh.WindowsHost._info
        reparse = stat_mod.FILE_ATTRIBUTE_REPARSE_POINT

        def st(tag, mode, attrs=reparse):
            return types.SimpleNamespace(st_file_attributes=attrs, st_reparse_tag=tag, st_mode=mode, st_size=3)

        for tag in (0xA0000003, 0xA000000C, 0xA000001D, 0xA0000019, 0xA0000027):   # junction, symlink, WSL, global, WCI
            self.assertEqual(info("/nowhere/x", st(tag, stat_mod.S_IFDIR)).kind, "junction", hex(tag))
        self.assertEqual(info("/nowhere/x", st(0x9000001A, stat_mod.S_IFDIR)).kind, "dir")    # OneDrive placeholder
        self.assertEqual(info("/nowhere/x", st(0x8000001B, stat_mod.S_IFREG)).kind, "file")   # app execution alias
        self.assertEqual(info("/nowhere/x", st(0, stat_mod.S_IFDIR, attrs=0)).kind, "dir")
        # On Windows os.readlink raises ValueError for a redirecting tag that is neither symlink nor junction
        # (a WSL symlink). Such an entry is still a link, and one of them must not end the whole job.
        with mock.patch.object(self.wh.os, "readlink", side_effect=ValueError("not a symbolic link")):
            wsl_link = info("/nowhere/x", st(0xA000001D, stat_mod.S_IFDIR))
        self.assertEqual((wsl_link.kind, wsl_link.link_target), ("junction", None))

    def test_link_still_scans_when_readlink_rejects_its_tag(self):
        d = self.root / "scan"
        d.mkdir()
        self._symlink(self.root, d / "link")
        with mock.patch.object(self.wh.os, "readlink", side_effect=ValueError("not a symbolic link")):
            self.assertEqual([(os.path.basename(i.path), i.kind) for i in self.host.list_dir(str(d))], [("link", "junction")])
            self.assertEqual(self.host.stat(str(d / "link")).kind, "junction")

    def test_admin_written_records_come_first_and_the_total_is_capped(self):
        w = self.winreg
        w.add("HKLM", 256, UN + r"\Real App", {"DisplayName": ("Real App", 1)})
        for i in range(20):
            w.add("HKCU", 0, UN + rf"\Flood{i:02d}", {"DisplayName": (f"Flood {i}", 1)})
        with mock.patch.object(self.wh, "MAX_RECORDS", 5):
            recs = self.host.uninstall_records()
        self.assertEqual(len(recs), 5)
        self.assertEqual((recs[0].hive, recs[0].key_name), ("HKLM", "Real App"))

    def test_own_folder_is_reported_as_a_known_folder(self):
        inside = lambda path, root: os.path.commonpath([os.path.normpath(path), os.path.normpath(root)]) == os.path.normpath(root)
        profile = self.root / "Users" / "u"
        (profile / "Desktop").mkdir(parents=True)
        table = {"USERPROFILE": str(profile), "DESKTOP": str(profile / "Desktop")}
        by_id = {fid: table.get(name) for name, fid in self.wh._KNOWN.items()}
        kernel = types.SimpleNamespace(GetTempPathW=lambda n, buf: 0)
        with mock.patch.object(self.wh, "_known_folder", lambda fid: by_id.get(fid)), \
                mock.patch.object(self.wh, "is_within", inside), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=kernel), create=True):
            self.assertEqual(self.host.known_folders()["SELF"], str(self.root / "app"))
            # a program started from a folder that holds the profile gets no SELF: it would protect everything
            self.assertNotIn("SELF", self.wh.WindowsHost(self.root).known_folders())

    def test_canonical_path_and_product_lookup_degrade_safely_without_windows(self):
        d = self.root / "x"
        d.mkdir()
        self.assertEqual(self.host.canonical_path(str(d)), str(d))
        self.assertIsNone(self.host.canonical_path(str(d / "missing")))
        self.assertIsNone(self.host.msi_product_name("{11111111-2222-3333-4444-555555555555}"))


    # ---------------------------------------------------------------- findings of the independent review
    def test_registry_key_that_is_a_link_is_reported_and_not_changed_through(self):
        w = self.winreg
        w.add("HKCU", 0, r"Software\DemoMemo", {"SymbolicLinkValue": (r"\Registry\User\S-1-5-21\Software\Other", w.REG_LINK),
                                                "x": ("1", 1)})
        w.add("HKCU", 0, r"Software\Plain\App", {"Theme": ("dark", 1)})
        self.assertTrue(self.host.registry_link(r"HKCU\Software\DemoMemo"))
        self.assertTrue(self.host.registry_link(r"HKCU\Software\DemoMemo\Below"), "a key below a link")
        self.assertFalse(self.host.registry_link(r"HKCU\Software\Plain\App"))
        self.assertFalse(self.host.registry_link(r"HKCU\Software\Missing"))
        with self.assertRaises(OSError):
            self.host.delete_registry_value(r"HKCU\Software\DemoMemo", "x", "job-1")
        self.assertIn("x", w.store[("HKCU", 0, r"software\demomemo")])
        self.host.delete_registry_value(r"HKCU\Software\Plain\App", "Theme", "job-1")   # plain keys work as before
        self.assertEqual(self.host.registry_values(r"HKCU\Software\Plain\App"), {})

    def test_restore_refuses_registry_key_changed_to_a_link(self):
        w = self.winreg
        key = r"HKCU\Software\DemoMemo"
        w.add("HKCU", 0, r"Software\DemoMemo", {"Theme": ("dark", w.REG_SZ)})
        record = self.host.delete_registry_value(key, "Theme", "job-link-restore")
        w.store[("HKCU", 0, r"software\demomemo")]["SymbolicLinkValue"] = (
            r"\Registry\User\S-1-5-21\Software\Other", w.REG_LINK)
        with self.assertRaisesRegex(OSError, "link"):
            self.host.restore(record)
        self.assertNotIn("Theme", w.store[("HKCU", 0, r"software\demomemo")])

    def test_restore_refuses_registry_key_below_an_ancestor_link(self):
        w = self.winreg
        key = r"HKCU\Software\Vendor\App"
        w.add("HKCU", 0, r"Software\Vendor\App", {"Theme": ("dark", w.REG_SZ)})
        record = self.host.delete_registry_value(key, "Theme", "job-ancestor-link")
        w.store[("HKCU", 0, r"software\vendor")]["SymbolicLinkValue"] = (
            r"\Registry\User\S-1-5-21\Software\Other", w.REG_LINK)
        with self.assertRaisesRegex(OSError, "link"):
            self.host.restore(record)
        self.assertNotIn("Theme", w.store[("HKCU", 0, r"software\vendor\app")])

    def test_key_name_with_a_slash_is_opened_as_written(self):
        w = self.winreg
        w.add("HKCU", 0, r"Software\Microsoft\Windows\CurrentVersion\Run", {"SecurityHealth": ("systray.exe", 1)})
        w.add("HKCU", 0, r"Software\Microsoft\Windows/CurrentVersion/Run", {"planted": ("1", 1)})
        self.assertEqual(self.host.registry_values(r"HKCU\Software\Microsoft\Windows/CurrentVersion/Run"), {"planted": "1"})
        self.host.delete_registry_value(r"HKCU\Software\Microsoft\Windows/CurrentVersion/Run", "planted", "job-1")
        self.assertEqual(self.host.registry_values(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
                         {"SecurityHealth": "systray.exe"})

    def test_temp_outside_local_appdata_is_replaced(self):
        profile = self.root / "Users" / "u"
        local = profile / "AppData" / "Local"
        (local / "Temp").mkdir(parents=True)
        table = {"USERPROFILE": str(profile), "LOCALAPPDATA": str(local)}
        by_id = {fid: table.get(name) for name, fid in self.wh._KNOWN.items()}

        def kernel(temp):
            def get_temp(n, buf):
                buf.value = temp
                return 1
            return types.SimpleNamespace(GetTempPathW=get_temp, GetLongPathNameW=lambda src, buf, n: 0)

        for temp, expected in ((str(profile) + "/", str(local / "Temp")), (str(self.root / "elsewhere"), str(local / "Temp")),
                               (str(local / "Temp") + "/", str(local / "Temp"))):
            host = self.wh.WindowsHost(self.root / "app")
            with mock.patch.object(self.wh, "_known_folder", lambda fid: by_id.get(fid)), \
                    mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=kernel(temp)), create=True):
                self.assertEqual(host.known_folders().get("TEMP"), expected, temp)
        (local / "Temp").rmdir()
        host = self.wh.WindowsHost(self.root / "app")
        with mock.patch.object(self.wh, "_known_folder", lambda fid: by_id.get(fid)), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=kernel(str(profile))), create=True):
            self.assertNotIn("TEMP", host.known_folders(), "a TEMP set to the profile was accepted")

    def test_short_name_the_system_could_not_resolve_is_not_canonical(self):
        d = self.root / "PROGRA~1"
        d.mkdir()
        class Kernel:
            @staticmethod
            def GetLongPathNameW(src, buf, n):
                return 0

        with mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=Kernel), create=True):
            self.assertIsNone(self.host.canonical_path(str(d)))

    def test_process_environment_is_cleaned_when_a_host_is_made(self):
        class Kernel:
            @staticmethod
            def GetSystemDirectoryW(buf, n):
                buf.value = "/win/System32"
                return len(buf.value)

        hostile = {"COR_PROFILER_PATH": "/evil/p.dll", "COR_ENABLE_PROFILING": "1", "DOTNET_STARTUP_HOOKS": "/evil/h.dll",
                   "COMPlus_Version": "x", "__COMPAT_LAYER": "RunAsInvoker", "KEEP_ME": "1", "SystemRoot": "/evil"}
        with mock.patch.dict(os.environ, hostile), \
                mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=Kernel), create=True), \
                mock.patch.object(self.wh, "_known_folder", lambda fid: "/pf" if fid == self.wh._KNOWN["PROGRAMFILES"] else None):
            self.wh.WindowsHost(self.root / "app2")
            left = [k for k in os.environ if k.upper().startswith(("COR_", "DOTNET_", "COMPLUS_", "__COMPAT"))]
            self.assertEqual(left, [])
            self.assertEqual((os.environ["KEEP_ME"], os.environ["SystemRoot"], os.environ["windir"]), ("1", "/win", "/win"))
            self.assertEqual(os.environ["ProgramFiles"], "/pf")

    def test_signature_script_checks_the_chain_in_the_machine_store(self):
        script = self.wh._SIGNER_SCRIPT
        self.assertIn("X509Chain]::new($true)", script)
        self.assertIn("IgnoreNotTimeValid", script)
        self.assertNotIn("New-Object", script, "a cmdlet from a module that is loaded by search path")

    def test_permanent_delete_stops_when_tree_grows_after_review(self):
        folder = self.root / "appdata" / "Product"
        folder.mkdir(parents=True)
        original = folder / "owned.bin"
        original.write_bytes(b"owned")
        expected = self.host.path_snapshot(str(folder), deep=True)
        self.assertEqual(expected.entry_count, 2)
        snapshot = self.host.path_snapshot
        calls = []
        injected = False

        def grow_after_first_check(path, *, deep=False, _deadline=None):
            nonlocal injected
            calls.append((path, deep))
            result = snapshot(path, deep=deep, _deadline=_deadline)
            if path == str(folder) and not deep and not injected:
                injected = True
                for index in range(50):
                    (folder / f"new-{index:03}.bin").write_bytes(b"new")
            return result

        with mock.patch.object(self.host, "path_snapshot", side_effect=grow_after_first_check):
            with self.assertRaisesRegex(OSError, "grew beyond reviewed snapshot"):
                self.host.delete_path_permanent(str(folder), expected)
        self.assertTrue(original.is_file())
        self.assertEqual(len(list(folder.iterdir())), 51)
        # The second traversal rejects the extra entries before hashing or
        # retaining the attacker's full tree in memory.
        self.assertLessEqual(len(calls), expected.entry_count)

    def test_v3_snapshot_rejects_large_file_before_hashing(self):
        target = self.root / "oversized.bin"
        with target.open("wb") as stream:
            stream.truncate(self.wh.V3_SNAPSHOT_MAX_BYTES + 1)
        with mock.patch("builtins.open", side_effect=AssertionError("must not read oversized file")):
            with self.assertRaisesRegex(OSError, "exceeds 512 MiB"):
                self.host.path_snapshot(str(target))
        self.assertTrue(target.is_file())

    def test_v3_delete_fails_closed_when_hash_stream_exceeds_time_limit(self):
        folder = self.root / "appdata" / "Product"
        folder.mkdir(parents=True)
        target = folder / "cache.bin"
        target.write_bytes(b"x" * (2 * 1024 * 1024))
        expected = self.host.path_snapshot(str(folder), deep=True)
        real_open = open
        clock = {"now": 0.0}

        class SlowReader:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.stream.close()

            def fileno(self):
                return self.stream.fileno()

            def read(self, size):
                data = self.stream.read(size)
                if data:
                    clock["now"] += 31.0
                return data

        def slow_open(path, mode="r", *args, **kwargs):
            stream = real_open(path, mode, *args, **kwargs)
            return SlowReader(stream) if str(path) == str(target) and mode == "rb" else stream

        with mock.patch.object(self.wh.time, "monotonic", side_effect=lambda: clock["now"]), \
                mock.patch("builtins.open", side_effect=slow_open):
            with self.assertRaisesRegex(OSError, "snapshot time limit exceeded"):
                self.host.delete_path_permanent(str(folder), expected)
        self.assertTrue(target.is_file())
        self.assertTrue(folder.is_dir())

    def test_permanent_delete_uses_one_tree_hash_pass_and_leaf_rechecks(self):
        folder = self.root / "appdata" / "Product"
        folder.mkdir(parents=True)
        files = [folder / f"cache-{i}.bin" for i in range(4)]
        for target in files:
            target.write_bytes(b"cache" * 4096)
        expected = self.host.path_snapshot(str(folder), deep=True)
        digest = self.host._v3_file_digest
        reads = []

        def count_reads(path, before, *, deadline):
            reads.append(path)
            return digest(path, before, deadline=deadline)

        with mock.patch.object(self.host, "_v3_file_digest", side_effect=count_reads):
            self.host.delete_path_permanent(str(folder), expected)
        self.assertFalse(folder.exists())
        self.assertEqual(len(reads), 2 * len(files))
        for target in files:
            self.assertEqual(reads.count(str(target)), 2)

    def test_permanent_delete_rejects_content_changed_during_tree_check(self):
        folder = self.root / "appdata" / "Product"
        folder.mkdir(parents=True)
        target = folder / "cache.bin"
        target.write_bytes(b"owned")
        expected = self.host.path_snapshot(str(folder), deep=True)
        snapshot = self.host.path_snapshot
        changed = False

        def change_after_root_check(path, *, deep=False, _deadline=None):
            nonlocal changed
            result = snapshot(path, deep=deep, _deadline=_deadline)
            if path == str(folder) and not changed:
                changed = True
                target.write_bytes(b"other")
            return result

        with mock.patch.object(self.host, "path_snapshot", side_effect=change_after_root_check):
            with self.assertRaisesRegex(OSError, "directory changed before deletion"):
                self.host.delete_path_permanent(str(folder), expected)
        self.assertEqual(target.read_bytes(), b"other")

    def test_permanent_delete_rechecks_leaf_changed_after_tree_check(self):
        folder = self.root / "appdata" / "Product"
        folder.mkdir(parents=True)
        target = folder / "cache.bin"
        target.write_bytes(b"owned")
        expected = self.host.path_snapshot(str(folder), deep=True)
        snapshot = self.host.path_snapshot
        changed = False

        def change_after_leaf_capture(path, *, deep=False, _deadline=None):
            nonlocal changed
            result = snapshot(path, deep=deep, _deadline=_deadline)
            if path == str(target) and not changed:
                changed = True
                target.write_bytes(b"other")
            return result

        with mock.patch.object(self.host, "path_snapshot", side_effect=change_after_leaf_capture):
            with self.assertRaisesRegex(OSError, "file changed during deletion"):
                self.host.delete_path_permanent(str(folder), expected)
        self.assertEqual(target.read_bytes(), b"other")

    def test_permanent_delete_rechecks_nested_folder_after_first_enumeration(self):
        folder = self.root / "appdata" / "Product"
        nested = folder / "Cache"
        nested.mkdir(parents=True)
        target = nested / "owned.bin"
        target.write_bytes(b"owned")
        expected = self.host.path_snapshot(str(folder), deep=True)
        snapshot = self.host.path_snapshot
        added = nested / "late.bin"

        def add_after_leaf_capture(path, *, deep=False, _deadline=None):
            result = snapshot(path, deep=deep, _deadline=_deadline)
            if path == str(target) and not added.exists():
                added.write_bytes(b"late")
            return result

        with mock.patch.object(self.host, "path_snapshot", side_effect=add_after_leaf_capture):
            with self.assertRaisesRegex(OSError, "directory changed before deletion"):
                self.host.delete_path_permanent(str(folder), expected)
        self.assertTrue(target.is_file())
        self.assertTrue(added.is_file())


if __name__ == "__main__":
    unittest.main()
