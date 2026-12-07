"""Runs the Python logic of winhost.py on Linux with a fake `winreg` and patched Windows calls.

What this covers: record enumeration across hives and views, value expansion, known-folder assembly, the recovery
journal, move/restore of files and folders, registry value delete/restore for four value types, restore_job order,
uninstaller hand-off. What it cannot cover: the Windows API calls themselves (ctypes signatures, version resources,
Authenticode, junction attributes). Those are checked on Windows by scripts/win_verify.py.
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
            raise OSError("no more")
        return w.names.get((key.path[0], key.path[1], prefix + subs[i]), subs[i])

    def enum_value(key, i):
        items = list(w.store[key.path].items())
        if i >= len(items):
            raise OSError("no more")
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

    # ---------------------------------------------------------------- registry reads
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

    def test_registry_values_and_subkeys(self):
        self.winreg.add("HKCU", 0, r"Software\Google\Chrome", {"Theme": ("dark", 1)})
        self.assertEqual(self.host.registry_values(r"HKCU\Software\Google\Chrome"), {"Theme": "dark"})
        self.assertIsNone(self.host.registry_values(r"HKCU\Software\Nope"))
        self.assertEqual(self.host.registry_subkeys(r"HKCU\Software"), ["Google"])
        self.assertEqual(self.host.registry_subkeys(r"HKCU\Software\Nope"), [])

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
        self.assertEqual(folders["TEMP"], "/tmp/long-name")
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
            return types.SimpleNamespace(exit_code=19, state="completed")

        app = self.root / "apps" / "Demo App"
        app.mkdir(parents=True)
        (app / "setup.exe").write_bytes(b"MZ")
        exe = str(app / "setup.exe")
        split_args = lambda c: tuple(c.split())   # stands in for CommandLineToArgvW, used for the arguments only
        with mock.patch.object(self.wh, "_split_command", split_args), mock.patch.object(self.wh, "run_vendor", run_vendor):
            self.assertEqual(self.host.run_uninstaller(f'"{exe}" --uninstall --system-level', 600).exit_code, 19)
            self.assertEqual(seen["argv"], (exe, "--uninstall", "--system-level"))
            self.assertEqual(str(seen["cwd"]), str(app))
            # An unquoted path with a space starts the file the gate checked, not `...\\Demo`.
            (self.root / "apps" / "Demo").write_bytes(b"MZ planted")
            self.host.run_uninstaller(f"{exe} /S", 600)
            self.assertEqual(seen["argv"], (exe, "/S"))
            # Windows Installer removal always uses the system's msiexec, whatever path the record wrote.
            with mock.patch.object(self.host, "known_folders", lambda: {"SYSTEM32": "/win/System32"}):
                for written in ("MsiExec.exe", r"D:\Windows\System32\msiexec.exe"):
                    self.host.run_uninstaller(written + " /X{11111111-2222-3333-4444-555555555555}", 600)
                    self.assertEqual(seen["argv"], ("/win/System32\\msiexec.exe",
                                                    "/X{11111111-2222-3333-4444-555555555555}"))
            with self.assertRaises(OSError):
                self.host.run_uninstaller(f'"{app / "missing.exe"}" /S', 600)
            with self.assertRaises(OSError):
                self.host.run_uninstaller("no-program-here /S", 600)
        with mock.patch.object(self.wh, "_split_command", split_args), \
                mock.patch.object(self.wh, "run_vendor", lambda argv, **kw: types.SimpleNamespace(exit_code=None,
                                                                                                state="timed_out")):
            self.assertEqual(self.host.run_uninstaller(f'"{exe}"', 1).exit_code, -1)


    # ---------------------------------------------------------------- attacks on the host itself
    # A POSIX symlink stands in for a junction: `_info` reports both as "junction".
    def _journal_file(self, job, entries):
        folder = self.root / "app" / ".local" / "recovery"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{job}.json").write_text(entries if isinstance(entries, str) else json.dumps(entries),
                                            encoding="utf-8")

    def test_recovery_folder_planted_as_a_link_or_file_is_not_used(self):
        """A link under the recovery name would redirect the move; a file there would stop it. Neither is touched:
        the item goes to `.uninstallerx-recovery-1` and comes back from there."""
        for planted in ("link", "job-link", "file"):
            base = self.root / f"data-{planted}"
            elsewhere = self.root / f"elsewhere-{planted}"
            base.mkdir()
            elsewhere.mkdir()
            (base / "app.txt").write_text("x", encoding="utf-8")
            usual = base / self.wh.RECOVERY_DIR
            if planted == "link":
                os.symlink(elsewhere, usual)
            elif planted == "job-link":
                usual.mkdir()
                os.symlink(elsewhere, usual / "job-1")
            else:
                usual.write_text("planted", encoding="utf-8")
            rec = self.host.move_to_recovery(str(base / "app.txt"), "job-1")
            self.assertEqual(list(elsewhere.iterdir()), [], "the item was sent through the planted link")
            self.assertTrue((base / (self.wh.RECOVERY_DIR + "-1") / "job-1" / "app.txt").is_file(), planted)
            self.assertTrue(os.path.lexists(usual), "the planted entry was removed")
            self.host.restore(rec)
            self.assertEqual((base / "app.txt").read_text(encoding="utf-8"), "x")
            self.assertFalse((base / (self.wh.RECOVERY_DIR + "-1")).exists(), "empty fallback folder left behind")

    def test_dangling_link_with_the_same_name_in_the_recovery_folder(self):
        base = self.root / "data"
        base.mkdir()
        (base / "app.txt").write_text("x", encoding="utf-8")
        job = base / self.wh.RECOVERY_DIR / "job-1"
        job.mkdir(parents=True)
        os.symlink(self.root / "gone", job / "app.txt")   # exists() is False for it, yet the name is taken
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
        os.symlink(victim, self.root / "link")
        with self.assertRaises(OSError):
            self.host.move_to_recovery(str(self.root / "link" / "App"), "job-1")
        self.assertTrue((victim / "App").is_dir())
        self.assertFalse((victim / self.wh.RECOVERY_DIR).exists(), "a recovery folder was created through the link")

    def test_a_link_itself_is_still_moved_as_a_link_and_restored(self):
        target, base = self.root / "target", self.root / "data"
        target.mkdir()
        base.mkdir()
        (target / "keep.txt").write_text("k", encoding="utf-8")
        os.symlink(target, base / "link")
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
        os.symlink(victim, base / rec / "job-9")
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
        d = self.root / "scan"
        d.mkdir()
        os.symlink(self.root, d / "link")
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


if __name__ == "__main__":
    unittest.main()
