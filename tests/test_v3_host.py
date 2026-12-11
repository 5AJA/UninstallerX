"""V3 observation and permanent-deletion contract, exercised without touching a real PC."""
import hashlib
import io
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from uninstallerx.hostapi import MAX_ZIP_ARCHIVE_BYTES, inspect_zip_stream, shortcut_target_bytes
from uninstallerx.memhost import HostError, MemoryHost


class V3MemoryHostTests(unittest.TestCase):
    def setUp(self):
        self.host = MemoryHost()
        self.base = r"C:\Users\fixture\AppData\Local\Sample"

    def test_new_known_folders_are_available(self):
        names = self.host.known_folders()
        for name in ("LOCALLOW", "PUBLICDESKTOP", "STARTMENU", "COMMONSTARTMENU"):
            self.assertIn(name, names)

    def test_utf16_and_binary_content_search_are_bounded(self):
        utf16 = self.base + r"\settings.dat"
        binary = self.base + r"\cache.bin"
        self.host.add_file(utf16, "Sample Product".encode("utf-16-le"))
        self.host.add_file(binary, b"\x00\xff\x00c:\\Sample\\cache\x00\x01")
        self.assertEqual(self.host.read_file_excerpt(utf16).encoding, "utf-16-le")
        self.assertEqual(self.host.search_file_content(utf16, ["Product"])[0].encoding, "utf-16-le")
        self.assertEqual(self.host.search_file_content(binary, ["Sample"])[0].encoding, "utf-8")
        with self.assertRaises(ValueError):
            self.host.search_file_content(binary, ["Sample"], max_bytes=2_097_153)

    def test_file_snapshot_detects_same_content_replacement_and_changed_content(self):
        path = self.base + r"\state.txt"
        self.host.add_file(path, "old")
        approved = self.host.path_snapshot(path)
        self.host.add_file(path, "old")
        with self.assertRaisesRegex(HostError, "changed"):
            self.host.delete_path_permanent(path, approved)
        self.assertIsNotNone(self.host.stat(path))
        approved = self.host.path_snapshot(path)
        self.host.add_file(path, "new")
        with self.assertRaises(HostError):
            self.host.read_file_excerpt(path, expected=approved)

    def test_directory_requires_complete_snapshot_and_refuses_junction(self):
        self.host.add_file(self.base + r"\a.txt", "a")
        shallow = self.host.path_snapshot(self.base)
        with self.assertRaisesRegex(HostError, "invalid"):
            self.host.delete_path_permanent(self.base, shallow)
        self.host.add_junction(self.base + r"\Shared", r"C:\Users\fixture\Documents")
        with self.assertRaisesRegex(HostError, "junction"):
            self.host.path_snapshot(self.base, deep=True)
        with self.assertRaises(HostError):
            self.host.path_snapshot(self.base + r"\Shared\file.txt")

    def test_directory_deletion_rechecks_whole_tree(self):
        self.host.add_file(self.base + r"\a.txt", "a")
        approved = self.host.path_snapshot(self.base, deep=True)
        self.host.add_file(self.base + r"\b.txt", "b")
        with self.assertRaisesRegex(HostError, "changed"):
            self.host.delete_path_permanent(self.base, approved)
        approved = self.host.path_snapshot(self.base, deep=True)
        self.host.delete_path_permanent(self.base, approved)
        self.assertIsNone(self.host.stat(self.base))
        self.assertEqual(self.host.operations[-1]["op"], "delete_path_permanent")

    def test_shortcut_target_is_read_only_observation(self):
        shortcut = r"C:\Users\fixture\Desktop\Sample.lnk"
        target = self.base + r"\sample.exe"
        self.host.add_shortcut(shortcut, target)
        before = self.host.snapshot()
        self.assertEqual(self.host.shortcut_target(shortcut), target)
        self.assertEqual(self.host.snapshot(), before)

    def test_zip_inspection_and_member_hash_without_extraction(self):
        archive_path = r"C:\Users\fixture\Downloads\Sample.zip"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Sample/sample.exe", b"MZ portable")
            archive.writestr("Sample/readme.txt", "Sample Product")
        self.host.add_file(archive_path, buf.getvalue())
        manifest = self.host.inspect_zip(archive_path)
        self.assertIsNotNone(manifest)
        self.assertEqual([entry.name for entry in manifest.entries], ["Sample/sample.exe", "Sample/readme.txt"])
        self.assertEqual(self.host.zip_member_sha256(archive_path, "Sample/sample.exe", expected=manifest),
                         hashlib.sha256(b"MZ portable").hexdigest())
        excerpt = self.host.read_zip_member_excerpt(archive_path, "Sample/readme.txt", expected=manifest)
        self.assertIn("Sample Product", excerpt.text)
        self.assertIsNone(self.host.stat(r"C:\Users\fixture\Downloads\Sample"))
        self.host.add_file(archive_path, buf.getvalue() + b"tampered")
        self.assertIsNone(self.host.read_zip_member_excerpt(archive_path, "Sample/readme.txt", expected=manifest))

    def test_unsafe_zip_member_is_refused(self):
        path = r"C:\Users\fixture\Downloads\unsafe.zip"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("../bad.txt", "bad")
        self.host.add_file(path, buf.getvalue())
        self.assertIsNone(self.host.inspect_zip(path))

    def test_oversize_zip_is_rejected_before_any_read(self):
        class NoRead(io.BytesIO):
            def seek(self, *args):
                raise AssertionError("oversize archive must be rejected before I/O")

        self.assertIsNone(inspect_zip_stream(NoRead(), r"C:\Downloads\large.zip",
                                             MAX_ZIP_ARCHIVE_BYTES + 1, "digest"))

    def test_registry_views_types_and_changed_value_are_distinct(self):
        key = r"HKLM\Software\Publisher\Sample"
        self.host.set_registry_value(key, "InstallPath", r"%ProgramFiles%\Sample", view="64", kind=2)
        self.host.set_registry_value(key, "InstallPath", r"C:\Other", view="32", kind=1)
        typed = self.host.registry_values_typed(key, view="64")["InstallPath"]
        self.assertEqual((typed.kind, typed.data), (2, r"%ProgramFiles%\Sample"))
        self.assertNotEqual(typed.digest, self.host.registry_values_typed(key, view="32")["InstallPath"].digest)
        self.host.set_registry_value(key, "InstallPath", r"%ProgramFiles%\Changed", view="64", kind=2)
        with self.assertRaisesRegex(HostError, "changed"):
            self.host.delete_registry_value_permanent(key, "InstallPath", view="64", expected=typed)
        self.assertIn("K32|" + key.casefold(), self.host.snapshot())

    def test_registry_key_deletion_requires_unchanged_complete_tree(self):
        key = r"HKCU\Software\Publisher\Sample"
        self.host.set_registry_value(key, "Enabled", 1)
        self.host.set_registry_value(key + r"\Cache", "Blob", b"abc")
        shallow = self.host.registry_snapshot(key)
        with self.assertRaisesRegex(HostError, "invalid"):
            self.host.delete_registry_key_permanent(key, expected=shallow)
        approved = self.host.registry_snapshot(key, deep=True)
        self.host.set_registry_value(key + r"\Cache", "Blob", b"changed")
        with self.assertRaisesRegex(HostError, "changed"):
            self.host.delete_registry_key_permanent(key, expected=approved)
        approved = self.host.registry_snapshot(key, deep=True)
        self.host.delete_registry_key_permanent(key, expected=approved)
        self.assertIsNone(self.host.registry_values_typed(key))
        self.assertIsNotNone(self.host.registry_values_typed(r"HKCU\Software\Publisher"))


class ShellLinkParserTests(unittest.TestCase):
    @staticmethod
    def _local_link(unicode_name: str = "Sample.exe") -> bytes:
        base_ansi = b"C:\\Apps\\\x00"
        suffix_ansi = b"Sample.exe\x00"
        base_unicode = "C:\\Apps\\".encode("utf-16-le") + b"\x00\x00"
        suffix_unicode = unicode_name.encode("utf-16-le") + b"\x00\x00"
        header = bytearray(0x4c)
        header[:4] = (0x4c).to_bytes(4, "little")
        header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
        header[20:24] = (2).to_bytes(4, "little")
        link_info = bytearray(0x24) + base_ansi + suffix_ansi + base_unicode + suffix_unicode
        link_info[:4] = len(link_info).to_bytes(4, "little")
        link_info[4:8] = (0x24).to_bytes(4, "little")
        link_info[8:12] = (1).to_bytes(4, "little")
        link_info[0x10:0x14] = (0x24).to_bytes(4, "little")
        link_info[0x18:0x1c] = (0x24 + len(base_ansi)).to_bytes(4, "little")
        link_info[0x1c:0x20] = (0x24 + len(base_ansi) + len(suffix_ansi)).to_bytes(4, "little")
        link_info[0x20:0x24] = (0x24 + len(base_ansi) + len(suffix_ansi) + len(base_unicode)).to_bytes(4, "little")
        return bytes(header + link_info)

    def test_local_unicode_target_is_parsed_without_shell_resolution(self):
        self.assertEqual(shortcut_target_bytes(self._local_link()), r"C:\Apps\Sample.exe")
        self.assertIsNone(shortcut_target_bytes(b"not a shortcut"))

    def test_competing_target_sources_and_conflicts_are_rejected(self):
        good = bytearray(self._local_link())
        idlist = bytearray(good)
        idlist[20:24] = (3).to_bytes(4, "little")  # a competing LinkTargetIDList
        self.assertIsNone(shortcut_target_bytes(idlist))
        relative = bytearray(good)
        relative[20:24] = (2 | 8).to_bytes(4, "little")
        self.assertIsNone(shortcut_target_bytes(relative))
        self.assertIsNone(shortcut_target_bytes(self._local_link("Otherx.exe")))
        network = bytearray(good)
        network[0x4c + 8:0x4c + 12] = (3).to_bytes(4, "little")
        self.assertIsNone(shortcut_target_bytes(network))
        self.assertIsNone(shortcut_target_bytes(good + b"\x10\x00\x00\x00\x01\x00\x00\xa0"))


@unittest.skipUnless(os.name == "nt", "Windows Host uses Windows APIs")
class V3WindowsReadOnlyTests(unittest.TestCase):
    def test_broad_content_search_reads_bounded_bytes_without_full_file_hash(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            large = folder / "unrelated.bin"
            with large.open("wb") as fh:
                fh.seek(64 * 1024 * 1024 - 1)
                fh.write(b"\0")
                fh.seek(0)
                fh.write(b"Other application data\n")
            small = folder / "owned.txt"
            small.write_text("Sample Product settings", encoding="utf-8")
            host = WindowsHost(folder)
            with patch.object(host, "path_snapshot", side_effect=AssertionError("broad search hashed a file")):
                self.assertEqual(host.search_file_content(str(large), ["Sample"], max_bytes=4096), [])
                self.assertEqual(host.search_file_content(str(small), ["Product"], max_bytes=4096)[0].offset, 7)

    def test_broad_content_search_rejects_file_changed_while_reading(self):
        from uninstallerx import winhost
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.txt"
            path.write_text("Sample Product settings", encoding="utf-8")
            host = WindowsHost(Path(temporary))
            original = winhost.content_hits

            def change_after_read(data, terms, **kwargs):
                path.write_text("different data with a different size", encoding="utf-8")
                return original(data, terms, **kwargs)

            with patch.object(winhost, "content_hits", side_effect=change_after_read):
                with self.assertRaisesRegex(OSError, "changed during content search"):
                    host.search_file_content(str(path), ["Sample"], max_bytes=4096)

    def test_actual_file_tree_and_zip_are_read_without_changes(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            app = base / "app"
            app.mkdir()
            folder = base / "residue"
            folder.mkdir()
            text = folder / "state.txt"
            text.write_text("Sample Product", encoding="utf-8")
            archive_path = folder / "download.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("Sample/readme.txt", "Sample Product")
            host = WindowsHost(app)
            snapshot = host.path_snapshot(str(folder), deep=True)
            self.assertEqual(snapshot.entry_count, 3)
            self.assertEqual(host.path_snapshot(str(folder), deep=True), snapshot)
            self.assertIn("Sample", host.read_file_excerpt(str(text)).text)
            self.assertEqual(host.search_file_content(str(text), ["Product"])[0].offset, 7)
            manifest = host.inspect_zip(str(archive_path))
            self.assertIsNotNone(manifest)
            self.assertIn("Sample", host.read_zip_member_excerpt(str(archive_path), "Sample/readme.txt",
                                                                   expected=manifest).text)
            self.assertTrue(text.is_file())
            self.assertTrue(archive_path.is_file())

    def test_registry_view_reads_raw_typed_values(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            host = WindowsHost(Path(temporary))
            for view in ("32", "64"):
                values = host.registry_values_typed(r"HKCU\Software", view=view)
                self.assertIsInstance(values, dict)
                snapshot = host.registry_snapshot(r"HKCU\Software", view=view)
                self.assertIsNotNone(snapshot)
                self.assertFalse(snapshot.deep)

    def test_windows_created_idlist_shortcut_target_without_resolve(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            target = folder / "Sample.exe"
            target.write_bytes(b"MZ")
            link = folder / "Sample.lnk"
            script = ("$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:UX_TEST_LINK); "
                      "$s.TargetPath=$env:UX_TEST_TARGET; $s.Save()")
            env = os.environ.copy()
            env.update(UX_TEST_LINK=str(link), UX_TEST_TARGET=str(target))
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                           env=env, check=True, capture_output=True, timeout=10)
            self.assertTrue(int.from_bytes(link.read_bytes()[20:24], "little") & 1, "fixture must contain an IDList")
            host = WindowsHost(folder)
            self.assertEqual(host.shortcut_target(str(link)), str(target))
            target.unlink()  # uninstallers commonly remove the executable before residual shortcuts are inspected
            self.assertEqual(host.shortcut_target(str(link)), str(target))
            altered = bytearray(link.read_bytes())
            info_start = 0x4c + 2 + int.from_bytes(altered[0x4c:0x4e], "little")
            info_size = int.from_bytes(altered[info_start:info_start + 4], "little")
            info = bytes(altered[info_start:info_start + info_size])
            self.assertIn(b"Sample.exe", info)
            info = info.replace(b"Sample.exe", b"Otherx.exe")
            info = info.replace("Sample.exe".encode("utf-16-le"), "Otherx.exe".encode("utf-16-le"))
            altered[info_start:info_start + info_size] = info
            link.write_bytes(altered)
            self.assertIsNone(host.shortcut_target(str(link)), "conflicting IDList and LinkInfo must be refused")


if __name__ == "__main__":
    unittest.main()
