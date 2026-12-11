import unittest

from uninstallerx.hostapi import PeInfo, is_within, norm_path
from uninstallerx.memhost import HostError, MemoryHost


class MemoryHostTests(unittest.TestCase):
    def setUp(self):
        self.h = MemoryHost()
        self.docs = r"C:\Users\fixture\Documents"
        self.h.add_file(rf"{self.docs}\Projects\data.csv", "a,b")
        self.app = r"C:\Users\fixture\AppData\Local\Arbor"
        self.h.add_file(rf"{self.app}\cache.bin", "c")
        self.h.add_junction(rf"{self.app}\Shared", rf"{self.docs}\Projects")

    def test_paths_are_case_insensitive_and_normalized(self):
        self.assertEqual(norm_path("c:/users/x/"), r"c:\users\x")
        self.assertTrue(is_within(r"C:\A\B", r"c:\a"))
        self.assertFalse(is_within(r"C:\AB", r"C:\A"))
        self.assertIsNotNone(self.h.stat(r"c:\USERS\fixture\appdata\local\arbor\CACHE.BIN"))

    def test_reads_follow_junctions_and_stat_reports_the_junction(self):
        info = self.h.stat(rf"{self.app}\Shared")
        self.assertEqual(info.kind, "junction")
        names = [i.path for i in self.h.list_dir(rf"{self.app}\Shared")]
        self.assertEqual(names, [rf"{self.app}\Shared\data.csv"])
        self.assertEqual(self.h.read_text(rf"{self.app}\Shared\data.csv"), "a,b")

    def test_moving_a_folder_moves_the_junction_not_its_target(self):
        rec = self.h.move_to_recovery(self.app, "j1")
        self.assertIsNone(self.h.stat(self.app))
        self.assertIsNotNone(self.h.stat(rf"{self.docs}\Projects\data.csv"))
        self.h.restore(rec)
        self.assertEqual(self.h.stat(rf"{self.app}\Shared").kind, "junction")

    def test_change_through_intermediate_junction_lands_in_target_like_windows(self):
        self.h.move_to_recovery(rf"{self.app}\Shared\data.csv", "j1")
        self.assertIsNone(self.h.stat(rf"{self.docs}\Projects\data.csv"))

    def test_unknown_uninstaller_exits_2_without_changes(self):
        before = self.h.snapshot()
        self.assertEqual(self.h.run_uninstaller(r'"C:\nope\uninst.exe" /S', 10).exit_code, 2)
        self.assertEqual(before, self.h.snapshot())

    def test_declared_uninstaller_applies_behaviour(self):
        self.h.add_file(r"C:\Program Files\Arbor\uninst.exe", "MZ", PeInfo(signed_by="Arbor"))
        self.h.add_uninstall_record("HKLM", "Arbor", {"DisplayName": "Arbor"})
        self.h.add_uninstaller(exe=r"C:\Program Files\Arbor\uninst.exe", removes=[r"C:\Program Files\Arbor"],
                               removes_records=[("HKLM", "Arbor")])
        self.assertEqual(self.h.run_uninstaller(r'"C:\Program Files\Arbor\uninst.exe" /S', 10).exit_code, 0)
        self.assertIsNone(self.h.stat(r"C:\Program Files\Arbor"))
        self.assertEqual(self.h.uninstall_records(), [])

    def test_registry_value_delete_and_restore(self):
        self.h.set_registry_value(r"HKCU\Software\Arbor", "Theme", "dark")
        rec = self.h.delete_registry_value(r"HKCU\Software\Arbor", "theme", "j1")
        self.assertEqual(self.h.registry_values(r"HKCU\Software\Arbor"), {})
        self.h.restore(rec)
        self.assertEqual(self.h.registry_values(r"hkcu\software\arbor"), {"Theme": "dark"})
        self.assertIn("Arbor", self.h.registry_subkeys(r"HKCU\Software"))

    def test_restore_refuses_to_overwrite(self):
        rec = self.h.move_to_recovery(rf"{self.app}\cache.bin", "j1")
        self.h.add_file(rf"{self.app}\cache.bin", "new")
        with self.assertRaises(HostError):
            self.h.restore(rec)

    def test_relative_or_parent_paths_rejected(self):
        with self.assertRaises(ValueError):
            norm_path(r"Users\x")
        with self.assertRaises(ValueError):
            norm_path(r"C:\a\..\b")


if __name__ == "__main__":
    unittest.main()
