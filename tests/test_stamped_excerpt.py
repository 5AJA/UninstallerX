"""A bounded file read must not hash an entire unselected AppData file."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx.memhost import MemoryHost
from uninstallerx.winhost import WindowsHost


class StampedExcerptTests(unittest.TestCase):
    def test_memory_host_uses_the_original_file_stamp_without_snapshot(self):
        host = MemoryHost()
        path = r"C:\Users\fixture\AppData\Local\OrbitStudio-cache"
        host.add_file(path, "cache owner: Orbit Studio")
        stamp = host.file_stamp(path)
        with patch.object(host, "path_snapshot", side_effect=AssertionError("whole-file hash")):
            excerpt = host.read_file_excerpt(path, limit=64, expected=stamp)
        self.assertIn("Orbit Studio", excerpt.text)
        host.add_file(path, "replaced")
        with self.assertRaises(OSError):
            host.read_file_excerpt(path, expected=stamp)

    def test_windows_host_reads_stamped_excerpt_without_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "OrbitStudio-cache.log"
            path.write_text("cache owner: Orbit Studio", encoding="utf-8")
            host = WindowsHost(Path(temporary))
            stamp = host.file_stamp(str(path))
            self.assertIsNotNone(stamp)
            with patch.object(host, "path_snapshot", side_effect=AssertionError("whole-file hash")):
                excerpt = host.read_file_excerpt(str(path), limit=64, expected=stamp)
            self.assertIn("Orbit Studio", excerpt.text)
            path.write_text("changed", encoding="utf-8")
            with self.assertRaises(OSError):
                host.read_file_excerpt(str(path), expected=stamp)


if __name__ == "__main__":
    unittest.main()
