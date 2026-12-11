"""Cheap file stamps and read-only MSI identity facts."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from uninstallerx.hostapi import MSI_CFB_SIGNATURE, MsiMetadata
from uninstallerx.memhost import MemoryHost
from uninstallerx import winhost
from uninstallerx.winhost import WindowsHost


def _sleep_probe_worker(_send, _path):
    time.sleep(30)


class MemoryInstallerMetadataTests(unittest.TestCase):
    def test_file_stamp_is_cheap_and_detects_replacement(self):
        host = MemoryHost()
        path = r"C:\Users\fixture\Downloads\Orbit Studio.msi"
        host.add_file(path, MSI_CFB_SIGNATURE + bytes(504))
        host.path_snapshot = lambda *_a, **_kw: self.fail("file_stamp hashed the file")
        before = host.file_stamp(path)
        self.assertEqual(before.size, 512)
        host.add_file(path, MSI_CFB_SIGNATURE + bytes(504))
        self.assertNotEqual(before, host.file_stamp(path))

    def test_msi_metadata_requires_file_signature_and_stable_fixture(self):
        host = MemoryHost()
        path = r"C:\Users\fixture\Downloads\Orbit Studio.msi"
        content = MSI_CFB_SIGNATURE + bytes(504)
        expected = MsiMetadata(path, len(content), "Orbit Studio", "Silverline Labs",
                               "{90160000-008C-0000-1000-0000000FF1CE}")
        host.add_file(path, content, msi=expected)
        host.path_snapshot = lambda *_a, **_kw: self.fail("inspect_msi hashed the file")
        self.assertEqual(host.inspect_msi(path), expected)
        host.add_file(path, b"not an MSI")
        self.assertIsNone(host.inspect_msi(path))

    def test_msi_metadata_rejects_redirected_parent_and_wrong_path(self):
        host = MemoryHost()
        path = r"C:\Users\fixture\Downloads\Orbit Studio.msi"
        content = MSI_CFB_SIGNATURE + bytes(504)
        wrong = MsiMetadata(r"C:\Users\fixture\Downloads\Other.msi", len(content),
                            "Orbit Studio", "Silverline Labs", "{product}")
        host.add_file(path, content, msi=wrong)
        self.assertIsNone(host.inspect_msi(path))
        host.add_junction(r"C:\Users\fixture\Desktop\J", r"C:\Users\fixture\Downloads")
        self.assertIsNone(host.inspect_msi(r"C:\Users\fixture\Desktop\J\Orbit Studio.msi"))
        self.assertIsNone(host.file_stamp(r"C:\Users\fixture\Desktop\J\Orbit Studio.msi"))


class WindowsInstallerMetadataTests(unittest.TestCase):
    def test_windows_file_stamp_and_invalid_msi(self):
        with tempfile.TemporaryDirectory() as temp:
            host = WindowsHost(Path(temp))
            path = Path(temp) / "Orbit Studio.msi"
            path.write_bytes(b"invalid" * 100)
            first = host.file_stamp(str(path))
            self.assertEqual(first.size, 700)
            self.assertIsNone(host.inspect_msi(str(path)))
            path.write_bytes(b"changed")
            self.assertNotEqual(first, host.file_stamp(str(path)))

    def test_native_parser_timeout_kills_child(self):
        with tempfile.TemporaryDirectory() as temp:
            host = WindowsHost(Path(temp))
            path = Path(temp) / "Orbit Studio.msi"
            path.write_bytes(MSI_CFB_SIGNATURE + bytes(504))
            started = time.monotonic()
            with mock.patch.object(winhost, "_msi_probe_worker", _sleep_probe_worker), \
                    mock.patch.object(winhost, "MSI_INSPECT_MAX_SECONDS", 0.2):
                self.assertIsNone(host.inspect_msi(str(path)))
            self.assertLess(time.monotonic() - started, 3.0)

    def test_cached_windows_installer_is_queried_read_only_when_available(self):
        cache = Path(r"C:\Windows\Installer")
        candidates = list(cache.glob("*.msi"))[:1]
        if not candidates:
            self.skipTest("No cached Windows Installer database")
        host = WindowsHost(Path.cwd())
        metadata = host.inspect_msi(str(candidates[0]))
        self.assertIsNotNone(metadata)
        self.assertTrue(metadata.product_name)
        self.assertTrue(metadata.manufacturer)
        self.assertTrue(metadata.product_code)

    def test_file_delete_rechecks_content_once_after_review(self):
        with tempfile.TemporaryDirectory() as temp:
            host = WindowsHost(Path(temp))
            path = Path(temp) / "Orbit Studio.msi"
            path.write_bytes(MSI_CFB_SIGNATURE + bytes(504))
            approved = host.path_snapshot(str(path))
            with mock.patch.object(host, "path_snapshot", wraps=host.path_snapshot) as snapshots:
                host.delete_path_permanent(str(path), approved)
            self.assertEqual(snapshots.call_count, 1)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
