"""Bounded ZIP inventory metadata must not hash or extract archives."""
from __future__ import annotations

import io
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from uninstallerx.hostapi import inspect_zip_stream
from uninstallerx.memhost import MemoryHost
from uninstallerx.winhost import WindowsHost
import uninstallerx.winhost as winhost_module


def archive(*, member: str = "OrbitStudioSetup.exe") -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(member, b"MZ installer")
        zf.writestr("readme.txt", b"Orbit Studio package")
    return output.getvalue()


class MemoryZipMetadataTests(unittest.TestCase):
    def test_reads_validated_members_without_whole_file_snapshot(self):
        host = MemoryHost()
        path = r"C:\Users\fixture\Downloads\Orbit Studio.zip"
        content = archive()
        host.add_file(path, content)
        with patch.object(host, "path_snapshot", side_effect=AssertionError("eager hash")):
            result = host.inspect_zip_metadata(path)
        self.assertIsNotNone(result)
        self.assertEqual(result.size, len(content))
        self.assertEqual(result.total_size, len(b"MZ installer") + len(b"Orbit Studio package"))
        self.assertEqual([entry.name for entry in result.entries], ["OrbitStudioSetup.exe", "readme.txt"])

    def test_rejects_malformed_member_and_redirected_parent(self):
        host = MemoryHost()
        bad = r"C:\Users\fixture\Downloads\bad.zip"
        host.add_file(bad, archive(member="../private.txt"))
        self.assertIsNone(host.inspect_zip_metadata(bad))
        host.add_junction(r"C:\Users\fixture\Desktop\link", r"C:\Users\fixture\Downloads")
        self.assertIsNone(host.inspect_zip_metadata(r"C:\Users\fixture\Desktop\link\bad.zip"))
        host.add_file(r"C:\Users\fixture\Downloads\fake.zip", b"not a ZIP")
        self.assertIsNone(host.inspect_zip_metadata(r"C:\Users\fixture\Downloads\fake.zip"))


class WindowsZipMetadataTests(unittest.TestCase):
    def test_real_zip_is_read_without_hash_or_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "Orbit Studio.zip"
            path.write_bytes(archive())
            host = WindowsHost(root)
            with patch.object(host, "path_snapshot", side_effect=AssertionError("eager hash")):
                result = host.inspect_zip_metadata(str(path))
            self.assertIsNotNone(result)
            self.assertEqual(result.size, path.stat().st_size)
            self.assertEqual(result.entries[0].name, "OrbitStudioSetup.exe")
            self.assertTrue(path.exists())

    def test_file_changed_during_parse_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "changed.zip"
            path.write_bytes(archive())
            host = WindowsHost(root)
            original = winhost_module.inspect_zip_stream

            def mutate(stream, *args, **kwargs):
                result = original(stream, *args, **kwargs)
                with path.open("ab") as output:
                    output.write(b"changed")
                return result

            with patch.object(winhost_module, "inspect_zip_stream", side_effect=mutate):
                self.assertIsNone(host.inspect_zip_metadata(str(path)))

    def test_parser_deadline_expires_before_reading(self):
        data = archive()
        self.assertIsNone(inspect_zip_stream(io.BytesIO(data), "C:\\a.zip", len(data), "",
                                             deadline=time.monotonic() - 1))


if __name__ == "__main__":
    unittest.main()
