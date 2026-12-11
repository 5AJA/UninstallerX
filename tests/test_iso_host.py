"""ISO image evidence is bounded, read only, and checked for file replacement."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx.hostapi import (ISO_MAX_IMAGE_BYTES, ISO_SECTOR_SIZE, iso_primary_descriptor,
                                  iso_root_names)
from uninstallerx.memhost import MemoryHost


def _record(name: bytes, extent: int, size: int, *, directory: bool = False) -> bytes:
    length = 33 + len(name) + (1 if len(name) % 2 == 0 else 0)
    entry = bytearray(length)
    entry[0] = length
    entry[2:6] = extent.to_bytes(4, "little")
    entry[10:14] = size.to_bytes(4, "little")
    entry[25] = 2 if directory else 0
    entry[32] = len(name)
    entry[33:33 + len(name)] = name
    return bytes(entry)


def _image(*, volume: str = "FTK_IMAGER_8_2", application: str = "Exterro FTK Imager",
           name: bytes = b"FTKIMAGER.MSI;1") -> bytes:
    image = bytearray(24 * ISO_SECTOR_SIZE)
    pvd = 16 * ISO_SECTOR_SIZE
    image[pvd] = 1
    image[pvd + 1:pvd + 6] = b"CD001"
    image[pvd + 6] = 1
    image[pvd + 40:pvd + 72] = volume.encode("ascii").ljust(32, b" ")
    image[pvd + 574:pvd + 702] = application.encode("ascii").ljust(128, b" ")
    image[pvd + 156:pvd + 190] = _record(b"\x00", 20, ISO_SECTOR_SIZE, directory=True)
    end = 17 * ISO_SECTOR_SIZE
    image[end] = 255
    image[end + 1:end + 6] = b"CD001"
    image[end + 6] = 1
    root = 20 * ISO_SECTOR_SIZE
    entries = (_record(b"\x00", 20, ISO_SECTOR_SIZE, directory=True),
               _record(b"\x01", 20, ISO_SECTOR_SIZE, directory=True),
               _record(name, 21, 100))
    at = root
    for entry in entries:
        image[at:at + len(entry)] = entry
        at += len(entry)
    return bytes(image)


class IsoParserTests(unittest.TestCase):
    def test_primary_descriptor_and_root_name(self):
        image = _image()
        start = 16 * ISO_SECTOR_SIZE
        self.assertEqual(iso_primary_descriptor(image[start:start + 2 * ISO_SECTOR_SIZE]),
                         ("FTK_IMAGER_8_2", "Exterro FTK Imager", 20, ISO_SECTOR_SIZE))
        self.assertEqual(iso_root_names(image[20 * ISO_SECTOR_SIZE:21 * ISO_SECTOR_SIZE]),
                         ("FTKIMAGER.MSI",))

    def test_invalid_signature_and_non_ascii_label_are_rejected(self):
        image = bytearray(_image())
        image[16 * ISO_SECTOR_SIZE + 1] = 0
        self.assertIsNone(iso_primary_descriptor(image[16 * ISO_SECTOR_SIZE:18 * ISO_SECTOR_SIZE]))
        image = bytearray(_image())
        image[16 * ISO_SECTOR_SIZE + 40] = 0xff
        self.assertIsNone(iso_primary_descriptor(image[16 * ISO_SECTOR_SIZE:18 * ISO_SECTOR_SIZE]))

    def test_primary_descriptor_after_boot_record(self):
        image = bytearray(_image())
        image[18 * ISO_SECTOR_SIZE:19 * ISO_SECTOR_SIZE] = image[17 * ISO_SECTOR_SIZE:18 * ISO_SECTOR_SIZE]
        image[17 * ISO_SECTOR_SIZE:18 * ISO_SECTOR_SIZE] = image[16 * ISO_SECTOR_SIZE:17 * ISO_SECTOR_SIZE]
        boot = 16 * ISO_SECTOR_SIZE
        image[boot:boot + ISO_SECTOR_SIZE] = bytes(ISO_SECTOR_SIZE)
        image[boot + 1:boot + 6] = b"CD001"
        image[boot + 6] = 1
        self.assertEqual(iso_primary_descriptor(image[boot:19 * ISO_SECTOR_SIZE])[0], "FTK_IMAGER_8_2")


class IsoMemoryHostTests(unittest.TestCase):
    def setUp(self):
        self.host = MemoryHost()
        self.path = r"C:\Users\fixture\Desktop\FTK Imager 8.2.0.iso"

    def test_reads_metadata_without_modifying_image(self):
        image = _image()
        self.host.add_file(self.path, image)
        before = self.host.snapshot()
        with patch.object(self.host, "path_snapshot", side_effect=AssertionError("full hash")):
            metadata = self.host.inspect_iso(self.path)
        self.assertEqual((metadata.volume_id, metadata.application_id, metadata.root_names),
                         ("FTK_IMAGER_8_2", "Exterro FTK Imager", ("FTKIMAGER.MSI",)))
        self.assertEqual(metadata.size, len(image))
        self.assertEqual(self.host.snapshot(), before)

    def test_rejects_junction_invalid_image_and_wrong_extension(self):
        self.host.add_file(self.path, b"not an ISO")
        self.assertIsNone(self.host.inspect_iso(self.path))
        self.host.add_file(self.path, _image())
        self.assertIsNone(self.host.inspect_iso(self.path[:-4] + ".zip"))
        self.host.add_junction(r"C:\Users\fixture\Desktop\link", r"C:\Users\fixture\Desktop")
        self.assertIsNone(self.host.inspect_iso(r"C:\Users\fixture\Desktop\link\FTK Imager 8.2.0.iso"))

    def test_rejects_root_sector_outside_file(self):
        image = bytearray(_image())
        image[16 * ISO_SECTOR_SIZE + 158:16 * ISO_SECTOR_SIZE + 162] = (900).to_bytes(4, "little")
        self.host.add_file(self.path, bytes(image))
        self.assertIsNone(self.host.inspect_iso(self.path))

    def test_limit_covers_398_mib_image(self):
        self.assertGreater(ISO_MAX_IMAGE_BYTES, 398 * 1024 * 1024)


@unittest.skipUnless(os.name == "nt", "Windows Host uses Windows APIs")
class IsoWindowsHostTests(unittest.TestCase):
    def test_iso9660_img_file_is_inspected_by_format(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "FTK Imager 8.2.0.img"
            path.write_bytes(_image())
            host = WindowsHost(Path(temporary))
            with patch.object(host, "path_snapshot", side_effect=AssertionError("full hash")):
                metadata = host.inspect_iso(str(path))
            self.assertIsNotNone(metadata)
            self.assertEqual(metadata.root_names, ("FTKIMAGER.MSI",))

    def test_reads_real_file_without_hashing_or_extraction(self):
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "FTK Imager 8.2.0.iso"
            image = _image()
            path.write_bytes(image)
            host = WindowsHost(Path(temporary))
            with patch.object(host, "path_snapshot", side_effect=AssertionError("full hash")):
                metadata = host.inspect_iso(str(path))
            self.assertEqual(metadata.path, str(path))
            self.assertEqual(metadata.root_names, ("FTKIMAGER.MSI",))
            self.assertEqual(path.read_bytes(), image)

    def test_rejects_file_changed_during_metadata_read(self):
        from uninstallerx import winhost
        from uninstallerx.winhost import WindowsHost

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "FTK Imager.iso"
            path.write_bytes(_image())
            host = WindowsHost(Path(temporary))
            original = winhost.iso_root_names

            def change_after_read(data: bytes) -> tuple[str, ...]:
                with path.open("ab") as fh:
                    fh.write(b"changed")
                return original(data)

            with patch.object(winhost, "iso_root_names", side_effect=change_after_read):
                self.assertIsNone(host.inspect_iso(str(path)))


if __name__ == "__main__":
    unittest.main()
