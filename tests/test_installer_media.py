"""Installed-app ISO leftovers: discovery, model review, and final guards."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx.audit import verify
from uninstallerx.hostapi import ISO_SECTOR_SIZE, PeInfo, path_key
from uninstallerx.memhost import MemoryHost
from uninstallerx.v3_pipeline import V3Pipeline


APP = "Orbit Studio"
DESKTOP = r"C:\Users\fixture\Desktop"
DOWNLOADS = r"C:\Users\fixture\Downloads"


def _record(name: bytes, extent: int, size: int, *, directory: bool = False) -> bytes:
    length = 33 + len(name) + (1 if len(name) % 2 == 0 else 0)
    result = bytearray(length)
    result[0] = length
    result[2:6] = extent.to_bytes(4, "little")
    result[10:14] = size.to_bytes(4, "little")
    result[25] = 2 if directory else 0
    result[32] = len(name)
    result[33:33 + len(name)] = name
    return bytes(result)


def _iso(*, volume: str, application: str, installer: bytes, payload: bytes = b"") -> bytes:
    """A small ISO9660 image with only the fields the bounded host reader uses."""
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
               _record(installer + b";1", 21, 100))
    at = root
    for entry in entries:
        image[at:at + len(entry)] = entry
        at += len(entry)
    image[22 * ISO_SECTOR_SIZE:22 * ISO_SECTOR_SIZE + len(payload)] = payload
    return bytes(image)


def _host() -> MemoryHost:
    host = MemoryHost()
    install = r"C:\Program Files\Silverline Labs\Orbit Studio"
    exe = install + r"\OrbitStudio.exe"
    uninstaller = install + r"\uninstall.exe"
    host.add_file(exe, "MZ", PeInfo(APP, "Silverline Labs", "Silverline Labs"))
    host.add_file(uninstaller, "MZ", PeInfo(APP, "Silverline Labs", "Silverline Labs"))
    host.add_uninstall_record("HKLM", APP, {
        "DisplayName": APP, "Publisher": "Silverline Labs", "DisplayIcon": exe,
        "InstallLocation": install, "UninstallString": f'"{uninstaller}"',
    })
    host.add_uninstaller(exe=uninstaller, removes=[install], removes_records=[("HKLM", APP)])
    return host


class MediaChooser:
    """Select requested ISO candidates while retaining what the model was shown."""

    def __init__(self, selected_paths: tuple[str, ...]) -> None:
        self.selected_paths = {path_key(path) for path in selected_paths}
        self.candidates: list[dict] = []
        self.last_call = None

    def choose(self, _request, options):
        return options[0]["id"]

    def start_required(self):
        pass

    def close(self):
        pass

    def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        self.last_call = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15,
                          "latency_s": 0.01}
        if operation == "read":
            return {"type": "search", "query": APP}
        if operation != "finish":
            raise AssertionError(operation)
        self.candidates.extend(payload["candidates"])
        chosen = [item for item in payload["candidates"]
                  if path_key(item["path"]) in self.selected_paths]
        return {"type": "finish", "selected": [
            {"id": item["id"], "evidence_ids": [item["clues"][0]["id"]],
             "reason": "Product-specific installation image"}
            for item in chosen], "uncertain_ids": []}


def _run(host: MemoryHost, chooser: MediaChooser, reviewer):
    with tempfile.TemporaryDirectory() as temporary:
        audit = Path(temporary) / "job.jsonl"
        report = V3Pipeline(chooser).run(
            "Remove Orbit Studio", host, lambda _request: True, audit, "job-install-media",
            reviewer=reviewer)
        assert verify(audit)[0], "audit chain is invalid"
        return report


class InstalledMediaTests(unittest.TestCase):
    def test_iso9660_image_with_img_extension_uses_the_same_review_path(self):
        host = _host()
        owned = DOWNLOADS + r"\Orbit Studio 2.0.img"
        host.add_file(owned, _iso(volume="ORBIT_STUDIO_2_0", application=APP,
                                  installer=b"ORBITSTUDIO.MSI"))
        report = _run(host, MediaChooser((owned,)), lambda request: {
            item.id for item in request.items if item.default_checked})
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(owned))

    def test_generic_filename_with_internal_product_identity_reaches_model_and_review(self):
        host = _host()
        owned = DESKTOP + r"\Setup.iso"
        unrelated = DOWNLOADS + r"\Research Atlas 4.iso"
        host.add_file(owned, _iso(volume="ORBIT_STUDIO_2_0", application=APP,
                                  installer=b"ORBITSTUDIO.MSI"))
        host.add_file(unrelated, _iso(volume="RESEARCH_ATLAS_4", application="Research Atlas",
                                      installer=b"ATLAS.MSI"))
        chooser = MediaChooser((owned,))
        reviews = []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report = _run(host, chooser, review)
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        candidate = next(item for item in chooser.candidates if path_key(item["path"]) == path_key(owned))
        self.assertEqual(candidate["kind"], "iso")
        self.assertTrue(any("ORBIT_STUDIO" in clue["text"] or APP in clue["text"]
                            for clue in candidate["clues"]))
        reviewed = next(item for request in reviews for item in request.items
                        if path_key(item.target) == path_key(owned))
        self.assertTrue(reviewed.allowed)
        self.assertTrue(reviewed.default_checked)
        self.assertEqual(reviewed.kind, "iso")
        self.assertTrue(any(row["target"] == owned and row["executed"] for row in report["actions"]))

    def test_misleading_filename_cannot_authorize_unrelated_image(self):
        host = _host()
        decoy = DESKTOP + r"\Orbit Studio 9.0.iso"
        host.add_file(decoy, _iso(volume="RESEARCH_ATLAS_4", application="Research Atlas",
                                  installer=b"ATLAS.MSI"))
        chooser = MediaChooser((decoy,))
        reviews = []
        _run(host, chooser, lambda request: (reviews.append(request),
                                             {item.id for item in request.items if item.default_checked})[1])
        self.assertIsNotNone(host.stat(decoy))
        self.assertTrue(any(path_key(item["path"]) == path_key(decoy)
                            for item in chooser.candidates))
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(decoy)]
        self.assertEqual(len(reviewed), 1)
        self.assertFalse(reviewed[0].allowed)
        self.assertFalse(reviewed[0].default_checked)

    def test_named_image_without_readable_iso9660_metadata_is_reported_as_limited(self):
        host = _host()
        unparsed = DOWNLOADS + r"\Orbit Studio 2.0.iso"
        host.add_file(unparsed, b"not an ISO9660 image")
        report = _run(host, MediaChooser(()), lambda _request: set())
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(unparsed))
        self.assertIn("installer_media_metadata", report["investigation"]["limited"])
        self.assertIn(unparsed, report["investigation"]["unparsed_media_paths"])

    def test_unselected_image_is_not_whole_file_snapshotted(self):
        host = _host()
        owned = DESKTOP + r"\Orbit Studio 2.0.iso"
        host.add_file(owned, _iso(volume="ORBIT_STUDIO_2_0", application=APP,
                                  installer=b"ORBITSTUDIO.MSI"))
        original = host.path_snapshot
        iso_snapshots = []

        def snapshot(path, *, deep=False):
            if path_key(path) == path_key(owned):
                iso_snapshots.append(path)
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=snapshot):
            report = _run(host, MediaChooser(()), lambda _request: set())
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(owned, report["investigation"]["unresolved_paths"])
        self.assertEqual(iso_snapshots, [])
        self.assertIsNotNone(host.stat(owned))

    def test_selected_image_snapshot_failure_is_reported_and_left_intact(self):
        host = _host()
        owned = DESKTOP + r"\Orbit Studio 2.0.iso"
        host.add_file(owned, _iso(volume="ORBIT_STUDIO_2_0", application=APP,
                                  installer=b"ORBITSTUDIO.MSI"))
        original = host.path_snapshot

        def snapshot(path, *, deep=False):
            if path_key(path) == path_key(owned):
                raise OSError("file snapshot time limit exceeded")
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=snapshot):
            report = _run(host, MediaChooser((owned,)), lambda _request: set())
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn("installer_media_snapshot", report["investigation"]["limited"])
        self.assertIsNotNone(host.stat(owned))
        self.assertFalse(any(row["target"] == owned and row["executed"] for row in report["actions"]))

    def test_change_during_review_prevents_deletion_even_with_same_metadata(self):
        host = _host()
        owned = DESKTOP + r"\Orbit Studio 2.0.iso"
        first = _iso(volume="ORBIT_STUDIO_2_0", application=APP, installer=b"ORBITSTUDIO.MSI",
                     payload=b"first")
        changed = _iso(volume="ORBIT_STUDIO_2_0", application=APP, installer=b"ORBITSTUDIO.MSI",
                       payload=b"later")
        host.add_file(owned, first)
        chooser = MediaChooser((owned,))

        def review(request):
            host.add_file(owned, changed)
            return {item.id for item in request.items if item.default_checked}

        report = _run(host, chooser, review)
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(owned))
        self.assertTrue(any(row["target"] == owned and row["approved"] and not row["executed"]
                            for row in report["actions"]))


if __name__ == "__main__":
    unittest.main()
