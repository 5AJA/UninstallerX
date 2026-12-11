"""Installed-app ZIP leftovers must pass AI, review and bounded archive guards."""
from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from uninstallerx.audit import verify
from uninstallerx.hostapi import PeInfo, path_key
from uninstallerx.memhost import MemoryHost
from uninstallerx.v3_pipeline import V3Pipeline


APP = "Orbit Studio"
PUBLISHER = "Silverline Labs"
DESKTOP = r"C:\Users\fixture\Desktop"
DOWNLOADS = r"C:\Users\fixture\Downloads"


def _zip(entries: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return stream.getvalue()


def _host() -> MemoryHost:
    host = MemoryHost()
    install = r"C:\Program Files\Silverline Labs\Orbit Studio"
    exe = install + r"\OrbitStudio.exe"
    uninstaller = install + r"\uninstall.exe"
    host.add_file(exe, "MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
    host.add_file(uninstaller, "MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
    host.add_uninstall_record("HKLM", APP, {
        "DisplayName": APP, "Publisher": PUBLISHER, "DisplayIcon": exe,
        "InstallLocation": install, "UninstallString": f'"{uninstaller}"',
    })
    host.add_uninstaller(exe=uninstaller, removes=[install], removes_records=[("HKLM", APP)])
    return host


class SelectingModel:
    def __init__(self, *paths: str) -> None:
        self.selected = {path_key(p) for p in paths}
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
                  if path_key(item["path"]) in self.selected]
        return {"type": "finish", "selected": [
            {"id": item["id"], "evidence_ids": [item["clues"][0]["id"]],
             "reason": "App-specific installer programs in ZIP"}
            for item in chosen], "uncertain_ids": []}


def _run(host: MemoryHost, model: SelectingModel, reviewer=None) -> dict:
    with tempfile.TemporaryDirectory() as temporary:
        audit = Path(temporary) / "audit.jsonl"
        report = V3Pipeline(model).run(
            "Remove Orbit Studio", host, lambda _request: True, audit, "job-installed-zip",
            reviewer=reviewer or (lambda request: {item.id for item in request.items
                                                   if item.default_checked}))
        assert verify(audit)[0], "audit chain invalid"
        return report


class InstalledZipTests(unittest.TestCase):
    def test_app_installer_zip_is_model_selected_reviewed_and_deleted(self):
        host = _host()
        target = DOWNLOADS + r"\Orbit Studio 3.1.zip"
        host.add_file(target, _zip({"OrbitStudioSetup.exe": b"MZ installer"}))
        model = SelectingModel(target)
        reviews = []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report = _run(host, model, review)
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(target))
        candidate = next(item for item in model.candidates if path_key(item["path"]) == path_key(target))
        self.assertEqual(candidate["kind"], "installer_zip")
        self.assertTrue(any("OrbitStudioSetup.exe" in clue["text"] for clue in candidate["clues"]))
        reviewed = next(item for request in reviews for item in request.items
                        if path_key(item.target) == path_key(target))
        self.assertTrue(reviewed.allowed)
        self.assertTrue(reviewed.default_checked)
        self.assertTrue(any(row["target"] == target and row["executed"] for row in report["actions"]))

    def test_generic_zip_filename_is_found_by_app_specific_member(self):
        host = _host()
        target = DESKTOP + r"\Bundle.zip"
        host.add_file(target, _zip({"OrbitStudioSetup.exe": b"MZ installer"}))
        model = SelectingModel(target)
        report = _run(host, model)
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(target))
        self.assertTrue(any(path_key(item["path"]) == path_key(target)
                            for item in model.candidates))

    def test_app_named_zip_with_only_other_program_is_unassessed(self):
        host = _host()
        target = DOWNLOADS + r"\Orbit Studio 3.1.zip"
        host.add_file(target, _zip({"AtlasSetup.exe": b"MZ unrelated"}))
        model = SelectingModel(target)
        report = _run(host, model)
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(target, report["investigation"]["unassessed_paths"])
        self.assertIsNotNone(host.stat(target))
        self.assertFalse(any(path_key(item["path"]) == path_key(target)
                             for item in model.candidates))

    def test_mixed_executable_and_personal_document_zip_are_blocked(self):
        for extra in ("AtlasSetup.exe", "personal.pdf"):
            with self.subTest(extra=extra):
                host = _host()
                target = DOWNLOADS + r"\Orbit Studio 3.1.zip"
                host.add_file(target, _zip({"OrbitStudioSetup.exe": b"MZ installer", extra: b"other"}))
                model = SelectingModel(target)
                reviews = []
                report = _run(host, model, lambda request: (
                    reviews.append(request), {item.id for item in request.items
                                              if item.default_checked})[1])
                self.assertEqual(report["status"], "incomplete_cleanup", report)
                self.assertIsNotNone(host.stat(target))
                reviewed = next(item for request in reviews for item in request.items
                                if path_key(item.target) == path_key(target))
                self.assertFalse(reviewed.allowed)
                self.assertFalse(reviewed.default_checked)

    def test_zip_change_after_review_is_not_deleted(self):
        host = _host()
        target = DOWNLOADS + r"\Orbit Studio 3.1.zip"
        host.add_file(target, _zip({"OrbitStudioSetup.exe": b"first"}))
        model = SelectingModel(target)

        def review(request):
            host.add_file(target, _zip({"OrbitStudioSetup.exe": b"changed"}))
            return {item.id for item in request.items if item.default_checked}

        report = _run(host, model, review)
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(target))
        self.assertTrue(any(row["target"] == target and row["approved"] and not row["executed"]
                            for row in report["actions"]))

    def test_unselected_zip_remains_and_is_reported_incomplete_without_whole_snapshot(self):
        host = _host()
        target = DOWNLOADS + r"\Orbit Studio 3.1.zip"
        host.add_file(target, _zip({"OrbitStudioSetup.exe": b"installer"}))
        original = host.path_snapshot

        def snapshot(path, *, deep=False):
            if path_key(path) == path_key(target):
                raise AssertionError("unselected archive was fully hashed")
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=snapshot):
            report = _run(host, SelectingModel())
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(target))
        self.assertIn(target, report["investigation"]["unresolved_paths"])


if __name__ == "__main__":
    unittest.main()
