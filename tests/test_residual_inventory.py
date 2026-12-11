"""Installed-app residual inventory across ordinary user download locations."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx.audit import verify
from uninstallerx.discovery import Candidate, _installer_explicitly_requested
from uninstallerx.hostapi import MSI_CFB_SIGNATURE, MsiMetadata, PeInfo, path_key
from uninstallerx.memhost import MemoryHost
from uninstallerx.v3_pipeline import V3Pipeline


APP = "Orbit Studio"
PUBLISHER = "Silverline Labs"
DESKTOP = r"C:\Users\fixture\Desktop"
DOWNLOADS = r"C:\Users\fixture\Downloads"


def installed_host() -> MemoryHost:
    host = MemoryHost()
    install = r"C:\Program Files\Silverline Labs\Orbit Studio"
    exe = install + r"\OrbitStudio.exe"
    uninstall = install + r"\uninstall.exe"
    host.add_file(exe, b"MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
    host.add_file(uninstall, b"MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
    host.add_uninstall_record("HKLM", APP, {
        "DisplayName": APP,
        "Publisher": PUBLISHER,
        "DisplayIcon": exe,
        "InstallLocation": install,
        "UninstallString": f'"{uninstall}"',
    })
    host.add_uninstaller(exe=uninstall, removes=[install], removes_records=[("HKLM", APP)])
    return host


class SelectingModel:
    """Select only explicitly named paths and retain the offered candidate list."""

    def __init__(self, *selected_paths: str, search_query: str = APP) -> None:
        self.selected_paths = {path_key(path) for path in selected_paths}
        self.search_query = search_query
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
            return {"type": "search", "query": self.search_query}
        if operation != "finish":
            raise AssertionError(operation)
        self.candidates.extend(payload["candidates"])
        selected = [item for item in payload["candidates"]
                    if path_key(item["path"]) in self.selected_paths]
        return {"type": "finish", "selected": [
            {"id": item["id"], "evidence_ids": [item["clues"][0]["id"]],
             "reason": "Installer metadata matches the selected app"}
            for item in selected], "uncertain_ids": []}


def run_job(host: MemoryHost, model: SelectingModel, reviewer=None,
            request: str = "Remove Orbit Studio") -> dict:
    with tempfile.TemporaryDirectory() as temporary:
        audit = Path(temporary) / "job.jsonl"
        report = V3Pipeline(model).run(
            request, host, lambda _request: True, audit, "job-user-inventory",
            reviewer=reviewer or (lambda request: {
                item.id for item in request.items if item.default_checked}))
        assert verify(audit)[0], "audit chain is invalid"
        return report


class ResidualInventoryTests(unittest.TestCase):
    @staticmethod
    def chrome_host() -> MemoryHost:
        host = MemoryHost()
        install = r"C:\Program Files\Google\Chrome\Application"
        exe = install + r"\chrome.exe"
        uninstaller = install + r"\setup.exe"
        host.add_file(exe, b"MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
        host.add_file(uninstaller, b"MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
        host.add_uninstall_record("HKLM", "Google Chrome", {
            "DisplayName": "Google Chrome", "Publisher": "Google LLC",
            "DisplayIcon": exe, "InstallLocation": install,
            "UninstallString": f'"{uninstaller}" --uninstall',
        })
        host.add_uninstaller(exe=uninstaller, removes=[install],
                             removes_records=[("HKLM", "Google Chrome")])
        return host

    def test_generic_vendor_bootstrapper_with_app_specific_filename_is_reviewable(self):
        host = self.chrome_host()
        setup = DOWNLOADS + r"\ChromeSetup.exe"
        # Real bootstrappers can identify their updater rather than the installed product in PE metadata.
        host.add_file(setup, b"MZ installer", PeInfo("Google Installer (x86)", "Google LLC",
                                                      "Google LLC", "GoogleUpdateSetup.exe"))
        model = SelectingModel(setup, search_query="Google Chrome")
        reviews = []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report = run_job(host, model, review, request="Remove Google Chrome")
        self.assertEqual([entry["type"] for entry in report["identified"]], ["win32"])
        self.assertIsNone(host.stat(setup), report)
        offered = [item for item in model.candidates if path_key(item["path"]) == path_key(setup)]
        self.assertEqual([item["kind"] for item in offered], ["installer_exe"])
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(setup)]
        self.assertEqual(len(reviewed), 1)
        self.assertTrue(reviewed[0].allowed, reviewed[0].warning)
        self.assertTrue(reviewed[0].default_checked)
        self.assertTrue(any(row["target"] == setup and row["executed"] for row in report["actions"]))

    def test_omitted_generic_bootstrapper_is_reported_as_unresolved(self):
        host = self.chrome_host()
        setup = DOWNLOADS + r"\ChromeSetup.exe"
        host.add_file(setup, b"MZ installer", PeInfo("Google Installer (x86)", "Google LLC",
                                                      "Google LLC", "GoogleUpdateSetup.exe"))
        model = SelectingModel(search_query="Google Chrome")
        report = run_job(host, model, request="Remove Google Chrome")
        self.assertIsNotNone(host.stat(setup))
        self.assertTrue(any(path_key(item["path"]) == path_key(setup)
                            for item in model.candidates))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(setup, report["investigation"]["unresolved_paths"])

    def test_app_named_bootstrapper_with_other_same_vendor_product_is_blocked(self):
        host = self.chrome_host()
        misleading = DOWNLOADS + r"\ChromeSetup.exe"
        drive_exe = r"C:\Program Files\Google\Drive\GoogleDrive.exe"
        host.add_file(drive_exe, b"MZ", PeInfo("Google Drive", "Google LLC", "Google LLC"))
        host.add_uninstall_record("HKLM", "Google Drive", {
            "DisplayName": "Google Drive", "Publisher": "Google LLC",
            "DisplayIcon": drive_exe, "InstallLocation": r"C:\Program Files\Google\Drive",
        })
        host.add_file(misleading, b"MZ different product", PeInfo(
            "Google Drive", "Google LLC", "Google LLC", "GoogleDriveSetup.exe"))
        model = SelectingModel(misleading, search_query="Google Chrome")
        reviews = []
        report = run_job(host, model, lambda request: (reviews.append(request), {
            item.id for item in request.items if item.default_checked})[1],
            request="Remove Google Chrome")
        self.assertIsNotNone(host.stat(misleading), report)
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(misleading)]
        self.assertEqual(len(reviewed), 1)
        self.assertFalse(reviewed[0].allowed)
        self.assertFalse(reviewed[0].default_checked)
        self.assertFalse(any(row["target"] == misleading and row["executed"]
                             for row in report["actions"]))

    def test_nonexistent_same_vendor_record_cannot_block_generic_bootstrapper(self):
        host = self.chrome_host()
        setup = DOWNLOADS + r"\ChromeSetup.exe"
        host.add_file(setup, b"MZ installer", PeInfo("Google Installer (x86)", "Google LLC",
                                                      "Google LLC", "GoogleUpdateSetup.exe"))
        # An uninstall-registry entry alone is not independent evidence that this other product exists.
        missing_exe = r"C:\Program Files\Google\Installer\GoogleInstaller.exe"
        host.add_uninstall_record("HKLM", "Google Installer", {
            "DisplayName": "Google Installer", "Publisher": "Google LLC",
            "DisplayIcon": missing_exe,
            "InstallLocation": r"C:\Program Files\Google\Installer",
        })
        model = SelectingModel(setup, search_query="Google Chrome")
        reviews = []
        report = run_job(host, model, lambda request: (reviews.append(request), {
            item.id for item in request.items if item.default_checked})[1],
            request="Remove Google Chrome")
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(setup)]
        self.assertEqual(len(reviewed), 1)
        self.assertTrue(reviewed[0].allowed, reviewed[0].warning)
        self.assertTrue(reviewed[0].default_checked)
        self.assertIsNone(host.stat(setup), report)

    def test_only_exact_installer_filename_or_path_is_an_explicit_file_request(self):
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        candidate = Candidate("c1", "portable", APP, PUBLISHER, None, setup, None, (APP,))
        self.assertFalse(_installer_explicitly_requested(candidate, "remove Orbit Studio"))
        self.assertFalse(_installer_explicitly_requested(candidate, "remove Orbit Studio Setup"))
        self.assertFalse(_installer_explicitly_requested(candidate, "remove Orbit Studio 9 Setup.exe"))
        self.assertTrue(_installer_explicitly_requested(candidate, "remove Orbit Studio 3.1 Setup.exe"))
        self.assertTrue(_installer_explicitly_requested(candidate, f"remove {setup}"))

    def test_exact_installer_filename_request_targets_only_that_file(self):
        host = installed_host()
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        host.add_file(setup, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                       "OrbitStudioSetup.exe"))
        report = run_job(host, SelectingModel(), request="remove Orbit Studio 3.1 Setup.exe")
        self.assertEqual([entry["type"] for entry in report["identified"]], ["portable"])
        self.assertIsNone(host.stat(setup))
        self.assertIsNotNone(host.stat(r"C:\Program Files\Silverline Labs\Orbit Studio\OrbitStudio.exe"))

    def test_app_name_does_not_request_a_downloaded_setup_file_as_primary(self):
        host = installed_host()
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        host.add_file(setup, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                       "OrbitStudioSetup.exe"))
        report = run_job(host, SelectingModel())
        self.assertEqual([entry["type"] for entry in report["identified"]], ["win32"])
        self.assertIsNotNone(host.stat(setup))
        self.assertFalse(any(action["stage"] == "portable" for action in report["actions"]))

    def test_app_name_does_not_request_a_suffixless_downloaded_exe_as_primary(self):
        host = installed_host()
        saved_installer = DOWNLOADS + r"\Orbit Studio 3.1.exe"
        host.add_file(saved_installer, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                               "OrbitStudio.exe"))
        report = run_job(host, SelectingModel())
        self.assertEqual([entry["type"] for entry in report["identified"]], ["win32"])
        self.assertIsNotNone(host.stat(saved_installer))
        self.assertFalse(any(action["stage"] == "portable" for action in report["actions"]))

    def test_downloaded_setup_exe_reaches_ai_review_and_deletion(self):
        host = installed_host()
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        host.add_file(setup, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                       "OrbitStudioSetup.exe"))
        model = SelectingModel(setup)
        reviews = []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report = run_job(host, model, review)
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(setup))
        offered = [item for item in model.candidates if path_key(item["path"]) == path_key(setup)]
        self.assertEqual(len(offered), 1)
        self.assertTrue(any(APP in clue["text"] for clue in offered[0]["clues"]))
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(setup)]
        self.assertEqual(len(reviewed), 1)
        self.assertTrue(reviewed[0].allowed)
        self.assertTrue(reviewed[0].default_checked)
        self.assertTrue(any(row["target"] == setup and row["executed"]
                            for row in report["actions"]))

    def test_matching_filename_with_other_pe_identity_is_not_deleted(self):
        host = installed_host()
        decoy = DESKTOP + r"\Orbit Studio 9 Setup.exe"
        host.add_file(decoy, b"MZ unrelated", PeInfo("Research Atlas", "Other Company",
                                                     "Other Company", "AtlasSetup.exe"))
        model = SelectingModel(decoy)
        reviews = []
        run_job(host, model, lambda request: (reviews.append(request),
                                               {item.id for item in request.items
                                                if item.default_checked})[1])
        self.assertIsNotNone(host.stat(decoy))
        reviewed = [item for request in reviews for item in request.items
                    if path_key(item.target) == path_key(decoy)]
        self.assertTrue(any(path_key(item["path"]) == path_key(decoy)
                            for item in model.candidates))
        self.assertEqual(len(reviewed), 1)
        self.assertFalse(reviewed[0].allowed)
        self.assertFalse(reviewed[0].default_checked)

    def test_installed_app_msi_distribution_is_reviewed_while_other_msi_is_blocked(self):
        host = installed_host()
        owned = DOWNLOADS + r"\Orbit Studio 3.1.msi"
        decoy = DESKTOP + r"\Orbit Studio 9 Setup.msi"
        content = MSI_CFB_SIGNATURE + bytes(504)
        host.add_file(owned, content, msi=MsiMetadata(
            owned, len(content), APP, PUBLISHER,
            "{90160000-008C-0000-1000-0000000FF1CE}"))
        host.add_file(decoy, content, msi=MsiMetadata(
            decoy, len(content), "Research Atlas", "Other Company",
            "{90160000-008C-0000-1000-0000000AA1CE}"))
        model = SelectingModel(owned, decoy)
        reviews = []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report = run_job(host, model, review)
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(decoy))
        offered = {path_key(item["path"]) for item in model.candidates}
        self.assertIn(path_key(owned), offered)
        self.assertIn(path_key(decoy), offered)
        reviewed = {path_key(item.target): item for request in reviews for item in request.items}
        self.assertTrue(reviewed[path_key(owned)].allowed)
        self.assertTrue(reviewed[path_key(owned)].default_checked)
        self.assertFalse(reviewed[path_key(decoy)].allowed)
        self.assertFalse(reviewed[path_key(decoy)].default_checked)
        self.assertTrue(any(row["target"] == owned and row["executed"]
                            for row in report["actions"]))

    def test_named_unsupported_archives_are_reported_not_silently_ignored(self):
        host = installed_host()
        seven_zip = DOWNLOADS + r"\Orbit Studio 3.1.7z"
        img = DESKTOP + r"\Orbit Studio 3.1.img"
        zip_file = DOWNLOADS + r"\Orbit Studio 3.1.zip"
        msix = DESKTOP + r"\Orbit Studio 3.1.msix"
        unrelated = DESKTOP + r"\Orbit Studio review.7z"
        host.add_file(seven_zip, b"7z archive")
        host.add_file(img, b"disk image")
        host.add_file(zip_file, b"ZIP archive")
        host.add_file(msix, b"MSIX package")
        host.add_file(unrelated, b"notes")
        report = run_job(host, SelectingModel())
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        unassessed = report["investigation"]["unassessed_paths"]
        self.assertIn(seven_zip, unassessed)
        self.assertIn(img, unassessed)
        self.assertIn(zip_file, unassessed)
        self.assertIn(msix, unassessed)
        self.assertNotIn(unrelated, unassessed)
        self.assertIsNotNone(host.stat(seven_zip))
        self.assertIsNotNone(host.stat(img))
        from uninstallerx.app import describe
        self.assertTrue(any(seven_zip in line for line in describe(report)))

    def test_many_unrelated_exes_do_not_hide_named_setup(self):
        host = installed_host()
        for index in range(90):
            host.add_file(DOWNLOADS + rf"\A{index:03d} Setup.exe", b"MZ",
                          PeInfo("Other Utility", "Other Company", "Other Company"))
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        host.add_file(setup, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                       "OrbitStudioSetup.exe"))
        model = SelectingModel(setup)
        report = run_job(host, model)
        self.assertTrue(any(path_key(item["path"]) == path_key(setup)
                            for item in model.candidates), report)
        self.assertIsNone(host.stat(setup))

    def test_selected_file_snapshot_limit_is_reported_without_deletion(self):
        host = installed_host()
        setup = DOWNLOADS + r"\Orbit Studio 3.1 Setup.exe"
        host.add_file(setup, b"MZ installer", PeInfo(APP, PUBLISHER, PUBLISHER,
                                                       "OrbitStudioSetup.exe"))
        original = host.path_snapshot

        def snapshot(path, *, deep=False):
            if path_key(path) == path_key(setup):
                raise OSError("file snapshot exceeds 512 MiB")
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=snapshot):
            report = run_job(host, SelectingModel(setup))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(setup, report["investigation"]["snapshot_unresolved_paths"])
        self.assertIsNotNone(host.stat(setup))

    def test_appdata_named_file_snapshot_failure_is_not_silently_dropped(self):
        host = installed_host()
        leftover = r"C:\Users\fixture\AppData\Local\OrbitStudio-cache"
        host.add_file(leftover, b"cache owner: Orbit Studio; vendor: Silverline Labs")
        original = host.path_snapshot

        def snapshot(path, *, deep=False):
            if path_key(path) == path_key(leftover):
                raise OSError("file snapshot exceeds 512 MiB")
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=snapshot):
            report = run_job(host, SelectingModel(leftover))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(leftover, report["investigation"]["snapshot_unresolved_paths"])
        self.assertIsNotNone(host.stat(leftover))


if __name__ == "__main__":
    unittest.main()
