"""Chrome-style AppData leftovers after a successful official uninstall (MemoryHost only)."""

import json
import tempfile
import unittest
from pathlib import Path

from uninstallerx.audit import verify
from uninstallerx.hostapi import PeInfo
from uninstallerx.memhost import MemoryHost
from uninstallerx.v3_pipeline import V3Pipeline


INSTALL = r"C:\Program Files\Google\Chrome\Application"
EXE = INSTALL + r"\chrome.exe"
SETUP = INSTALL + r"\setup.exe"
APPDATA = r"C:\Users\fixture\AppData\Local\Google\Chrome"
ROAMING = r"C:\Users\fixture\AppData\Roaming\Google\Chrome"
DOWNLOADED_INSTALLER = r"C:\Users\fixture\Downloads\ChromeSetup.exe"
UNRELATED_LOCKED = r"C:\Users\fixture\AppData\Local\Comms\UnistoreDB\store.vol"


def chrome_host(*, include_owned: bool = True) -> MemoryHost:
    host = MemoryHost()
    host.add_file(EXE, "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
    host.add_file(SETUP, "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
    host.add_uninstall_record("HKLM", "Google Chrome", {
        "DisplayName": "Google Chrome", "Publisher": "Google LLC",
        "DisplayIcon": EXE, "InstallLocation": INSTALL,
        "UninstallString": f'"{SETUP}" --uninstall'})
    host.add_uninstaller(exe=SETUP, removes=[r"C:\Program Files\Google\Chrome"],
                         removes_records=[("HKLM", "Google Chrome")])
    if include_owned:
        host.add_file(APPDATA + r"\User Data\Default\History", "Chrome profile history")
        host.add_file(APPDATA + r"\User Data\Default\Preferences", '{"owner":"Google Chrome"}')
        host.add_file(APPDATA + r"\Local State", '{"browser":"Google Chrome"}')
        host.add_file(ROAMING + r"\browser.log", "Google Chrome settings")
    return host


class ChromeModel:
    def __init__(self, *, select_appdata: bool, select_roaming: bool = False):
        self.select_appdata = select_appdata
        self.select_roaming = select_roaming
        self.seen_candidates = []
        self.last_call = None

    def choose(self, _request, options):
        return options[0]["id"]

    def start_required(self):
        pass

    def close(self):
        pass

    def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        self.last_call = {"prompt_tokens": 1, "completion_tokens": 1,
                          "total_tokens": 2, "latency_s": 0.0}
        if operation == "read":
            return {"type": "search", "query": "Google Chrome"}
        if operation == "ask_user":
            return {"type": "ask_user", "candidate_id": candidate_ids[0],
                    "question": "Does this belong to Chrome?"}
        self.seen_candidates.extend(payload["candidates"])
        selected = []
        if self.select_appdata or self.select_roaming:
            for item in payload["candidates"]:
                if (item["path"] == APPDATA and self.select_appdata or
                        item["path"] == ROAMING and self.select_roaming):
                    selected.append({"id": item["id"],
                                     "evidence_ids": [item["clues"][0]["id"]],
                                     "reason": "Google Chrome profile beneath Google publisher folder"})
        return {"type": "finish", "selected": selected, "uncertain_ids": []}


def run_job(host: MemoryHost, model: ChromeModel, request: str = "remove chrome"):
    with tempfile.TemporaryDirectory() as tmp:
        audit_path = Path(tmp) / "job.jsonl"
        report = V3Pipeline(model).run(
            request, host, lambda _request: True, audit_path, "job-chrome-appdata",
            reviewer=lambda request: {item.id for item in request.items if item.default_checked})
        events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert verify(audit_path)[0]
        return report, events


class ChromeAppDataTests(unittest.TestCase):
    def test_known_appdata_folder_is_observed_and_can_be_reviewed_for_deletion(self):
        host = chrome_host()
        model = ChromeModel(select_appdata=True)
        report, events = run_job(host, model)
        self.assertIsNone(host.stat(EXE))
        self.assertIn(APPDATA, [item["path"] for item in model.seen_candidates])
        self.assertIn(ROAMING, [item["path"] for item in model.seen_candidates])
        self.assertTrue(any(a["op"] == "delete_path" and a["target"] == APPDATA and a["executed"]
                            for a in report["actions"]), report)
        self.assertIsNone(host.stat(APPDATA))
        self.assertTrue(any(e["event"] == "delete_attempt" and e.get("target") == APPDATA for e in events))
        self.assertIsNotNone(host.stat(ROAMING))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(ROAMING, report["investigation"]["unresolved_paths"])

    def test_omitted_known_appdata_folder_is_not_reported_as_complete_cleanup(self):
        host = chrome_host()
        model = ChromeModel(select_appdata=False)
        report, _events = run_job(host, model)
        self.assertIsNone(host.stat(EXE))
        self.assertIn(APPDATA, [item["path"] for item in model.seen_candidates])
        self.assertIn(ROAMING, [item["path"] for item in model.seen_candidates])
        self.assertIsNotNone(host.stat(APPDATA))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn(APPDATA, report["investigation"]["unresolved_paths"])

    def test_unrelated_chrome_named_folder_under_other_publisher_is_not_mandatory(self):
        host = chrome_host(include_owned=False)
        unrelated = r"C:\Users\fixture\AppData\Local\Research\Chrome"
        host.add_file(unrelated + r"\notes.txt", "Research notes about Chrome, owner Research")
        model = ChromeModel(select_appdata=False)
        report, _events = run_job(host, model)
        self.assertIsNotNone(host.stat(unrelated))
        self.assertEqual(report["status"], "removed", report)
        self.assertNotIn(unrelated, report["investigation"].get("unresolved_paths", []))

    def test_chrome_request_does_not_remove_downloaded_setup_as_the_browser(self):
        # A later run after Chrome's normal uninstall can see only its downloaded installer. Its PE product is
        # Google Installer, so it is evidence of an installer artifact, not an installed Chrome browser.
        host = MemoryHost()
        host.add_file(DOWNLOADED_INSTALLER, "MZ", PeInfo("Google Installer", "Google LLC", "Google LLC"))
        host.add_file(APPDATA + r"\User Data\Default\Preferences", '{"owner":"Google Chrome"}')
        model = ChromeModel(select_appdata=False)
        report, events = run_job(host, model)
        self.assertIsNotNone(host.stat(DOWNLOADED_INSTALLER), report)
        self.assertIsNotNone(host.stat(APPDATA))
        self.assertNotEqual(report["status"], "removed", report)
        self.assertFalse(any(e["event"] == "delete_attempt" and e.get("target") == DOWNLOADED_INSTALLER
                             for e in events))

    def test_explicit_setup_filename_request_can_remove_the_downloaded_installer(self):
        host = MemoryHost()
        host.add_file(DOWNLOADED_INSTALLER, "MZ", PeInfo("Google Installer", "Google LLC", "Google LLC"))
        model = ChromeModel(select_appdata=False)
        report, events = run_job(host, model, "remove ChromeSetup.exe")
        self.assertIsNone(host.stat(DOWNLOADED_INSTALLER), report)
        self.assertEqual(report["status"], "removed", report)
        self.assertTrue(any(e["event"] == "delete_attempt" and e.get("target") == DOWNLOADED_INSTALLER
                            for e in events))

    def test_unrelated_locked_comms_file_is_nonfatal_after_chrome_leftovers_are_removed(self):
        host = chrome_host()
        host.add_file(UNRELATED_LOCKED, "unrelated system data")
        original_search = host.search_file_content

        def search_with_locked_file(path, terms, *, max_bytes=2_097_152, max_hits=3):
            if path == UNRELATED_LOCKED:
                raise OSError("unrelated database is locked")
            return original_search(path, terms, max_bytes=max_bytes, max_hits=max_hits)

        host.search_file_content = search_with_locked_file
        model = ChromeModel(select_appdata=True, select_roaming=True)
        report, _events = run_job(host, model)
        self.assertIsNone(host.stat(APPDATA), report)
        self.assertIsNone(host.stat(ROAMING), report)
        self.assertIsNotNone(host.stat(UNRELATED_LOCKED))
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual(report["investigation"]["unreadable_unrelated"], 1)
        self.assertFalse(any("Comms" in error for error in report["investigation"]["errors"]))

    def test_large_chrome_profile_is_split_reviewed_and_fully_removed(self):
        host = chrome_host(include_owned=False)
        for folder in ("Cache A", "Cache B"):
            for index in range(2050):
                host.add_file(APPDATA + rf"\{folder}\item-{index:04d}.bin", b"x")
        model = ChromeModel(select_appdata=True)
        reviewed = []
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "large-chrome.jsonl"

            def review(request):
                reviewed.extend(request.items)
                return {item.id for item in request.items if item.default_checked}

            report = V3Pipeline(model).run("remove chrome", host, lambda _req: True,
                                           audit, "large-chrome", reviewer=review)
            self.assertTrue(verify(audit)[0])
        self.assertEqual(report["status"], "removed", report)
        self.assertGreaterEqual(len(reviewed), 2)
        self.assertTrue(all(item.allowed and item.default_checked for item in reviewed))
        self.assertIsNone(host.stat(APPDATA))
        self.assertTrue(any(row.get("source") == "model_selected_parent_cleanup" and row["executed"]
                            for row in report["actions"]))

    def test_skipped_large_profile_chunk_preserves_parent(self):
        host = chrome_host(include_owned=False)
        for folder in ("Cache A", "Cache B"):
            for index in range(2050):
                host.add_file(APPDATA + rf"\{folder}\item-{index:04d}.bin", b"x")
        model = ChromeModel(select_appdata=True)
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "large-chrome-skip.jsonl"

            def review(request):
                return {item.id for item in request.items[1:] if item.default_checked}

            report = V3Pipeline(model).run("remove chrome", host, lambda _req: True,
                                           audit, "large-chrome-skip", reviewer=review)
            self.assertTrue(verify(audit)[0])
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(APPDATA))
        self.assertFalse(any(row.get("source") == "model_selected_parent_cleanup" and row["executed"]
                             for row in report["actions"]))

    def test_flat_profile_needing_over_fifty_chunks_is_reported_without_deletion(self):
        host = chrome_host(include_owned=False)
        for index in range(4100):
            host.add_file(APPDATA + rf"\item-{index:04d}.bin", b"x")
        report, _events = run_job(host, ChromeModel(select_appdata=True))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNotNone(host.stat(APPDATA))
        self.assertIn(APPDATA, report["investigation"]["snapshot_unresolved_paths"])
        self.assertIn("split_folder_change_budget", report["investigation"]["limited"])
        self.assertFalse(any(row["target"].startswith(APPDATA + "\\") and row["executed"]
                             for row in report["actions"]))


if __name__ == "__main__":
    unittest.main()
