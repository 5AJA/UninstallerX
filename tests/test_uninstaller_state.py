"""Installed-app completion states must describe the actual removal and process result separately.

These cases use MemoryHost only. They never start a Windows uninstaller.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx.app import describe
from uninstallerx.audit import AuditError, AuditLog, verify
from uninstallerx.discovery import Candidate
from uninstallerx.hostapi import PeInfo, UninstallRecord, UninstallerResult
from uninstallerx.memhost import MemoryHost
from uninstallerx.pipeline import Limits, Pipeline
from uninstallerx.v3_pipeline import V3Pipeline


APP_EXE = r"C:\Program Files\Silverline Labs\Orbit Studio\OrbitStudio.exe"
UNINSTALLER = r"C:\Program Files\Silverline Labs\Orbit Studio\uninstall.exe"
LEFTOVER = r"C:\Users\fixture\AppData\Local\Temp\orbit-cache.tmp"


class QuietModel:
    last_call = None

    def choose(self, _request, options):
        return options[0]["id"]

    def start_required(self):
        pass

    def close(self):
        pass

    def investigate_step(self, _prompt, _payload, *, read_ids, candidate_ids, evidence_ids, operation):
        self.last_call = {"prompt_tokens": 1, "completion_tokens": 1,
                          "total_tokens": 2, "latency_s": 0.0}
        if operation == "read":
            return {"type": "search", "query": "Orbit Studio"}
        if operation == "ask_user":
            return {"type": "ask_user", "candidate_id": candidate_ids[0],
                    "question": "Does this belong to the app?"}
        return {"type": "finish", "selected": [], "uncertain_ids": []}


def installed_host():
    host = MemoryHost()
    host.add_file(APP_EXE, "MZ", PeInfo("Orbit Studio", "Silverline Labs", "Silverline Labs"))
    host.add_file(UNINSTALLER, "MZ", PeInfo("Orbit Studio", "Silverline Labs", "Silverline Labs"))
    host.add_uninstall_record("HKLM", "Orbit Studio", {
        "DisplayName": "Orbit Studio", "Publisher": "Silverline Labs",
        "DisplayIcon": APP_EXE, "InstallLocation": APP_EXE.rsplit("\\", 1)[0],
        "UninstallString": f'"{UNINSTALLER}"'})
    host.add_uninstaller(exe=UNINSTALLER, removes=[APP_EXE.rsplit("\\", 1)[0]],
                         removes_records=[("HKLM", "Orbit Studio")])
    host.add_file(LEFTOVER, "cache owner: Orbit Studio; vendor: Silverline Labs")
    return host


def run_job(host):
    with tempfile.TemporaryDirectory() as temporary:
        audit_path = Path(temporary) / "job.jsonl"
        report = V3Pipeline(QuietModel(), limits=Limits(seconds=1200, verify_wait=0,
                            model_max_calls=18, model_token_slots=73728)).run(
            "Remove Orbit Studio", host, lambda _request: True, audit_path, "job-state",
            reviewer=lambda request: {item.id for item in request.items if item.default_checked})
        events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert verify(audit_path)[0]
        return report, events


class InstalledUninstallerStateTests(unittest.TestCase):
    def test_approved_launch_error_is_a_failure_not_a_blocked_request(self):
        host = installed_host()

        def launch_error(_command, _timeout, *, on_event=None, target_removed=None):
            raise OSError("simulated launch error")

        host.run_uninstaller = launch_error
        report, events = run_job(host)
        self.assertEqual(report["status"], "uninstaller_failed", report)
        self.assertTrue(report["actions"][0].get("attempted"), report)
        self.assertIsNotNone(host.stat(APP_EXE))
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertTrue(any(e["event"] == "outcome" and e.get("ok") is False for e in events))
        self.assertFalse(any("done     run_uninstaller" in line for line in describe(report)))

    def test_target_removed_but_vendor_timed_out_defers_cleanup_without_claiming_primary_failure(self):
        host = installed_host()
        original_run = host.run_uninstaller

        def timed_out_after_removal(command, timeout, *, on_event=None, target_removed=None):
            result = original_run(command, timeout, on_event=on_event, target_removed=target_removed)
            return UninstallerResult(result.exit_code, "timed_out")

        host.run_uninstaller = timed_out_after_removal
        report, events = run_job(host)
        self.assertIsNone(host.stat(APP_EXE))
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertFalse(report.get("uninstaller_failed", False), report)
        self.assertTrue(any(e["event"] == "uninstall_verified" and e.get("removed") is True for e in events))
        self.assertFalse(any(e["event"] == "delete_attempt" and e.get("target") == LEFTOVER for e in events))

    def test_incomplete_vendor_states_are_not_presented_as_done_in_ui(self):
        for state in ("timed_out", "cancelled", "monitor_failed"):
            with self.subTest(state=state):
                report = {"status": "incomplete_cleanup", "method": "exact", "actions": [
                    {"op": "run_uninstaller", "target": "installer [hash]", "approved": True,
                     "executed": True, "run_state": state,
                     "error": f"uninstaller did not finish ({state})"}]}
                lines = describe(report)
                self.assertFalse(any("done     run_uninstaller" in line for line in lines), lines)
                self.assertTrue(any(state in line for line in lines), lines)

    def test_process_finished_but_app_still_present_is_uninstaller_failure(self):
        host = installed_host()
        host.run_uninstaller = lambda _command, _timeout, *, on_event=None, target_removed=None: UninstallerResult(0, "completed")
        report, events = run_job(host)
        self.assertEqual(report["status"], "uninstaller_failed", report)
        self.assertIsNotNone(host.stat(APP_EXE))
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertTrue(any(e["event"] == "uninstall_verified" and e.get("removed") is False for e in events))
        self.assertTrue(any(e["event"] == "outcome" and e.get("op") == "run_uninstaller"
                            and e.get("ok") is False for e in events))

    def test_monitor_error_after_target_disappears_keeps_cleanup_deferred(self):
        host = installed_host()
        original_run = host.run_uninstaller

        def fail_after_start(command, timeout, *, on_event=None, target_removed=None):
            original_run(command, timeout, on_event=on_event, target_removed=target_removed)
            raise OSError("simulated monitor failure")

        host.run_uninstaller = fail_after_start
        report, events = run_job(host)
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIsNone(host.stat(APP_EXE))
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertTrue(report["actions"][0]["started"])
        self.assertEqual(report["actions"][0]["run_state"], "monitor_failed")
        self.assertFalse(any(e["event"] == "delete_attempt" for e in events))

    def test_stable_target_removal_can_continue_with_tracked_child_active(self):
        host = installed_host()
        original_run = host.run_uninstaller

        def target_removed_while_child_active(command, timeout, *, on_event=None, target_removed=None):
            result = original_run(command, timeout, on_event=on_event, target_removed=target_removed)
            return UninstallerResult(result.exit_code, "primary_removed", True, 2, 1)

        host.run_uninstaller = target_removed_while_child_active
        report, events = run_job(host)
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual(report["actions"][0]["run_state"], "primary_removed")
        self.assertTrue(report["actions"][0]["target_removed_observed"])
        self.assertEqual(report["actions"][0]["active_processes"], 1)
        self.assertTrue(any(e["event"] == "uninstall_verified" and e.get("removed") is True for e in events))

    def test_target_removed_signal_is_rechecked_before_cleanup(self):
        host = installed_host()
        host.run_uninstaller = (lambda _command, _timeout, *, on_event=None, target_removed=None:
                                UninstallerResult(0, "primary_removed", True, 2, 1))
        report, events = run_job(host)
        self.assertEqual(report["status"], "uninstaller_failed", report)
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertFalse(report["actions"][0]["target_removed_observed"])
        self.assertFalse(any(e["event"] == "delete_attempt" for e in events))

    def test_audit_failure_after_start_does_not_become_launch_failure(self):
        host = installed_host()
        original_write = AuditLog.write

        def fail_progress(log, event, **fields):
            if event == "uninstaller_progress" and fields.get("stage") == "uninstaller_started":
                raise AuditError("simulated audit failure")
            return original_write(log, event, **fields)

        with patch.object(AuditLog, "write", fail_progress):
            report, events = run_job(host)
        self.assertEqual(report["status"], "incomplete_cleanup", report)
        self.assertIn("UX-AUDIT-INTERRUPTED", [alert["id"] for alert in report["alerts"]])
        self.assertTrue(report["actions"][0]["started"])
        self.assertTrue(report["actions"][0]["executed"])
        self.assertIsNotNone(host.stat(APP_EXE))
        self.assertIsNotNone(host.stat(LEFTOVER))
        self.assertFalse(any(e["event"] == "delete_attempt" for e in events))

    def test_matching_duplicate_registration_can_share_verified_primary(self):
        host = installed_host()
        rec = host.uninstall_records()[0]
        host.add_uninstall_record("HKCU", "Orbit Studio Duplicate", rec.values)
        host.add_uninstaller(exe=UNINSTALLER, removes=[APP_EXE.rsplit("\\", 1)[0]],
                             removes_records=[("HKLM", "Orbit Studio"),
                                              ("HKCU", "Orbit Studio Duplicate")])
        report, _events = run_job(host)
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual(sum(a["op"] == "run_uninstaller" for a in report["actions"]), 1)

    def test_one_completed_uninstaller_cannot_validate_a_different_missing_candidate(self):
        other_record = UninstallRecord("HKLM", "Orbit Studio Secondary", {
            "DisplayName": "Orbit Studio", "Publisher": "Different Publisher"})
        other = Candidate("c-secondary", "win32", "Orbit Studio", "Different Publisher",
                          None, None, other_record, ("Orbit Studio",), "exact_name")
        report = {"actions": [{"op": "run_uninstaller", "candidate_id": "c-primary",
                               "executed": True, "run_state": "completed"}], "notes": []}
        self.assertIsNone(Pipeline._already_gone(other, report))
        self.assertTrue(any("not remove" in note for note in report["notes"]))


if __name__ == "__main__":
    unittest.main()
