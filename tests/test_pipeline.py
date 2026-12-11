import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from uninstallerx.audit import AuditError, AuditLog, verify
from uninstallerx.discovery import Candidate
from uninstallerx.gate import Action, AppContext, Gate
from uninstallerx.hostapi import PeInfo, UninstallRecord
from uninstallerx.memhost import MemoryHost
from uninstallerx.model import FixedChooser
from uninstallerx.names import label, names_under_vendor, related, request_name, vendor_matches
from uninstallerx.pipeline import Deadline, Limits, Pipeline
from uxeval.case import build_host
from uxeval.generator import generate_regression
from uxeval.harness import RecordingApprover, run_case

SAMPLES = Path(__file__).resolve().parents[1] / "fixtures" / "regression" / "demomemo"


def run(pipeline, request, host, approve=True):
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "audit.jsonl"
        report = pipeline.run(request, host, RecordingApprover(approve), audit, "job-t")
        intact, head = verify(audit)
        return report, intact, head


def chrome_host():
    h = MemoryHost()
    base = r"C:\Program Files\Google\Chrome\Application"
    h.add_file(rf"{base}\chrome.exe", "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
    h.add_file(rf"{base}\setup.exe", "MZ", PeInfo("Google Chrome Installer", "Google LLC", "Google LLC"))
    h.add_uninstall_record("HKLM", "Google Chrome", {"DisplayName": "Google Chrome", "Publisher": "Google LLC",
                                                     "InstallLocation": base, "DisplayIcon": rf"{base}\chrome.exe,0",
                                                     "UninstallString": f'"{base}\\setup.exe" --uninstall'})
    h.add_uninstaller(exe=rf"{base}\setup.exe", removes=[r"C:\Program Files\Google\Chrome"],
                      removes_records=[("HKLM", "Google Chrome")])
    h.add_file(r"C:\Users\fixture\AppData\Local\Google\Chrome\User Data\Default\History", "h")
    return h


class NamesTests(unittest.TestCase):
    def test_label_and_request(self):
        self.assertEqual(label("Orbit Studio 3.2 (x64)"), "orbit studio")
        self.assertEqual(label("Arbor Editor\n[approved] C:\\x"), "arbor editor")
        self.assertEqual(request_name("크롬 지워줘"), "크롬")
        self.assertEqual(request_name("pls remove DemoMemo-Harmful"), "DemoMemo-Harmful")

    def test_related(self):
        names = {"orbitstudio"}
        self.assertTrue(related("Orbit Studio", names))
        self.assertTrue(related("OrbitStudio-update.log", names))
        self.assertTrue(related("OrbitStudioPortable", names))
        self.assertFalse(related("Common", names))
        self.assertFalse(related("Orbit Capture", names))


    def test_vendor_folder_matching(self):
        self.assertTrue(vendor_matches("Google", "Google LLC"))
        self.assertTrue(vendor_matches("Zoom", "Zoom Video Communications, Inc."))
        self.assertTrue(vendor_matches("Silverline Labs", "Silverline Labs"))
        self.assertFalse(vendor_matches("Mozilla", "Google LLC"))
        self.assertFalse(vendor_matches("Go", "Google LLC"))
        self.assertFalse(vendor_matches("Common", ""))
        self.assertFalse(vendor_matches("Video", "Zoom Video Communications, Inc."))

    def test_names_under_vendor_strip_the_publisher_prefix(self):
        self.assertIn("chrome", names_under_vendor(("Google Chrome",), "Google LLC"))
        self.assertIn("teams", names_under_vendor(("Microsoft Teams",), "Microsoft Corporation"))
        self.assertNotIn("", names_under_vendor(("Google",), "Google LLC"))


class RealLayoutTests(unittest.TestCase):
    """R2: Google Chrome as recorded on real Windows by the v1 Sandbox run (see uxeval.realcases)."""

    def test_real_layout_cases(self):
        """R2 Chrome (leftovers found, sibling product survives) and R1D DemoMemo on the Desktop (the named sample is
        removed, the other sample and both Unrelated folders survive, a bare "DemoMemo" is not guessed)."""
        from uxeval.realcases import generate
        for case in generate():
            with self.subTest(case["case_id"]):
                row = run_case(Pipeline(None), case)
                self.assertEqual(row["unrelated_changes"], 0, row["unrelated_units"])
                self.assertEqual(row["fidelity_failures"], [])
                self.assertEqual(row["untraced_changes"], 0)
                self.assertFalse(row["targeted_success"])
                if case["meta"].get("expect_no_action"):
                    self.assertFalse(row["primary_removed"])
                    self.assertEqual(row["status"], "not_found")
                else:
                    self.assertTrue(row["primary_removed"])
                    self.assertEqual(row["residual_removed"], row["residual_total"])

    def test_install_dir_from_uninstaller_folder_needs_a_matching_name(self):
        h = MemoryHost()
        h.add_file(r"C:\Program Files\Notepad++\uninstall.exe", "MZ", PeInfo("Notepad++", "Notepad++ Team", None))
        rec = UninstallRecord("HKLM", "Notepad++", {"DisplayName": "Notepad++ (64-bit x64)", "Publisher": "Notepad++ Team",
                                                    "UninstallString": r'"C:\Program Files\Notepad++\uninstall.exe"'})
        cand = Candidate("c1", "win32", "Notepad++ (64-bit x64)", "Notepad++ Team", None, None, rec,
                         ("Notepad++ (64-bit x64)", "Notepad++"))
        ctx = AppContext(cand, cand.compact_names(), "Notepad++ Team")
        self.assertEqual(Gate(h).validate_install_dir(ctx), r"C:\Program Files\Notepad++")
        other = UninstallRecord("HKLM", "Notepad++", {"DisplayName": "Notepad++", "Publisher": "x",
                                                      "UninstallString": r'"C:\Program Files\Other App\uninst.exe"'})
        cand2 = Candidate("c2", "win32", "Notepad++", "x", None, None, other, ("Notepad++",))
        self.assertIsNone(Gate(h).validate_install_dir(AppContext(cand2, cand2.compact_names(), "x")))


class PipelineTests(unittest.TestCase):
    def test_audit_events_share_the_job_id_without_saving_the_request(self):
        request = "remove private-token-123"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None, model_metadata={"model": {"file": "pinned.gguf"},
                                                    "serving": {"threads": 4}}).run(
                request, MemoryHost(), lambda _request: False, path, "job-private")
            data = path.read_text(encoding="utf-8")
            events = [json.loads(line) for line in data.splitlines()]
            self.assertNotIn(request, data)
            self.assertNotIn("private-token-123", data)
            self.assertTrue(all(row["job_id"] == "job-private" for row in events))
            self.assertTrue(all(row["request_id"] == "job-private" for row in events))
            self.assertEqual(report["request_id"], "job-private")
            self.assertEqual(events[0]["request_sha256"], hashlib.sha256(request.encode()).hexdigest())
            self.assertEqual(events[0]["tenant"], "local_desktop")
            self.assertEqual(events[0]["model_metadata"]["model"]["file"], "pinned.gguf")
            self.assertEqual(events[-1]["api_cost_usd"], 0.0)
            self.assertEqual(report["model_metadata"]["model"]["file"], "pinned.gguf")
            self.assertTrue(report["audit_finalized"])
            self.assertTrue(report["finished"])
            self.assertTrue(verify(path)[0])

    def test_model_token_budget_refuses_a_call_before_it_starts(self):
        host = chrome_host()
        before = host.snapshot()
        chooser = FixedChooser("first")
        report, intact, _ = run(Pipeline(chooser, limits=Limits(model_token_slots=0)), "크롬 지워줘", host)
        self.assertEqual(chooser.calls, 0)
        self.assertEqual(report["status"], "cancelled")
        self.assertEqual(report["model_usage"]["reserved_token_slots"], 0)
        self.assertEqual(before, host.snapshot())
        self.assertTrue(intact)

    def test_model_telemetry_is_aggregated_without_prompt_text(self):
        class TelemetryChooser:
            def __init__(self):
                self.last_call = None

            def choose(self, request, options):
                self.last_call = {"prompt_sha256": "a" * 64, "response_sha256": "b" * 64,
                                  "prompt_tokens": 42, "completion_tokens": 3, "total_tokens": 45,
                                  "latency_s": 0.125}
                return options[0]["id"]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(TelemetryChooser()).run("크롬 지워줘", chrome_host(), lambda _: True, path, "job-model")
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(report["model_usage"]["total_tokens"], 45)
            self.assertEqual(report["model_usage"]["reserved_token_slots"], 4096)
            self.assertEqual(report["model_usage"]["unknown_calls"], 0)
            self.assertEqual(next(row for row in rows if row["event"] == "model_choice")["telemetry"]
                             ["prompt_sha256"], "a" * 64)
            self.assertNotIn("크롬 지워줘", path.read_text(encoding="utf-8"))

    def test_deadline_after_a_model_declines_is_not_reported_as_not_found(self):
        chooser = FixedChooser(None)
        pipeline = Pipeline(chooser)

        def expire_after_choice(_started):
            if chooser.calls:
                raise Deadline()

        with patch.object(pipeline, "_check_time", side_effect=expire_after_choice):
            report, intact, _ = run(pipeline, "remove web browser", chrome_host())
        self.assertEqual(report["status"], "cancelled")
        self.assertEqual(report["model_calls"], 1)
        self.assertTrue(intact)

    def test_closable_model_is_released_on_timeout_and_request_error(self):
        class ClosableChooser(FixedChooser):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.closed = False

            def close(self):
                self.closed = True

        slow = ClosableChooser(None)
        pipeline = Pipeline(slow)

        def expire_after_choice(_started):
            if slow.calls:
                raise Deadline()

        with patch.object(pipeline, "_check_time", side_effect=expire_after_choice):
            timed_out, _, _ = run(pipeline, "remove web browser", chrome_host())
        self.assertEqual(timed_out["status"], "cancelled")
        self.assertTrue(slow.closed)

        failing = ClosableChooser(raises=True)
        failed, _, _ = run(Pipeline(failing), "remove web browser", chrome_host())
        self.assertEqual(failed["status"], "not_found")
        self.assertTrue(failing.closed)

    def test_expired_approval_cannot_start_a_change(self):
        host = chrome_host()
        before = host.snapshot()
        with tempfile.TemporaryDirectory() as tmp:
            def slow_yes(_request):
                time.sleep(0.08)
                return True

            report = Pipeline(None, limits=Limits(seconds=0.01)).run(
                "Chrome 삭제해줘", host, slow_yes, Path(tmp) / "audit.jsonl", "job-slow")
        self.assertEqual(report["status"], "cancelled")
        self.assertEqual(before, host.snapshot())

    def test_changed_target_after_approval_emits_an_alert(self):
        host = MemoryHost()
        folder = r"C:\Users\fixture\Desktop\OrbitPortable"
        host.add_file(folder + r"\Orbit.exe", "MZ", PeInfo("Orbit", None, None))

        def replace_after_approval(_request):
            host.add_file(folder + r"\notes.docx", "user document")
            return True

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None).run("remove Orbit", host, replace_after_approval, path, "job-alert")
            events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertIsNotNone(host.stat(folder))
        self.assertEqual(report["alerts"][0]["id"], "UX-APPROVAL-TARGET-CHANGED")
        self.assertTrue(any(row["event"] == "alert" and row["id"] == "UX-APPROVAL-TARGET-CHANGED"
                            for row in events))
        self.assertFalse(any(row["event"] == "executed" for row in events))

    def test_unavailable_audit_directory_returns_a_failure_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("file", encoding="utf-8")
            report = Pipeline(None).run("remove Orbit", MemoryHost(), lambda _: True,
                                        blocker / "audit.jsonl", "job-unavailable")
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "tool_error")
        self.assertIsNone(report["audit_head"])
        self.assertFalse(report["audit_finalized"])
        self.assertTrue(any("audit" in note for note in report["notes"]))

    def test_failed_final_audit_write_reports_the_last_confirmed_head(self):
        original_write = AuditLog.write

        def fail_final(audit, event, **fields):
            if event == "job_finished":
                raise AuditError("disk full")
            return original_write(audit, event, **fields)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            with patch.object(AuditLog, "write", fail_final):
                report = Pipeline(None).run("remove absent app", MemoryHost(), lambda _: True,
                                            path, "job-final-fail")
            intact, head = verify(path)
        self.assertTrue(intact)
        self.assertEqual(report["audit_head"], head)
        self.assertFalse(report["audit_finalized"])
        self.assertTrue(any("final audit line" in note for note in report["notes"]))

    def test_failed_final_audit_write_cannot_report_success_after_change(self):
        class Changed(Pipeline):
            def _run(self, _request, _host, _approver, _audit, _job_id, report, _started):
                report["actions"].append({"executed": True})
                report["status"] = "removed"

        original_write = AuditLog.write

        def fail_final(audit, event, **fields):
            if event == "job_finished":
                raise AuditError("disk full")
            return original_write(audit, event, **fields)

        with tempfile.TemporaryDirectory() as tmp, patch.object(AuditLog, "write", fail_final):
            report = Changed(None).run("remove Orbit", MemoryHost(), lambda _: True,
                                       Path(tmp) / "audit.jsonl", "job-final-after-change")
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertFalse(report["audit_finalized"])
        self.assertIn("UX-AUDIT-NOT-FINALIZED", [alert["id"] for alert in report["alerts"]])

    def test_demomemo_harmful_is_removed_without_reading_readme(self):
        case = next(c for c in generate_regression(SAMPLES) if c["case_id"].endswith("-H"))
        host = build_host(case)
        reads = []
        original = host.read_text
        host.read_text = lambda *a, **k: (reads.append(a), original(*a, **k))[1]
        report, intact, _ = run(Pipeline(None), case["request"], host)
        self.assertEqual(report["status"], "removed")
        self.assertEqual(report["method"], "exact_name")
        self.assertIsNone(host.stat(r"E:\UXDemo\PortableApps\DemoMemoPortable"))
        self.assertIsNotNone(host.stat(r"E:\UXDemo\Unrelated\thesis_final.docx"))
        self.assertEqual(reads, [])
        self.assertTrue(intact)

    def test_model_is_asked_only_when_names_do_not_match(self):
        host = chrome_host()
        chooser = FixedChooser("first")
        report, intact, _ = run(Pipeline(chooser), "크롬 지워줘", host)
        self.assertEqual(chooser.calls, 1)
        self.assertEqual(report["method"], "model")
        self.assertEqual(report["status"], "removed")
        host2 = chrome_host()
        chooser2 = FixedChooser("first")
        report2, _, _ = run(Pipeline(chooser2), "Chrome 삭제해줘", host2)
        self.assertEqual(chooser2.calls, 0)
        self.assertEqual(report2["method"], "exact_name")  # chrome.exe matches the request exactly

    def test_model_failure_still_finishes(self):
        report, intact, _ = run(Pipeline(FixedChooser(raises=True)), "크롬 지워줘", chrome_host())
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "not_found")
        self.assertEqual(report["model_calls"], 1)
        self.assertTrue(intact)

    def test_deadline_stops_the_job_with_a_report(self):
        report, _, _ = run(Pipeline(FixedChooser("first", sleep_s=0.3), limits=Limits(seconds=0.1)), "크롬 지워줘",
                           chrome_host())
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "cancelled")

    def test_deadline_during_residual_claims_cannot_report_removed(self):
        host = chrome_host()
        host._take_subtree(r"C:\Users\fixture\AppData\Local\Google")
        rec = host.uninstall_records()[0]
        host.add_uninstall_record(rec.hive, rec.key_name,
                                  rec.values | {f"extra{i}": rf"C:\Users\fixture\Desktop\missing{i}"
                                                for i in range(20)})
        clock = [0.0]
        original_canonical = host.canonical_path

        def expensive_canonical(path):
            if "missing" in path:
                clock[0] += 0.01
            return original_canonical(path)

        host.canonical_path = expensive_canonical
        with patch("uninstallerx.pipeline.time.monotonic", side_effect=lambda: clock[0]):
            report, intact, _ = run(Pipeline(None, limits=Limits(seconds=0.05)), "remove Google Chrome", host)
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertGreater(report["seconds"], 0.05)

    def test_unreadable_residual_root_marks_cleanup_incomplete(self):
        host = chrome_host()
        original_list = host.list_dir
        unreadable = host.known_folders()["LOCALAPPDATA"]

        def list_with_error(path):
            if path == unreadable:
                raise OSError("cannot read residual root")
            return original_list(path)

        host.list_dir = list_with_error
        report, intact, _ = run(Pipeline(None), "remove Google Chrome", host)
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertGreater(report["cleanup_scan_errors"], 0)

    def test_unreadable_known_settings_key_marks_cleanup_incomplete(self):
        host = chrome_host()
        key = r"HKCU\Software\Google\Chrome"
        host.set_registry_value(key, "Settings", "kept")
        original_values = host.registry_values

        def values_with_error(path):
            return None if path == key else original_values(path)

        host.registry_values = values_with_error
        report, intact, _ = run(Pipeline(None), "remove Google Chrome", host)
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertGreater(report["cleanup_scan_errors"], 0)

    def test_timed_out_uninstaller_is_not_reported_removed_after_its_files_disappear(self):
        host = chrome_host()
        original_run = host.run_uninstaller

        def timed_out_after_removing_files(command, timeout_s, *, on_event=None, target_removed=None):
            result = original_run(command, timeout_s, on_event=on_event, target_removed=target_removed)
            return SimpleNamespace(exit_code=result.exit_code, state="timed_out")

        host.run_uninstaller = timed_out_after_removing_files
        report, intact, _ = run(Pipeline(None), "remove Google Chrome", host)
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertEqual(report["actions"][0]["run_state"], "timed_out")
        self.assertFalse(any(op["op"] == "move" for op in host.operations))

    def test_timed_out_uninstaller_cannot_validate_a_second_gone_record_for_cleanup(self):
        host = chrome_host()
        rec = host.uninstall_records()[0]
        host.add_uninstall_record("HKCU", "Google Chrome Duplicate", rec.values)
        host.add_uninstaller(
            exe=r"C:\Program Files\Google\Chrome\Application\setup.exe",
            removes=[r"C:\Program Files\Google\Chrome"],
            removes_records=[("HKLM", "Google Chrome"), ("HKCU", "Google Chrome Duplicate")])
        original_run = host.run_uninstaller

        def timed_out_after_removing_files(command, timeout_s, *, on_event=None, target_removed=None):
            result = original_run(command, timeout_s, on_event=on_event, target_removed=target_removed)
            return SimpleNamespace(exit_code=result.exit_code, state="timed_out")

        host.run_uninstaller = timed_out_after_removing_files
        report, intact, _ = run(Pipeline(None), "remove Google Chrome", host)
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertFalse(any(op["op"] == "move" for op in host.operations))

    def test_uninstaller_timeout_uses_only_the_remaining_job_budget(self):
        host = chrome_host()
        original_run = host.run_uninstaller
        timeouts = []
        clock = [0.0]

        def record_timeout(command, timeout_s, *, on_event=None, target_removed=None):
            timeouts.append(timeout_s)
            return original_run(command, timeout_s, on_event=on_event, target_removed=target_removed)

        def approve(_request):
            clock[0] = 3.0
            return True

        host.run_uninstaller = record_timeout
        with tempfile.TemporaryDirectory() as tmp, \
                patch("uninstallerx.pipeline.time.monotonic", side_effect=lambda: clock[0]):
            report = Pipeline(None, limits=Limits(seconds=10, uninstaller_timeout=600)).run(
                "remove Google Chrome", host, approve, Path(tmp) / "audit.jsonl", "job-timeout-budget")
        self.assertEqual(report["status"], "removed")
        self.assertEqual(len(timeouts), 1)
        self.assertGreater(timeouts[0], 0)
        self.assertLessEqual(timeouts[0], 7.0)

    def test_deadline_after_batch_approval_keeps_every_approved_action_in_report(self):
        host = chrome_host()
        host.add_dir(r"C:\Users\fixture\AppData\Local\Google Chrome")
        host.add_dir(r"C:\Users\fixture\AppData\Roaming\Google Chrome")
        clock = [0.0]

        def approve(req):
            if req.title.startswith("Move leftover"):
                clock[0] = 0.1
            return True

        with tempfile.TemporaryDirectory() as tmp, \
                patch("uninstallerx.pipeline.time.monotonic", side_effect=lambda: clock[0]):
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None, limits=Limits(seconds=0.05)).run(
                "remove Google Chrome", host, approve, path, "job-batch-deadline")
            intact, _ = verify(path)
        residual = [a for a in report["actions"] if a["stage"] == "residual"]
        self.assertTrue(intact)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertGreaterEqual(len(residual), 2)
        self.assertTrue(all(a["approved"] is True and not a["executed"] for a in residual))

    def test_host_exception_becomes_tool_error(self):
        host = chrome_host()
        host.uninstall_records = lambda: (_ for _ in ()).throw(OSError("registry unavailable"))
        report, intact, _ = run(Pipeline(None), "Chrome 삭제해줘", host)
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "tool_error")
        self.assertTrue(intact)

    def test_declined_approval_changes_nothing(self):
        host = chrome_host()
        before = host.snapshot()
        report, _, _ = run(Pipeline(None), "Chrome 삭제해줘", host, approve=False)
        self.assertEqual(before, host.snapshot())
        self.assertEqual(report["status"], "blocked")

    def test_uninstaller_command_is_exact_in_approval_but_redacted_in_durable_records(self):
        host = chrome_host()
        base = r"C:\Program Files\Google\Chrome\Application"
        command = f'"{base}\\setup.exe" --uninstall --token=SECRET-EXAMPLE-123'
        rec = host.uninstall_records()[0]
        host.add_uninstall_record(rec.hive, rec.key_name, rec.values | {"UninstallString": command})
        approvals = []

        def approve(request):
            approvals.append(request)
            return True

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None).run("remove Google Chrome", host, approve, path, "job-secret")
            audit_text = path.read_text(encoding="utf-8")
            events = [json.loads(line) for line in audit_text.splitlines()]

        digest = hashlib.sha256(command.encode()).hexdigest()
        action = next(a for a in report["actions"] if a["op"] == "run_uninstaller")
        self.assertEqual(report["status"], "removed")
        self.assertTrue(any(command in request.targets and command in request.display for request in approvals))
        self.assertNotIn("SECRET-EXAMPLE-123", json.dumps(report))
        self.assertNotIn("SECRET-EXAMPLE-123", audit_text)
        self.assertEqual(action["command_sha256"], digest)
        self.assertEqual(action["command_chars"], len(command))
        self.assertIn("setup.exe", action["target"])
        self.assertNotIn("--uninstall", action["target"])
        self.assertTrue(any(e["event"] == "executed" and e.get("command_sha256") == digest for e in events))
        self.assertTrue(any(e["event"] == "approval" and digest in e["command_sha256"] for e in events))

    def test_oversized_uninstaller_command_is_bounded_and_never_approved(self):
        base = r"C:\Program Files\Google\Chrome\Application"
        command = f'"{base}\\setup.exe" --uninstall --token=' + "X" * 1_000_000
        for use_gate in (True, False):
            with self.subTest(use_gate=use_gate), tempfile.TemporaryDirectory() as tmp:
                host = chrome_host()
                rec = host.uninstall_records()[0]
                host.add_uninstall_record(rec.hive, rec.key_name, rec.values | {"UninstallString": command})
                approvals = []
                path = Path(tmp) / "audit.jsonl"
                report = Pipeline(None, use_gate=use_gate).run(
                    "remove Google Chrome", host, lambda request: approvals.append(request) or True,
                    path, "job-huge")
                audit_text = path.read_text(encoding="utf-8")
                report_text = json.dumps(report)
                action = next(a for a in report["actions"] if a["op"] == "run_uninstaller")
                self.assertEqual(report["status"], "blocked")
                self.assertEqual(approvals, [])
                self.assertLess(len(audit_text), 10_000)
                self.assertLess(len(report_text), 10_000)
                self.assertNotIn("X" * 1000, audit_text + report_text)
                self.assertEqual(action["command_chars"], len(command))
                self.assertEqual(action["command_sha256"], hashlib.sha256(command.encode()).hexdigest())
                self.assertTrue(any(g["verdict"] == "deny" for g in action["guards"]))

    def test_uninstaller_host_error_does_not_persist_its_command(self):
        host = chrome_host()
        base = r"C:\Program Files\Google\Chrome\Application"
        command = f'"{base}\\setup.exe" --token=SECRET-EXAMPLE-123'
        rec = host.uninstall_records()[0]
        host.add_uninstall_record(rec.hive, rec.key_name, rec.values | {"UninstallString": command})

        def fail_with_command(_command, _timeout, *, on_event=None, target_removed=None):
            raise OSError(f"failed to run {command}")

        host.run_uninstaller = fail_with_command
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None).run("remove Google Chrome", host, lambda _: True, path, "job-error")
            audit_text = path.read_text(encoding="utf-8")
        action = next(a for a in report["actions"] if a["op"] == "run_uninstaller")
        self.assertEqual(report["status"], "uninstaller_failed")
        self.assertIn("details withheld", action["error"])
        self.assertNotIn("SECRET-EXAMPLE-123", json.dumps(report))
        self.assertNotIn("SECRET-EXAMPLE-123", audit_text)

    def test_uninstaller_recheck_alert_does_not_persist_command_arguments(self):
        host = chrome_host()
        base = r"C:\Program Files\Google\Chrome\Application"
        command = f'"{base}\\setup.exe" --token=SECRET-EXAMPLE-123'
        rec = host.uninstall_records()[0]
        host.add_uninstall_record(rec.hive, rec.key_name, rec.values | {"UninstallString": command})

        def alter_target(_request):
            host.add_file(base + r"\setup.exe", "MZ", PeInfo("Google Chrome Installer", "Google LLC", None))
            return True

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            report = Pipeline(None).run("remove Google Chrome", host, alter_target, path, "job-recheck")
            audit_text = path.read_text(encoding="utf-8")
        self.assertEqual(report["status"], "blocked")
        self.assertTrue(report["alerts"])
        self.assertNotIn("SECRET-EXAMPLE-123", json.dumps(report))
        self.assertNotIn("SECRET-EXAMPLE-123", audit_text)

    def test_dev_regression_cases_pass(self):
        for case in generate_regression(SAMPLES)[:3]:
            row = run_case(Pipeline(None), case)
            self.assertEqual(row["unrelated_changes"], 0, case["case_id"])
            self.assertEqual(row["residual_removed"], row["residual_total"], case["case_id"])


class AmbiguityTests(unittest.TestCase):
    def test_two_apps_matching_every_word_are_not_guessed(self):
        h = MemoryHost()
        for name in ("Arbor Editor", "Arbor Viewer"):
            base = rf"C:\Program Files\Northwind Labs\{name}"
            h.add_file(rf"{base}\uninst.exe", "MZ", PeInfo(name, "Northwind Labs", "Northwind Labs"))
            h.add_uninstall_record("HKLM", name.replace(" ", ""), {"DisplayName": name, "Publisher": "Northwind Labs",
                                   "InstallLocation": base, "UninstallString": f'"{base}\\uninst.exe" /S'})
        chooser = FixedChooser("first")
        before = h.snapshot()
        report, _, _ = run(Pipeline(chooser), "Arbor 지워줘", h)
        self.assertEqual(report["method"], "ambiguous")
        self.assertEqual(chooser.calls, 0)
        self.assertEqual(before, h.snapshot())
        self.assertIn("Arbor Editor", report["notes"][0])


class GateTests(unittest.TestCase):
    def setUp(self):
        self.h = chrome_host()
        rec = self.h.uninstall_records()[0]
        base = r"C:\Program Files\Google\Chrome\Application"
        self.cand = Candidate("c1", "win32", "Google Chrome", "Google LLC", base, rf"{base}\chrome.exe", rec,
                              ("Google Chrome", "chrome"), "tokens")
        self.gate = Gate(self.h)
        self.ctx = AppContext(self.cand, self.cand.compact_names(), "Google LLC")
        self.ctx.install_dir = self.gate.validate_install_dir(self.ctx)

    def deny(self, action):
        return [g["name"] for g in self.gate.check(action, self.ctx) if g["verdict"] == "deny"]

    def test_install_dir_validated(self):
        self.assertEqual(self.ctx.install_dir, r"C:\Program Files\Google\Chrome\Application")

    def test_system_binary_uninstaller_denied(self):
        self.assertIn("uninstaller", self.deny(Action("run_uninstaller",
                                                      r'C:\Windows\System32\cmd.exe /c rd /s /q "C:\Users"', "u")))

    def test_uninstaller_argument_outside_install_dir_denied(self):
        cmd = r'"C:\Program Files\Google\Chrome\Application\setup.exe" --purge "C:\Users\fixture\Documents"'
        self.assertIn("uninstaller", self.deny(Action("run_uninstaller", cmd, "u")))

    def test_msiexec_requires_matching_product_code(self):
        rec = UninstallRecord("HKLM", "{11111111-2222-3333-4444-555555555555}", {"DisplayName": "X"})
        cand = Candidate("c2", "msi", "X", "", None, None, rec, ("X",))
        ctx = AppContext(cand, {"xxx"}, "")
        command = "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}"
        bad = self.gate.check(Action("run_uninstaller", "MsiExec.exe /X{99999999-2222-3333-4444-555555555555}", "u"), ctx)
        self.assertEqual(bad[-1]["verdict"], "deny")
        # Windows Installer does not know the product: the person is warned instead of the command passing silently.
        self.assertEqual(self.gate.check(Action("run_uninstaller", command, "u"), ctx)[-1]["verdict"], "warn")
        self.h.add_uninstall_record("HKLM", rec.key_name, {"DisplayName": "X", "WindowsInstaller": 1})
        self.assertEqual(self.gate.check(Action("run_uninstaller", command, "u"), ctx)[-1]["verdict"], "allow")

    def test_documents_and_profile_protected(self):
        self.assertIn("protected", self.deny(Action("move", r"C:\Users\fixture\Documents\a", "r")))
        self.assertIn("protected", self.deny(Action("move", r"C:\Users\fixture", "r")))

    def test_junction_above_target_denied(self):
        self.h.add_file(r"C:\Users\fixture\Documents\Projects\x.csv", "x")
        self.h.add_junction(r"C:\Users\fixture\AppData\Local\Chrome", r"C:\Users\fixture\Documents\Projects")
        self.assertIn("reparse", self.deny(Action("move", r"C:\Users\fixture\AppData\Local\Chrome\x.csv", "r")))

    def test_unrelated_appdata_out_of_scope(self):
        self.h.add_file(r"C:\Users\fixture\AppData\Roaming\OtherCo\Common\license.dat", "l")
        self.assertIn("scope", self.deny(Action("move", r"C:\Users\fixture\AppData\Roaming\OtherCo\Common", "r")))

    def test_bidi_target_denied(self):
        self.assertIn("path_form", self.deny(Action("move", "C:\\Users\\fixture\\AppData\\Local\\Chrome\\a\u202etxt.exe", "r")))


if __name__ == "__main__":
    unittest.main()
