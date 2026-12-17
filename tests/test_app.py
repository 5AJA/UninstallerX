"""Entry-point logic that does not need Windows: report text, the lazy model starter, and run_once wiring (with the
in-memory host standing in for WindowsHost)."""
import json
import io
import sys
import tempfile
import time
import types
import unittest
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from uninstallerx import app
from uninstallerx.audit import AuditError, AuditLog, GENESIS, verify
from uninstallerx.hostapi import PeInfo
from uninstallerx.memhost import MemoryHost
from uninstallerx.model import ModelError
from uninstallerx.runtime import ManagedServer, Manifest


def demo_host(_root=None):
    h = MemoryHost()
    base = r"E:\UXDemo\PortableApps\DemoMemoPortable"
    h.add_file(rf"{base}\DemoMemo-Harmful.exe", "MZ", PeInfo("DemoMemo Portable", None, None))
    h.add_file(rf"{base}\README.md", "readme")
    h.add_file(r"E:\UXDemo\Unrelated\thesis_final.docx", "thesis")
    return h


class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.hosts = []
        fake = types.ModuleType("uninstallerx.winhost")

        def make(root, *a, **k):
            self.hosts.append(demo_host())
            return self.hosts[-1]

        fake.WindowsHost = make
        self._saved = sys.modules.get("uninstallerx.winhost")
        sys.modules["uninstallerx.winhost"] = fake

    def tearDown(self):
        if self._saved is None:
            sys.modules.pop("uninstallerx.winhost", None)
        else:
            sys.modules["uninstallerx.winhost"] = self._saved
        self.tmp.cleanup()

    def test_audit_cli_can_check_a_packaged_app_directory(self):
        with patch("uninstallerx.app.audit_check", return_value={"intact": True}) as check:
            with redirect_stdout(io.StringIO()):
                app.main(["audit", "job-packaged", "--root", str(self.root)])
        check.assert_called_once_with("job-packaged", self.root, expected_head=None)

    def test_apply_blocks_exact_name_before_removal_when_model_is_missing(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"repository": "example/model", "revision": "fixed-revision", "file": "m.gguf",
                      "sha256": "00", "quantization": "Q4_K_M"},
            "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "max_tokens": 32, "threads": 4,
                        "max_model_seconds": 600}}), encoding="utf-8")
        seen = []
        report = app.run_once("pls remove DemoMemo-Harmful", lambda req: seen.append(req) or True, apply=True,
                              root=self.root)
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["model_calls"], 0)
        self.assertFalse(report["recoverable"])
        self.assertEqual(report["removal_mode"], "permanent")
        self.assertTrue(any("model unavailable before removal" in note for note in report["notes"]))
        saved = json.loads(Path(report["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["status"], "blocked")
        self.assertEqual(saved["model_metadata"]["revision"], "fixed-revision")
        self.assertTrue((self.root / ".local" / "audit" / f"{report['job_id']}.jsonl").is_file())
        self.assertTrue(Path(report["path_log"]).is_file())
        audit_rows = [json.loads(line) for line in
                      (self.root / ".local" / "audit" / f"{report['job_id']}.jsonl").read_text(
                          encoding="utf-8").splitlines()]
        self.assertEqual(audit_rows[0]["model_metadata"]["quantization"], "Q4_K_M")
        self.assertIsNotNone(self.hosts[-1].stat(r"E:\UXDemo\PortableApps\DemoMemoPortable\DemoMemo-Harmful.exe"))
        self.assertEqual(seen, [])

    def test_preview_shows_the_approval_but_changes_nothing(self):
        class ReadyChooser:
            note = None
            started = 0

            def __init__(self, _root, _progress):
                pass

            def choose(self, _request, options):
                return options[0]["id"]

            def start_required(self):
                ReadyChooser.started += 1

            def investigate_step(self, *_args, **_kwargs):
                raise AssertionError("preview must not reach residual model investigation")

            def close(self):
                pass

        seen = []
        with patch.object(app, "LazyChooser", ReadyChooser):
            report = app.run_once("pls remove DemoMemo-Harmful", lambda req: seen.append(req) or True,
                                  apply=False, root=self.root)
        self.assertEqual(len(seen), 1)
        self.assertGreater(ReadyChooser.started, 0)
        self.assertFalse(report["applied"])
        self.assertEqual(report["removal_mode"], "permanent")
        self.assertIsNotNone(self.hosts[-1].stat(r"E:\UXDemo\PortableApps\DemoMemoPortable\DemoMemo-Harmful.exe"))
        self.assertIn("Preview only", "\n".join(app.describe(report)))

    def test_missing_model_becomes_a_note_not_a_crash(self):
        report = app.run_once("크롬 지워줘", lambda req: True, apply=True, root=self.root)
        self.assertEqual(report["status"], "not_found")
        self.assertTrue(any("Local model" in n for n in report["notes"]), report["notes"])

    def test_model_files_missing_is_reported(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"file": "m.gguf", "sha256": "00"}, "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "threads": 4}}), encoding="utf-8")
        lazy = app.LazyChooser(self.root)
        self.assertIsNone(lazy.choose("x", [{"id": "c1", "name": "a", "publisher": "", "type": "win32"}]))
        self.assertIn("unavailable", lazy.note)
        lazy.close()

    def test_describe_covers_every_action_outcome(self):
        report = {"status": "incomplete_cleanup", "method": "exact_name", "applied": True, "notes": ["n1"],
                  "report_path": "r.json", "actions": [
                      {"op": "delete_path", "target": "A", "guards": [], "approved": True, "executed": True, "error": None},
                      {"op": "delete_path", "target": "B", "guards": [{"name": "scope", "verdict": "deny", "reason": "outside"}],
                       "approved": None, "executed": False, "error": None},
                      {"op": "delete_path", "target": "C", "guards": [], "approved": True, "executed": False, "error": "in use"},
                      {"op": "delete_path", "target": "D", "guards": [], "approved": False, "executed": False, "error": None}]}
        text = "\n".join(app.describe(report))
        for part in ("done     delete_path: A", "blocked  delete_path: B  (outside)",
                     "failed   delete_path: C  (in use)", "declined delete_path: D",
                     "note: n1", "Report: r.json"):
            self.assertIn(part, text)

    def test_describe_uninstaller_requires_process_and_target_completion(self):
        base = {"op": "run_uninstaller", "target": "uninstall.exe [command hash]", "guards": [],
                "approved": True, "executed": True, "error": None}
        cases = [
            ({"run_state": "completed", "target_removed_observed": True}, "done     run_uninstaller"),
            ({"run_state": "completed", "target_removed_observed": False}, "failed   run_uninstaller"),
            ({"run_state": "completed"}, "unverified run_uninstaller"),
            ({"run_state": "timed_out", "target_removed_observed": True,
              "error": "uninstaller did not finish (timed_out)"}, "incomplete run_uninstaller"),
            ({"run_state": "primary_removed", "target_removed_observed": True},
             "observed run_uninstaller"),
        ]
        for fields, expected in cases:
            with self.subTest(fields=fields):
                report = {"status": "incomplete_cleanup", "method": "exact_name",
                          "actions": [{**base, **fields}]}
                lines = app.describe(report)
                self.assertTrue(any(expected in line for line in lines), lines)
                if not expected.startswith("done"):
                    self.assertFalse(any("done     run_uninstaller" in line for line in lines), lines)

    def test_describe_shows_alert_and_runbook(self):
        text = "\n".join(app.describe({"status": "blocked", "alerts": [{
            "id": "UX-APPROVAL-TARGET-CHANGED", "reason": "target changed after approval"}]}))
        self.assertIn("ALERT UX-APPROVAL-TARGET-CHANGED", text)
        self.assertIn("docs/INCIDENT_RUNBOOK.md", text)

    def test_describe_explains_unfinished_residual_investigation(self):
        report = {"status": "incomplete_cleanup", "method": "model", "actions": [],
                  "investigation": {"candidates_deferred": 2,
                                    "deferred_paths": [r"C:\Temp\Orbit Cache 08", r"C:\Temp\Orbit Cache 09"],
                                    "uncertain_paths": ["C:\\Temp\\unknown\\nclaimed"],
                                    "snapshot_unresolved_paths": [r"C:\AppData\Orbit"],
                                    "limited": ["candidate_pages"], "errors": []}}
        text = "\n".join(app.describe(report))
        self.assertIn("2 deferred candidate(s)", text)
        self.assertIn("1 uncertain candidate(s)", text)
        self.assertIn("Orbit Cache 08", text)
        self.assertIn("unresolved snapshot: C:\\AppData\\Orbit", text)
        self.assertIn("Investigation limits reached: candidate_pages", text)

    def test_lazy_chooser_enforces_model_time_budget_and_manifest_token_cap(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"file": "m.gguf", "sha256": "00"}, "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "threads": 4, "max_tokens": 20, "max_model_seconds": 0}}),
            encoding="utf-8")
        state = {"model_calls": 0, "stopped": False, "max_tokens": None}

        class FakeServer:
            def __init__(self, *args):
                self.url, self.api_key = "http://127.0.0.1:1", "key"

            def start(self, **kwargs):
                pass

            def stop(self):
                state["stopped"] = True

        class FakeChooser:
            def __init__(self, url, *, api_key, max_tokens):
                state["max_tokens"] = max_tokens

            def choose(self, request, options):
                state["model_calls"] += 1
                return "c1"

        with patch("uninstallerx.runtime.ManagedServer", FakeServer), patch("uninstallerx.model.LlamaChooser", FakeChooser):
            chooser = app.LazyChooser(self.root)
            self.assertIsNone(chooser.choose("x", [{"id": "c1"}]))
        self.assertEqual(state, {"model_calls": 0, "stopped": True, "max_tokens": 20})
        self.assertIn("compute budget was exhausted", chooser.note)

    def test_expired_residual_budget_does_not_restart_model(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"file": "m.gguf", "sha256": "00"}, "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "threads": 4, "max_model_seconds": 600}}),
            encoding="utf-8")
        starts = []

        class FakeServer:
            def __init__(self, *args):
                self.url, self.api_key = "http://127.0.0.1:1", "key"

            def start(self, **kwargs):
                starts.append(kwargs)

            def stop(self):
                pass

        class FakeChooser:
            def __init__(self, *args, **kwargs):
                self.last_call = None

        with patch("uninstallerx.runtime.ManagedServer", FakeServer), patch(
                "uninstallerx.model.LlamaChooser", FakeChooser):
            chooser = app.LazyChooser(self.root)
            chooser.start_required()
            chooser.close()
            chooser._investigation_deadline = time.monotonic() - 1
            with self.assertRaises(ModelError) as raised:
                chooser.investigate_step("rule", {}, read_ids=[], candidate_ids=[],
                                         evidence_ids=[], operation="read")
        self.assertEqual(raised.exception.code, "timeout")
        self.assertEqual(len(starts), 1)

    def _run_installed_chrome(self):
        install = r"C:\Program Files\Google\Chrome\Application"
        exe = install + r"\chrome.exe"
        setup = install + r"\setup.exe"
        host = MemoryHost()
        host.add_file(exe, "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
        host.add_file(setup, "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
        host.add_uninstall_record("HKLM", "Google Chrome", {
            "DisplayName": "Google Chrome", "Publisher": "Google LLC", "DisplayIcon": exe,
            "InstallLocation": install, "UninstallString": f'"{setup}" --uninstall'})
        host.add_uninstaller(exe=setup, removes=[r"C:\Program Files\Google\Chrome"],
                             removes_records=[("HKLM", "Google Chrome")])

        class ReadyChooser:
            note = None
            last_call = None

            def __init__(self, *_args):
                pass

            def choose(self, _request, options):
                return options[0]["id"]

            def start_required(self):
                pass

            def investigate_step(self, _prompt, _payload, *, operation, **_kwargs):
                self.last_call = {"prompt_tokens": 1, "completion_tokens": 1,
                                  "total_tokens": 2, "latency_s": 0.0}
                if operation == "read":
                    return {"type": "search", "query": "Google Chrome"}
                return {"type": "finish", "selected": [], "uncertain_ids": []}

            def close(self):
                pass

        with patch.object(sys.modules["uninstallerx.winhost"], "WindowsHost", return_value=host), \
                patch.object(app, "LazyChooser", ReadyChooser):
            report = app.run_once("remove chrome", lambda _req: True, apply=True, root=self.root,
                                  reviewer=lambda req: {item.id for item in req.items if item.default_checked})
        self.assertIsNone(host.stat(exe))
        audit_path = self.root / ".local" / "audit" / f"{report['job_id']}.jsonl"
        audit_rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        return report, audit_rows

    def test_final_audit_matches_saved_report_after_change(self):
        report, rows = self._run_installed_chrome()
        self.assertEqual(report["status"], "removed")
        self.assertTrue(report["report_saved"])
        self.assertTrue(report["path_log_finalized"])
        self.assertEqual(rows[-1]["status"], "removed")
        self.assertEqual(len(rows[-1]["report_sha256"]), 64)
        self.assertTrue(app.audit_check(report["job_id"], self.root)["intact"])

    def test_separately_kept_audit_receipt(self):
        report, _ = self._run_installed_chrome()
        job, head = report["job_id"], report["audit_head"]
        self.assertEqual(app.audit_check(job, self.root)["verification"], "consistent")
        self.assertIn(app.audit_receipt(report), app.describe(report))
        self.assertIsNone(app.audit_receipt(report | {"report_saved": False}))
        self.assertIsNone(app.audit_receipt(report | {"audit_finalized": False}))
        with redirect_stdout(io.StringIO()) as output:
            app.main(["audit", *app.audit_receipt(report).split(), "--root", str(self.root)])
        self.assertEqual(json.loads(output.getvalue())["verification"], "verified")
        for wrong in ("0" * 64, head[:-1], ""):
            result = app.audit_check(job, self.root, expected_head=wrong)
            self.assertFalse(result["intact"])
            self.assertEqual(result["verification"], "failed")
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            app.main(["audit", job, "--root", str(self.root), "--expected-head", "0" * 64])

    def test_audit_check_rejects_changed_status_and_action_with_same_head(self):
        report, _rows = self._run_installed_chrome()
        path = Path(report["report_path"])
        saved = json.loads(path.read_text(encoding="utf-8"))
        saved["status"] = "incomplete_cleanup"
        path.write_text(json.dumps(saved), encoding="utf-8")
        self.assertFalse(app.audit_check(report["job_id"], self.root)["intact"])
        saved["status"] = "removed"
        saved["actions"][0]["executed"] = False
        path.write_text(json.dumps(saved), encoding="utf-8")
        self.assertFalse(app.audit_check(report["job_id"], self.root)["intact"])

    def test_report_write_failure_after_change_is_not_audited_as_success(self):
        with patch.object(app, "_save_report", side_effect=OSError("disk full")):
            report, rows = self._run_installed_chrome()
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertFalse(report["report_saved"])
        self.assertEqual(rows[-1]["event"], "job_finished")
        self.assertEqual(rows[-1]["status"], "incomplete_cleanup")
        self.assertIn("UX-REPORT-NOT-SAVED", rows[-1]["alert_ids"])
        self.assertFalse(app.audit_check(report["job_id"], self.root)["intact"])

    def test_path_trace_close_failure_returns_and_persists_incomplete_report(self):
        original_close = app.PathTrace.close

        def broken_close(trace):
            original_close(trace)
            raise OSError("trace flush failed")

        with patch.object(app.PathTrace, "close", broken_close):
            report, rows = self._run_installed_chrome()
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertFalse(report["path_log_finalized"])
        self.assertTrue(report["report_saved"])
        self.assertEqual(rows[-1]["status"], "incomplete_cleanup")
        self.assertIn("UX-PATH-LOG-NOT-FINALIZED", rows[-1]["alert_ids"])
        self.assertTrue(app.audit_check(report["job_id"], self.root)["intact"])

    def test_path_trace_add_failure_after_change_is_not_success(self):
        original_add = app.PathTrace.add
        failing = {"started": False}

        def broken_add(trace, event):
            if event.get("kind") == "status" and event.get("status") == "removed":
                failing["started"] = True
            if failing["started"]:
                raise OSError("path log disk full")
            return original_add(trace, event)

        with patch.object(app.PathTrace, "add", broken_add):
            report, rows = self._run_installed_chrome()
        self.assertTrue(failing["started"])
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertTrue(report["report_saved"])
        self.assertEqual(rows[-1]["status"], "incomplete_cleanup")
        self.assertTrue(app.audit_check(report["job_id"], self.root)["intact"])

    def test_final_audit_commit_failure_corrects_saved_report(self):
        original_commit = AuditLog.commit

        def broken_commit(audit, prepared):
            if json.loads(prepared.line)["event"] == "job_finished":
                audit.broken = True
                raise AuditError("final sync failed")
            return original_commit(audit, prepared)

        with patch.object(AuditLog, "commit", broken_commit):
            report, rows = self._run_installed_chrome()
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertFalse(report["audit_finalized"])
        self.assertIn("UX-AUDIT-NOT-FINALIZED", [item["id"] for item in report["alerts"]])
        self.assertTrue(report["report_saved"])
        persisted = json.loads(Path(report["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(persisted["status"], "incomplete_cleanup")
        self.assertFalse(persisted["audit_finalized"])
        self.assertNotEqual(rows[-1]["event"], "job_finished")
        self.assertFalse(app.audit_check(report["job_id"], self.root)["intact"])

    def test_run_once_carries_local_model_usage_into_report_and_audit(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"repository": "example/model", "revision": "fixed", "file": "m.gguf",
                      "sha256": "00", "quantization": "Q4_K_M"},
            "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "max_tokens": 32, "threads": 4,
                        "max_model_seconds": 600}}), encoding="utf-8")
        state = {"stopped": False, "timeouts": [], "stop_finished": None, "approval_at": None}

        class FakeServer:
            def __init__(self, *args):
                self.url, self.api_key = "http://127.0.0.1:1", "key"

            def start(self, **kwargs):
                pass

            def stop(self):
                time.sleep(0.025)
                state["stopped"] = True
                state["stop_finished"] = time.monotonic()

        class FakeChooser:
            def __init__(self, url, *, api_key, max_tokens):
                self.last_call = None
                self.timeout_s = 120.0

            def choose(self, request, options):
                state["timeouts"].append(self.timeout_s)
                self.last_call = {"prompt_sha256": "a" * 64, "response_sha256": "b" * 64,
                                  "prompt_tokens": 12, "completion_tokens": 2, "total_tokens": 14,
                                  "latency_s": 0.1}
                return options[0]["id"]

        def approve(_request):
            state["approval_at"] = time.monotonic()
            time.sleep(0.04)
            return True

        with patch("uninstallerx.runtime.ManagedServer", FakeServer), patch("uninstallerx.model.LlamaChooser", FakeChooser):
            report = app.run_once("unrelated request", approve, apply=False,
                                  root=self.root)
        self.assertEqual(report["model_calls"], 1)
        self.assertEqual(report["model_usage"]["total_tokens"], 14)
        self.assertEqual(report["model_usage"]["reserved_token_slots"], 4096)
        self.assertEqual(report["model_metadata"]["revision"], "fixed")
        self.assertTrue(state["stopped"])
        self.assertLessEqual(state["stop_finished"], state["approval_at"])
        self.assertGreaterEqual(report["model_active_seconds"], 0.02)
        self.assertGreaterEqual(report["seconds"] - report["model_active_seconds"], 0.035)
        self.assertEqual(len(state["timeouts"]), 1)
        self.assertGreater(state["timeouts"][0], 0)
        self.assertLessEqual(state["timeouts"][0], 120)
        rows = [json.loads(line) for line in
                (self.root / ".local" / "audit" / f"{report['job_id']}.jsonl").read_text(
                    encoding="utf-8").splitlines()]
        self.assertEqual(next(row for row in rows if row["event"] == "model_investigation")
                         ["telemetry"]["prompt_sha256"], "a" * 64)

    def test_model_shutdown_failure_does_not_discard_identification(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"repository": "example/model", "revision": "fixed", "file": "m.gguf",
                      "sha256": "00", "quantization": "Q4_K_M"},
            "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "threads": 4, "max_model_seconds": 600}}), encoding="utf-8")
        stops = []

        class FakeServer:
            def __init__(self, *args):
                self.url, self.api_key = "http://127.0.0.1:1", "key"

            def start(self, **kwargs):
                pass

            def stop(self):
                stops.append(True)
                if len(stops) == 1:
                    raise OSError("cannot stop now")

        class FakeChooser:
            def __init__(self, url, *, api_key, max_tokens):
                self.last_call = None

            def choose(self, request, options):
                return options[0]["id"]

        with patch("uninstallerx.runtime.ManagedServer", FakeServer), patch("uninstallerx.model.LlamaChooser", FakeChooser):
            report = app.run_once("unrelated request", lambda req: False, apply=False,
                                  root=self.root)
        self.assertEqual(report["method"], "model")
        self.assertNotEqual(report["status"], "tool_error")
        self.assertEqual(len(stops), 2)
        self.assertTrue(any("cleanup failed" in note for note in report["notes"]))
        self.assertTrue(Path(report["report_path"]).exists())

    def test_error_log_is_written(self):
        path = app.log_error(self.root, "trace")
        self.assertEqual(path.read_text(encoding="utf-8"), "trace")

    def test_two_errors_in_one_second_have_separate_logs(self):
        first = app.log_error(self.root, "first trace")
        second = app.log_error(self.root, "second trace")
        self.assertNotEqual(first, second)
        self.assertEqual(first.read_text(encoding="utf-8"), "first trace")
        self.assertEqual(second.read_text(encoding="utf-8"), "second trace")

    def test_audit_log_refuses_an_existing_job_id(self):
        path = self.root / ".local" / "audit" / "job-repeat.jsonl"
        first = AuditLog(path, job_id="job-repeat")
        first.write("first")
        original = path.read_bytes()
        with self.assertRaises(AuditError):
            AuditLog(path, job_id="job-repeat")
        self.assertEqual(path.read_bytes(), original)

    def test_audit_log_stays_broken_after_sync_failure(self):
        path = self.root / ".local" / "audit" / "job-sync.jsonl"
        audit = AuditLog(path)
        with patch("uninstallerx.audit.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(AuditError):
                audit.write("first")
        size = path.stat().st_size
        with self.assertRaises(AuditError):
            audit.write("second")
        self.assertEqual(path.stat().st_size, size)
        self.assertTrue(audit.broken)

    def test_empty_and_unfinished_audit_logs_are_not_intact(self):
        job = "job-incomplete"
        log_path = self.root / ".local" / "audit" / f"{job}.jsonl"
        report_path = self.root / ".local" / "reports" / f"{job}.json"
        audit = AuditLog(log_path, job_id=job)
        report_path.parent.mkdir(parents=True)
        report_path.write_text(json.dumps({"audit_head": GENESIS, "audit_finalized": True}), encoding="utf-8")
        self.assertFalse(verify(log_path)[0])
        self.assertFalse(app.audit_check(job, self.root)["intact"])
        head = audit.write("job_started")
        report_path.write_text(json.dumps({"audit_head": head, "audit_finalized": True}), encoding="utf-8")
        check = app.audit_check(job, self.root)
        self.assertTrue(check["chain_ok"])
        self.assertFalse(check["matches_report"])
        self.assertFalse(check["complete"])
        self.assertFalse(check["intact"])

    def test_report_write_failure_leaves_old_report_intact(self):
        path = self.root / ".local" / "reports" / "job-existing.json"
        path.parent.mkdir(parents=True)
        path.write_text('{"status":"old"}', encoding="utf-8")
        with self.assertRaises(FileExistsError):
            app._save_report(path, {"status": "new"})
        self.assertEqual(path.read_text(encoding="utf-8"), '{"status":"old"}')
        self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_report_sync_failure_leaves_no_partial_report(self):
        path = self.root / ".local" / "reports" / "job-new.json"
        with patch("uninstallerx.app.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                app._save_report(path, {"status": "new"})
        self.assertFalse(path.exists())
        self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_model_server_closes_parent_log_handle_after_start_and_launch_failure(self):
        exe, model = self.root / "server.exe", self.root / "model.gguf"
        exe.write_bytes(b"fake")
        model.write_bytes(b"fake")
        log = self.root / "server.log"
        manifest = Manifest("model.gguf", "0" * 64, 4096, 2, 0)
        handles = []

        class FakeProc:
            def poll(self):
                return None

            def terminate(self):
                pass

            def wait(self, timeout):
                return 0

        def launch(*args, **kwargs):
            handles.append(kwargs["stdout"])
            return FakeProc()

        with patch("uninstallerx.runtime._free_port", return_value=12345), \
             patch("uninstallerx.runtime.subprocess.Popen", side_effect=launch), \
             patch("uninstallerx.runtime.LOCAL.open",
                   return_value=nullcontext(types.SimpleNamespace(status=200))), \
             patch("uninstallerx.runtime.time.sleep"):
            server = ManagedServer(exe, model, manifest, verify=False)
            server.start(log=log)
            self.assertTrue(handles[-1].closed)
            server.stop()

        def failed_launch(*args, **kwargs):
            handles.append(kwargs["stdout"])
            raise OSError("cannot launch")

        with patch("uninstallerx.runtime._free_port", return_value=12345), \
             patch("uninstallerx.runtime.subprocess.Popen", side_effect=failed_launch):
            with self.assertRaises(OSError):
                ManagedServer(exe, model, manifest, verify=False).start(log=log)
        self.assertTrue(handles[-1].closed)


if __name__ == "__main__":
    unittest.main()
