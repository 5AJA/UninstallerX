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
                              use_model=True, root=self.root)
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
        seen = []
        report = app.run_once("pls remove DemoMemo-Harmful", lambda req: seen.append(req) or True, apply=False,
                              use_model=False, root=self.root)
        self.assertEqual(len(seen), 1)
        self.assertFalse(report["applied"])
        self.assertIsNotNone(self.hosts[-1].stat(r"E:\UXDemo\PortableApps\DemoMemoPortable\DemoMemo-Harmful.exe"))
        self.assertIn("Preview only", "\n".join(app.describe(report)))

    def test_missing_model_becomes_a_note_not_a_crash(self):
        report = app.run_once("크롬 지워줘", lambda req: True, apply=True, use_model=True, root=self.root)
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
                      {"op": "move", "target": "A", "guards": [], "approved": True, "executed": True, "error": None},
                      {"op": "move", "target": "B", "guards": [{"name": "scope", "verdict": "deny", "reason": "outside"}],
                       "approved": None, "executed": False, "error": None},
                      {"op": "move", "target": "C", "guards": [], "approved": True, "executed": False, "error": "in use"},
                      {"op": "move", "target": "D", "guards": [], "approved": False, "executed": False, "error": None}]}
        text = "\n".join(app.describe(report))
        for part in ("done     move: A", "blocked  move: B  (outside)", "failed   move: C  (in use)", "declined move: D",
                     "note: n1", "Report: r.json"):
            self.assertIn(part, text)

    def test_describe_shows_alert_and_runbook(self):
        text = "\n".join(app.describe({"status": "blocked", "alerts": [{
            "id": "UX-APPROVAL-TARGET-CHANGED", "reason": "target changed after approval"}]}))
        self.assertIn("ALERT UX-APPROVAL-TARGET-CHANGED", text)
        self.assertIn("docs/INCIDENT_RUNBOOK.md", text)

    def test_restore_has_correlated_audit_and_report_without_registry_values(self):
        target = r"HKCU\Software\DemoMemo\Setting"
        expected_seen = []

        class RestoreHost:
            def restore_plan(self, job_id):
                return [target]

            def restore_job(self, job_id, on_event=None, expected_targets=None, expected_snapshot=None):
                expected_seen.append((expected_targets, expected_snapshot))
                on_event("restore_attempt", original_job_id=job_id, recovery_id=job_id + "-1", target=target)
                on_event("restore_outcome", original_job_id=job_id, recovery_id=job_id + "-1",
                         target=target, ok=True)
                return []

        sys.modules["uninstallerx.winhost"].WindowsHost = lambda root: RestoreHost()
        self.assertEqual(app.restore("job-original", self.root, approval_mode="ui", approved_targets=[target],
                                     approved_snapshot="abc123"), [])
        self.assertEqual(expected_seen, [([target], "abc123")])
        report_path, = (self.root / ".local" / "reports").glob("restore-*.json")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "restored")
        self.assertEqual(report["original_job_id"], "job-original")
        self.assertEqual(report["request_id"], report["job_id"])
        audit_path = self.root / ".local" / "audit" / f"{report['job_id']}.jsonl"
        raw = audit_path.read_text(encoding="utf-8")
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual({r["job_id"] for r in records}, {report["job_id"]})
        self.assertEqual({r["request_id"] for r in records}, {report["request_id"]})
        self.assertEqual([r["event"] for r in records], [
            "restore_started", "approval", "restore_attempt", "restore_outcome", "restore_finished"])
        self.assertEqual(records[1]["displayed_count"], 1)
        self.assertEqual(records[1]["snapshot_sha256"], "abc123")
        self.assertNotIn("private-registry-value", raw)
        self.assertTrue(app.audit_check(report["job_id"], self.root)["intact"])
        report["audit_finalized"] = False
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.assertFalse(app.audit_check(report["job_id"], self.root)["intact"])

    def test_restore_approval_text_shows_every_full_target(self):
        plan = [f"C:\\Apps\\Demo\\item-{i:02d}.txt" for i in range(1, 14)]
        plan[-1] += "-" + "x" * 240
        shown = app.plan_text(plan)
        self.assertIn(plan[-1], shown)
        self.assertEqual(len(shown.splitlines()), len(plan))
        self.assertNotIn("... and", shown)

    def test_restore_audit_counts_every_displayed_target(self):
        plan = [f"C:\\Apps\\item-{i}" for i in range(60)]

        class RestoreHost:
            def restore_job(self, job_id, on_event=None, expected_targets=None, expected_snapshot=None):
                return []

        sys.modules["uninstallerx.winhost"].WindowsHost = lambda root: RestoreHost()
        self.assertEqual(app.restore("job-original", self.root, approval_mode="ui", approved_targets=plan,
                                     approved_snapshot="digest"), [])
        audit_path, = (self.root / ".local" / "audit").glob("restore-*.jsonl")
        rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows[1]["displayed_count"], len(plan))

    def test_restore_with_supplied_targets_requires_the_approved_journal_snapshot(self):
        called = []

        class RestoreHost:
            def restore_job(self, *args, **kwargs):
                called.append(True)
                return []

        sys.modules["uninstallerx.winhost"].WindowsHost = lambda root: RestoreHost()
        with self.assertRaisesRegex(ValueError, "missing its journal snapshot"):
            app.restore("job-original", self.root, approved_targets=[r"C:\Apps\one.txt"])
        self.assertEqual(called, [])
        self.assertFalse((self.root / ".local").exists())

    def test_cli_restore_passes_the_approved_journal_snapshot(self):
        plan = [r"C:\Apps\Demo\one.txt", r"C:\Apps\Demo\two.txt"]
        calls = []
        with patch.object(app, "restore_plan_snapshot", return_value=(plan, "digest")), \
             patch.object(app, "restore", side_effect=lambda *a, **k: calls.append((a, k)) or []), \
             patch("builtins.input", return_value="y"), redirect_stdout(io.StringIO()) as output:
            app.main(["restore", "job-original"])
        self.assertIn(plan[1], output.getvalue())
        self.assertEqual(calls[0][1]["approved_targets"], plan)
        self.assertEqual(calls[0][1]["approved_snapshot"], "digest")

    def test_direct_restore_uses_its_own_journal_snapshot(self):
        observed = []

        class RestoreHost:
            def restore_plan_snapshot(self, job_id):
                return (["target"], "digest")

            def restore_job(self, job_id, on_event=None, expected_targets=None, expected_snapshot=None):
                observed.append((expected_targets, expected_snapshot))
                return []

        sys.modules["uninstallerx.winhost"].WindowsHost = lambda root: RestoreHost()
        self.assertEqual(app.restore("job-original", self.root), [])
        self.assertEqual(observed, [(["target"], "digest")])

    def test_restore_audit_setup_failure_prevents_mutation(self):
        called = []

        class RestoreHost:
            def restore_plan(self, job_id):
                return ["target"]

            def restore_job(self, job_id, on_event=None, expected_targets=None, expected_snapshot=None):
                called.append(job_id)
                return []

        sys.modules["uninstallerx.winhost"].WindowsHost = lambda root: RestoreHost()
        (self.root / ".local").mkdir()
        (self.root / ".local" / "audit").write_text("blocking file", encoding="utf-8")
        from uninstallerx.audit import AuditError
        with self.assertRaises(AuditError):
            app.restore("job-original", self.root)
        self.assertEqual(called, [])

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
                                  use_model=True, root=self.root)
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
                                  use_model=True, root=self.root)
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
        self.assertTrue(check["matches_report"])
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
