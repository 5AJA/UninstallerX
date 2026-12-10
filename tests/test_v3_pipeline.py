"""V3 removal flow using a synthetic Windows machine and a strict fake model."""
import json
import tempfile
import time
import unittest
from pathlib import Path

from uninstallerx.audit import verify
from uninstallerx.hostapi import PeInfo
from uninstallerx.memhost import MemoryHost
from uninstallerx.model import ModelError
from uninstallerx.v3_pipeline import V3Pipeline
from uninstallerx.pipeline import Limits


class InvestigatingChooser:
    def __init__(self, selected_names=(), *, fail_restart=False, invalid_id=False):
        self.selected_names = tuple(selected_names)
        self.fail_restart = fail_restart
        self.invalid_id = invalid_id
        self.starts = 0
        self.closes = 0
        self.calls = []
        self.last_call = None

    def choose(self, request, options):
        return options[0]["id"]

    def start_required(self):
        self.starts += 1
        if self.fail_restart and self.starts >= 2:
            raise RuntimeError("model restart failed")

    def close(self):
        self.closes += 1

    def investigate_step(self, system_prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        self.calls.append(operation)
        self.last_call = {"prompt_tokens": 12, "completion_tokens": 5,
                          "total_tokens": 17, "latency_s": 0.01}
        if operation == "read":
            return {"type": "search", "query": "Orbit Studio"}
        if operation == "ask_user":
            return {"type": "ask_user", "candidate_id": candidate_ids[0], "question": "Is this yours?"}
        selected = []
        for item in payload["candidates"]:
            if any(name.casefold() in item["path"].casefold() for name in self.selected_names):
                selected.append({"id": item["id"],
                                 "evidence_ids": [item["clues"][0]["id"]],
                                 "reason": "App-specific content and context"})
        if self.invalid_id:
            selected.append({"id": "R_BAD", "evidence_ids": [], "reason": "invented"})
        return {"type": "finish", "selected": selected, "uncertain_ids": []}


class CrossEvidenceChooser(InvestigatingChooser):
    """Select two files but cite the first file's evidence for the second."""

    def investigate_step(self, system_prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        response = super().investigate_step(system_prompt, payload, read_ids=read_ids,
                                            candidate_ids=candidate_ids, evidence_ids=evidence_ids,
                                            operation=operation)
        if operation == "finish":
            by_path = {item["id"]: item["path"] for item in payload["candidates"]}
            good = next((row for row in response["selected"] if "q7f3a2.tmp" in by_path[row["id"]]), None)
            bad = next((row for row in response["selected"] if "h4d09e.tmp" in by_path[row["id"]]), None)
            if good and bad:
                bad["evidence_ids"] = list(good["evidence_ids"])
        return response


class FailFinishChooser(InvestigatingChooser):
    def __init__(self, failures: int):
        super().__init__(("q7f3a2.tmp",))
        self.remaining_failures = failures
        self.finish_attempts = 0

    def investigate_step(self, system_prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        if operation == "finish":
            self.finish_attempts += 1
            if self.remaining_failures:
                self.remaining_failures -= 1
                self.calls.append(operation)
                self.last_call = {"prompt_tokens": 12, "completion_tokens": 5,
                                  "total_tokens": 17, "latency_s": 0.01}
                raise ModelError("simulated malformed finish response")
        return super().investigate_step(system_prompt, payload, read_ids=read_ids,
                                        candidate_ids=candidate_ids, evidence_ids=evidence_ids,
                                        operation=operation)


def installed_host():
    host = MemoryHost()
    install = r"C:\Program Files\Silverline Labs\Orbit Studio"
    exe = install + r"\OrbitStudio.exe"
    uninstaller = install + r"\uninstall.exe"
    host.add_file(exe, "MZ", PeInfo("Orbit Studio", "Silverline Labs", "Silverline Labs"))
    host.add_file(uninstaller, "MZ", PeInfo("Orbit Studio", "Silverline Labs", "Silverline Labs"))
    host.add_uninstall_record("HKLM", "Orbit Studio", {
        "DisplayName": "Orbit Studio", "Publisher": "Silverline Labs",
        "DisplayIcon": exe, "InstallLocation": install,
        "UninstallString": f'"{uninstaller}"'})
    host.add_uninstaller(exe=uninstaller, removes=[install], removes_records=[("HKLM", "Orbit Studio")])
    owned = r"C:\Users\fixture\AppData\Local\Temp\q7f3a2.tmp"
    unrelated = r"C:\Users\fixture\AppData\Local\Temp\h4d09e.tmp"
    host.add_file(owned, "cache owner: Orbit Studio; vendor: Silverline Labs")
    host.add_file(unrelated, "Browser note: tried Orbit Studio; owner Research Browser")
    return host, exe, owned, unrelated


def run_job(host, model, *, reviewer=None, progress=None):
    with tempfile.TemporaryDirectory() as temporary:
        audit = Path(temporary) / "audit.jsonl"
        report = V3Pipeline(model, progress=progress).run(
            "Please remove Orbit Studio", host, lambda _req: True, audit, "job-v3",
            reviewer=reviewer)
        return report, verify(audit)[0]


def run_job_with_audit(host, model, *, limits=None):
    with tempfile.TemporaryDirectory() as temporary:
        audit = Path(temporary) / "audit.jsonl"
        report = V3Pipeline(model, **({"limits": limits} if limits is not None else {})).run(
            "Please remove Orbit Studio", host, lambda _req: True, audit, "job-v3-retry",
            reviewer=lambda req: {item.id for item in req.items if item.default_checked})
        events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
        return report, events, verify(audit)[0]


class V3PipelineTests(unittest.TestCase):
    def test_installed_opaque_temp_is_model_selected_and_permanently_deleted(self):
        host, exe, owned, unrelated = installed_host()
        model = InvestigatingChooser(("q7f3a2.tmp",))
        reviews, events = [], []

        def review(request):
            reviews.append(request)
            return {item.id for item in request.items if item.default_checked}

        report, audit_ok = run_job(host, model, reviewer=review, progress=events.append)
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual(report["removal_mode"], "permanent")
        self.assertFalse(report["recoverable"])
        self.assertIsNone(host.stat(exe))
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertTrue(reviews[0].irreversible)
        self.assertTrue(all(item.default_checked for item in reviews[0].items if item.allowed))
        self.assertIn("cache owner", reviews[0].items[0].evidence)
        self.assertTrue(any(e.get("kind") == "path" and e.get("path") == owned for e in events))
        self.assertTrue(any(e.get("kind") == "delete" and e.get("path") == owned for e in events))
        self.assertGreaterEqual(report["model_calls"], 1)

    def test_user_can_uncheck_model_selected_residual(self):
        host, _exe, owned, _unrelated = installed_host()
        report, audit_ok = run_job(host, InvestigatingChooser(("q7f3a2.tmp",)),
                                   reviewer=lambda _req: set())
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNotNone(host.stat(owned))
        self.assertTrue(any(a["stage"] == "residual" and a["approved"] is False
                            for a in report["actions"]))

    def test_name_mention_only_is_denied_even_if_model_selects_it(self):
        host, _exe, owned, unrelated = installed_host()
        reviews = []
        report, audit_ok = run_job(host, InvestigatingChooser(("q7f3a2.tmp", "h4d09e.tmp")),
                                   reviewer=lambda req: (reviews.append(req),
                                                         {i.id for i in req.items if i.default_checked})[1])
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertTrue(any(i.target == unrelated and not i.allowed for i in reviews[0].items))

    def test_cross_cited_evidence_defers_only_that_candidate(self):
        host, _exe, owned, unrelated = installed_host()
        reviews = []
        model = CrossEvidenceChooser(("q7f3a2.tmp", "h4d09e.tmp"))
        report, audit_ok = run_job(host, model,
                                   reviewer=lambda req: (reviews.append(req),
                                                         {i.id for i in req.items if i.default_checked})[1])
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertEqual([item.target for item in reviews[0].items], [owned])
        self.assertEqual(len(report["investigation"]["uncertain_ids"]), 1)
        self.assertTrue(any("another candidate's evidence" in error
                            for error in report["investigation"]["errors"]))

    def test_populated_registry_key_is_context_only_but_its_value_can_be_selected(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs\Orbit Studio"
        host.set_registry_value(key, "CacheSchema", "Orbit Studio cache schema")

        class RecordingChooser(InvestigatingChooser):
            def __init__(self):
                super().__init__(("CacheSchema",))
                self.finish_candidates = []

            def investigate_step(self, system_prompt, payload, *, read_ids, candidate_ids, evidence_ids,
                                 operation):
                if operation == "finish":
                    self.finish_candidates.extend(payload["candidates"])
                return super().investigate_step(system_prompt, payload, read_ids=read_ids,
                                                candidate_ids=candidate_ids, evidence_ids=evidence_ids,
                                                operation=operation)

        model = RecordingChooser()
        report, audit_ok = run_job(host, model,
                                   reviewer=lambda req: {i.id for i in req.items if i.default_checked})
        self.assertTrue(audit_ok)
        self.assertTrue(any(item["kind"] == "registry_value" and "CacheSchema" in item["path"]
                            for item in model.finish_candidates))
        self.assertFalse(any(item["kind"] == "registry_key" and item["path"] == key
                             for item in model.finish_candidates))
        self.assertNotIn("CacheSchema", host.registry_values(key) or {})
        self.assertTrue(any(a.get("op") == "delete_registry_value" and a.get("executed")
                            for a in report["actions"]))

    def test_finish_model_error_retries_once_and_audits_failed_call(self):
        host, _exe, owned, unrelated = installed_host()
        model = FailFinishChooser(1)
        report, events, audit_ok = run_job_with_audit(host, model)
        model_events = [event for event in events if event.get("event") == "model_investigation"]
        errors = [event for event in model_events if event.get("result_type") == "error"]
        self.assertTrue(audit_ok)
        self.assertEqual(model.finish_attempts, 2)
        self.assertEqual(report["status"], "removed")
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["stage"], "finish")
        self.assertEqual(report["model_calls"], len(model_events))
        self.assertEqual(report["model_usage"]["reserved_token_slots"],
                         4096 * report["model_calls"])
        self.assertNotIn("simulated malformed", json.dumps(errors))

    def test_finish_model_error_twice_stops_incomplete(self):
        host, _exe, owned, _unrelated = installed_host()
        model = FailFinishChooser(2)
        report, events, audit_ok = run_job_with_audit(host, model)
        model_events = [event for event in events if event.get("event") == "model_investigation"]
        self.assertTrue(audit_ok)
        self.assertEqual(model.finish_attempts, 2)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNotNone(host.stat(owned))
        self.assertEqual(sum(event.get("result_type") == "error" for event in model_events), 2)
        self.assertEqual(report["model_calls"], len(model_events))

    def test_finish_retry_does_not_exceed_model_call_or_token_budget(self):
        host, _exe, owned, _unrelated = installed_host()
        model = FailFinishChooser(2)
        limits = Limits(seconds=1200, verify_wait=20, model_max_calls=4, model_token_slots=4 * 4096)
        report, events, audit_ok = run_job_with_audit(host, model, limits=limits)
        self.assertTrue(audit_ok)
        self.assertEqual(model.finish_attempts, 1)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNotNone(host.stat(owned))
        self.assertLessEqual(report["model_calls"], limits.model_max_calls)
        self.assertLessEqual(report["model_usage"]["reserved_token_slots"], limits.model_token_slots)
        self.assertEqual(sum(event.get("result_type") == "error" for event in events), 1)

    def test_model_restart_failure_after_primary_reports_incomplete(self):
        host, exe, owned, _unrelated = installed_host()
        report, audit_ok = run_job(host, InvestigatingChooser(fail_restart=True))
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNone(host.stat(exe))
        self.assertIsNotNone(host.stat(owned))
        self.assertTrue(report["investigation"]["errors"])

    def test_model_cannot_select_unobserved_id(self):
        host, exe, owned, _unrelated = installed_host()
        report, audit_ok = run_job(host, InvestigatingChooser(invalid_id=True))
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNone(host.stat(exe))
        self.assertIsNotNone(host.stat(owned))

    def test_denied_parent_does_not_hide_safe_selected_child(self):
        host, _exe, _owned, _unrelated = installed_host()
        folder = r"C:\Users\fixture\AppData\Local\Orbit Studio"
        child = folder + r"\cache.bin"
        document = folder + r"\notes.docx"
        host.add_file(child, "Orbit Studio cache")
        host.add_file(document, "personal notes")
        seen = []
        report, audit_ok = run_job(host, InvestigatingChooser(("Orbit Studio", "cache.bin")),
                                   reviewer=lambda req: (seen.append(req),
                                                         {i.id for i in req.items if i.default_checked})[1])
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertTrue(any(i.target == folder and not i.allowed for i in seen[0].items))
        self.assertTrue(any(i.target == child and i.allowed for i in seen[0].items))
        self.assertIsNone(host.stat(child))
        self.assertIsNotNone(host.stat(document))

    def test_reviewer_failure_after_primary_is_incomplete(self):
        host, exe, owned, _unrelated = installed_host()

        def broken_reviewer(_request):
            raise RuntimeError("review window closed unexpectedly")

        report, audit_ok = run_job(host, InvestigatingChooser(("q7f3a2.tmp",)),
                                   reviewer=broken_reviewer)
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertTrue(report["investigation"]["errors"])
        self.assertIsNone(host.stat(exe))
        self.assertIsNotNone(host.stat(owned))

    def test_human_approval_wait_does_not_consume_active_job_deadline(self):
        host, exe, _owned, _unrelated = installed_host()
        model = InvestigatingChooser()
        with tempfile.TemporaryDirectory() as temporary:
            def approve(_request):
                time.sleep(0.2)
                return True

            report = V3Pipeline(model, limits=Limits(seconds=0.15, model_max_calls=18,
                                                     model_token_slots=73728)).run(
                "Please remove Orbit Studio", host, approve,
                Path(temporary) / "audit.jsonl", "job-wait")
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(exe))


if __name__ == "__main__":
    unittest.main()
