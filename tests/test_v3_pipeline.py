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
            if len(by_path) == 1 and any("h4d09e.tmp" in path for path in by_path.values()):
                # A single-candidate retry with only its own evidence admits
                # that the conflicting owner cannot be established.
                return {"type": "finish", "selected": [], "uncertain_ids": list(by_path)}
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


class FailReadChooser(InvestigatingChooser):
    def investigate_step(self, system_prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        if operation == "read":
            self.last_call = {"prompt_tokens": None, "completion_tokens": None,
                              "total_tokens": None, "latency_s": 0.01}
            raise ModelError("simulated timeout", code="timeout")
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
    def test_approval_binds_program_digest_and_identity(self):
        from dataclasses import replace
        from unittest.mock import patch

        for field, changed in (("digest", "1" * 64), ("identity", (10, 20))):
            host, exe, *_ = installed_host()
            command = host.uninstall_records()[0].values["UninstallString"]
            path = command.strip('"')
            original = host.path_snapshot(path)
            snapshots = host.path_snapshot
            approved = False

            def approve(request):
                nonlocal approved
                self.assertIn(original.digest, request.display)
                approved = True
                return True

            def current(target, **kwargs):
                if approved and target == path:
                    return replace(original, **{field: changed})
                return snapshots(target, **kwargs)

            with self.subTest(field=field), tempfile.TemporaryDirectory() as folder, \
                    patch.object(host, "path_snapshot", side_effect=current):
                audit = Path(folder) / "audit.jsonl"
                report = V3Pipeline(InvestigatingChooser()).run("remove Orbit Studio", host, approve, audit, "job")
                self.assertTrue(approved)
                self.assertEqual(report["alerts"][0]["id"], "UX-APPROVAL-TARGET-CHANGED")
                self.assertFalse(any(row["op"] == "run" for row in host.operations))
                self.assertIsNotNone(host.stat(exe))
                self.assertIn(original.digest, audit.read_text(encoding="utf-8"))

    def test_failure_to_confirm_program_at_launch_stops_before_host_change(self):
        from unittest.mock import patch
        from uninstallerx.hostapi import ProgramChanged
        host, *_ = installed_host()
        with patch.object(host, "run_approved_uninstaller", side_effect=ProgramChanged()):
            report, events, intact = run_job_with_audit(host, InvestigatingChooser())
        self.assertTrue(intact)
        self.assertTrue(any(e["event"] == "recheck_failed" for e in events))
        self.assertEqual(report["alerts"][0]["id"], "UX-APPROVAL-TARGET-CHANGED")
        self.assertFalse(report["actions"][0]["executed"])

    def test_shared_model_pages_do_not_include_memo_text_or_foreign_appdata(self):
        host, *_ = installed_host()
        root = host.known_folders()["APPDATA"]
        owned = root + r"\OrbitStudio"
        foreign = root + r"\OtherProduct\cache.dat"
        unrelated = root + r"\OrbitStudio-Research"
        host.add_file(owned + r"\memo.txt", "Orbit Studio private memo body")
        host.add_file(foreign, "application: Orbit Studio" + " " * 4500 + "owner: OtherProduct")
        host.add_file(unrelated + r"\data.txt", "Other product data")
        pages = []

        class Recording(InvestigatingChooser):
            def investigate_step(self, prompt, payload, **kwargs):
                pages.append(payload)
                return super().investigate_step(prompt, payload, **kwargs)

        report, events, intact = run_job_with_audit(host, Recording(("OrbitStudio", "OtherProduct")))
        self.assertTrue(intact)
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(foreign))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertNotIn(unrelated, report["investigation"]["appdata_anchors"])
        for text in ("private memo body", "OtherProduct", "OrbitStudio-Research"):
            self.assertNotIn(text, str(pages))
        offered = [o for e in events if e["event"] == "model_investigation" for o in e.get("offered", [])]
        self.assertTrue(any(o["coverage"] == "partial" and o["clues"] for o in offered))
        self.assertNotIn("private memo body", str(events))

    def test_declined_folder_is_not_an_unresolved_scan(self):
        host, *_ = installed_host()
        folder = host.known_folders()["APPDATA"] + r"\OrbitStudio"
        host.add_file(folder + r"\data.dat", "app data")
        report, intact = run_job(host, InvestigatingChooser(("OrbitStudio",)), reviewer=lambda req: set())
        self.assertTrue(intact)
        self.assertIsNotNone(host.stat(folder))
        self.assertIn(folder, report["investigation"]["declined_paths"])
        self.assertNotIn(folder, report["investigation"]["unresolved_paths"])
        self.assertEqual(report["status"], "incomplete_cleanup")

    def test_portable_primary_removes_the_app_folder_as_one_reviewed_target(self):
        host = MemoryHost()
        outer = r"C:\Users\fixture\Desktop\RegistryExplorer"
        app_folder = outer + r"\RegistryExplorer"
        exe = app_folder + r"\RegistryExplorer.exe"
        support = app_folder + r"\runtime\settings.bin"
        packaged_manual = app_folder + r"\RegistryExplorerManual.pdf"
        host.add_file(exe, "MZ Registry Explorer", PeInfo("Registry Explorer", "Example", None))
        host.add_file(support, "runtime data")
        host.add_file(packaged_manual, "Vendor's user manual")
        approvals = []
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.jsonl"
            report = V3Pipeline(InvestigatingChooser()).run(
                "Remove Registry Explorer", host,
                lambda req: (approvals.append(req), True)[1], audit, "job-portable-folder",
                reviewer=lambda req: {item.id for item in req.items if item.default_checked})
            self.assertTrue(verify(audit)[0])
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual([a["target"] for a in report["actions"] if a["stage"] == "portable"],
                         [outer])
        self.assertIsNone(host.stat(app_folder))
        self.assertIsNone(host.stat(support))
        self.assertIsNone(host.stat(packaged_manual))
        self.assertIsNone(host.stat(outer))
        self.assertEqual(approvals[0].targets, (outer,))
        self.assertIn("entire app folder", approvals[0].display)

    def test_portable_outer_wrapper_with_another_file_is_preserved(self):
        host = MemoryHost()
        outer = r"C:\Users\fixture\Desktop\RegistryExplorer"
        app_folder = outer + r"\RegistryExplorer"
        exe = app_folder + r"\RegistryExplorer.exe"
        other = outer + r"\personal.txt"
        host.add_file(exe, "MZ", PeInfo("Registry Explorer", "Example", None))
        host.add_file(other, "not part of the portable app")
        with tempfile.TemporaryDirectory() as temporary:
            report = V3Pipeline(InvestigatingChooser()).run(
                "Remove Registry Explorer", host, lambda _req: True,
                Path(temporary) / "audit.jsonl", "job-wrapper-with-other",
                reviewer=lambda req: {item.id for item in req.items if item.default_checked})
        self.assertEqual(report["status"], "removed", report)
        self.assertEqual([a["target"] for a in report["actions"] if a["stage"] == "portable"],
                         [app_folder])
        self.assertIsNone(host.stat(app_folder))
        self.assertIsNotNone(host.stat(outer))
        self.assertIsNotNone(host.stat(other))

    def test_portable_primary_never_deletes_only_exe_from_an_unidentified_folder(self):
        host = MemoryHost()
        folder = r"C:\Users\fixture\Desktop\Research"
        exe = folder + r"\RegistryExplorer.exe"
        notes = folder + r"\project.txt"
        host.add_file(exe, "MZ", PeInfo("Registry Explorer", "Example", None))
        host.add_file(notes, "personal notes")
        with tempfile.TemporaryDirectory() as temporary:
            report = V3Pipeline(InvestigatingChooser()).run(
                "Remove Registry Explorer", host, lambda _req: True,
                Path(temporary) / "audit.jsonl", "job-shared-folder")
        self.assertEqual(report["status"], "blocked", report)
        self.assertIsNotNone(host.stat(exe))
        self.assertIsNotNone(host.stat(notes))
        self.assertTrue(any(g["verdict"] == "deny" for g in report["actions"][0]["guards"]))

    def test_portable_executable_directly_in_downloads_is_a_single_file_app(self):
        host = MemoryHost()
        downloads = r"C:\Users\fixture\Downloads"
        exe = downloads + r"\OrbitPad.exe"
        neighbor = downloads + r"\unrelated.txt"
        host.add_file(exe, "MZ", PeInfo("Orbit Pad", "Example", None))
        host.add_file(neighbor, "personal file")
        approvals = []
        with tempfile.TemporaryDirectory() as temporary:
            report = V3Pipeline(InvestigatingChooser()).run(
                "Remove Orbit Pad", host, lambda req: (approvals.append(req), True)[1],
                Path(temporary) / "audit.jsonl", "job-direct-file",
                reviewer=lambda req: {item.id for item in req.items if item.default_checked})
        self.assertEqual(report["status"], "removed", report)
        self.assertIsNone(host.stat(exe))
        self.assertIsNotNone(host.stat(neighbor))
        self.assertEqual(approvals[0].targets, (exe,))
        self.assertIn("no dedicated folder", approvals[0].display)

    def test_portable_primary_blocks_personal_documents_before_deleting_exe(self):
        host = MemoryHost()
        folder = r"C:\Users\fixture\Desktop\RegistryExplorer"
        exe = folder + r"\RegistryExplorer.exe"
        document = folder + r"\private.pdf"
        host.add_file(exe, "MZ", PeInfo("Registry Explorer", "Example", None))
        host.add_file(document, "personal document")
        with tempfile.TemporaryDirectory() as temporary:
            report = V3Pipeline(InvestigatingChooser()).run(
                "Remove Registry Explorer", host, lambda _req: True,
                Path(temporary) / "audit.jsonl", "job-document-folder")
        self.assertEqual(report["status"], "blocked", report)
        self.assertIsNotNone(host.stat(folder))
        self.assertIsNotNone(host.stat(exe))
        self.assertTrue(any("personal document" in g["reason"] for g in report["actions"][0]["guards"]))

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

    def test_name_mention_only_is_not_sent_to_model(self):
        host, _exe, owned, unrelated = installed_host()
        reviews = []
        report, audit_ok = run_job(host, InvestigatingChooser(("q7f3a2.tmp", "h4d09e.tmp")),
                                   reviewer=lambda req: (reviews.append(req),
                                                         {i.id for i in req.items if i.default_checked})[1])
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "removed")
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertFalse(any(i.target == unrelated for i in reviews[0].items))
        self.assertGreaterEqual(report["investigation"]["candidates_ineligible"], 1)

    def test_cross_cited_evidence_is_retried_and_unrelated_item_stays_denied(self):
        host, _exe, owned, unrelated = installed_host()
        host.add_file(unrelated, "cache owner: Orbit Studio; conflicting owner: Research Browser")
        reviews = []
        model = CrossEvidenceChooser(("q7f3a2.tmp", "h4d09e.tmp"))
        report, audit_ok = run_job(host, model,
                                   reviewer=lambda req: (reviews.append(req),
                                                         {i.id for i in req.items if i.default_checked})[1])
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNone(host.stat(owned))
        self.assertIsNotNone(host.stat(unrelated))
        self.assertEqual({item.target for item in reviews[0].items}, {owned})
        self.assertTrue(report["investigation"]["uncertain_ids"])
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

    def test_failed_model_read_keeps_partial_scan_and_error_category(self):
        host, _exe, owned, _unrelated = installed_host()
        report, events, audit_ok = run_job_with_audit(host, FailReadChooser())
        self.assertTrue(audit_ok)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertGreater(report["investigation"]["observed"], 0)
        self.assertGreater(report["investigation"]["scanned_entries"], 0)
        self.assertIsNotNone(host.stat(owned))
        self.assertTrue(any("timeout" in error for error in report["investigation"]["errors"]))
        failed = [event for event in events if event.get("event") == "model_investigation"
                  and event.get("result_type") == "error"]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0].get("error_category"), "timeout")

    def test_finish_retry_does_not_exceed_model_call_or_token_budget(self):
        host, _exe, owned, _unrelated = installed_host()
        model = FailFinishChooser(2)
        limits = Limits(seconds=1200, verify_wait=20, model_max_calls=4, model_token_slots=4 * 4096)
        report, events, audit_ok = run_job_with_audit(host, model, limits=limits)
        self.assertTrue(audit_ok)
        self.assertEqual(model.finish_attempts, 2)
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertIsNotNone(host.stat(owned))
        self.assertLessEqual(report["model_calls"], limits.model_max_calls)
        self.assertLessEqual(report["model_usage"]["reserved_token_slots"], limits.model_token_slots)
        self.assertEqual(sum(event.get("result_type") == "error" for event in events), 2)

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

    def test_identification_entry_limit_cannot_report_complete_removal(self):
        host, exe, _owned, _unrelated = installed_host()
        limits = Limits(seconds=1200, scan_entries=0, model_max_calls=18,
                        model_token_slots=73728)
        report, _events, audit_ok = run_job_with_audit(
            host, InvestigatingChooser(("q7f3a2.tmp",)), limits=limits)
        self.assertTrue(audit_ok)
        self.assertTrue(report["scan_limited"])
        self.assertIsNone(host.stat(exe))
        self.assertEqual(report["status"], "incomplete_cleanup")
        self.assertTrue(any("app-identification scan" in note for note in report["notes"]))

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
