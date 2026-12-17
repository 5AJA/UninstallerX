"""v3 removal flow: model-led residual investigation and approved permanent deletion."""
from __future__ import annotations

import time
from dataclasses import replace
from pathlib import Path
from typing import Callable

from .approval import ApprovalRequest, Approver, Clarifier, ReviewItem, ReviewRequest, Reviewer
from .audit import AuditError, AuditLog
from .discovery import (PORTABLE_AREAS, _downloaded_installer, _installer_explicitly_requested,
                        collect, identify, safe_text)
from .gate import Action, AppContext, Gate, MAX_CHANGES
from .hostapi import Host, is_within, name_of, parent, path_key
from .investigator import InvestigationError, InvestigationLimits, Observation, ResidualInvestigator
from .names import compact, related, request_literal, request_name
from .pipeline import Deadline, Limits, Pipeline


V3_LIMITS = Limits(seconds=1200.0, verify_wait=20.0, model_max_calls=18, model_token_slots=73728)
MAX_PHYSICAL_DELETIONS = 10000


class V3Pipeline(Pipeline):
    name = "uninstallerx_v3"

    def _context(self, cand, gate: Gate, wanted: str) -> AppContext:
        ctx = super()._context(cand, gate, wanted)
        if cand.kind != "portable" or not cand.exe:
            return ctx
        if ctx.portable_scope == cand.exe:
            # A distribution directory may use a product stem plus a packaging
            # noun (OrbitPad.exe inside OrbitKit). This is narrower than accepting
            # every folder containing a matching executable: an EXE dropped into
            # Thesis or Downloads does not make that whole folder the app.
            folder = parent(cand.exe)
            label = compact(name_of(folder))
            stem = compact(name_of(cand.exe).rsplit(".", 1)[0])
            requested = compact(wanted)
            for suffix in ("portable", "bundle", "package", "kit", "app"):
                if not label.endswith(suffix):
                    continue
                prefix = label[:-len(suffix)]
                if len(prefix) >= 5 and stem.startswith(prefix) and requested.startswith(prefix):
                    ctx.portable_scope = folder
                    break
        # Extraction can add an outer folder with the same product name. Fold
        # it into one deletion only when it contains exactly the app folder.
        if ctx.portable_scope != cand.exe:
            for _ in range(2):
                child = ctx.portable_scope
                wrapper = parent(child)
                if wrapper == child or gate._protected(wrapper) or not (
                        related(name_of(wrapper), ctx.names) or
                        compact(name_of(wrapper)) == compact(name_of(child))):
                    break
                try:
                    entries = gate.host.list_dir(wrapper)
                except (OSError, ValueError):
                    break
                if len(entries) != 1 or entries[0].kind != "dir" or path_key(entries[0].path) != path_key(child):
                    break
                ctx.portable_scope = wrapper
        return ctx

    def __init__(self, chooser, *, limits: Limits = V3_LIMITS, model_metadata: dict | None = None,
                 progress: Callable[[dict], None] | None = None, use_gate: bool = True) -> None:
        super().__init__(chooser, use_gate=use_gate, limits=limits, model_metadata=model_metadata)
        self.progress = progress or (lambda _e: None)
        self._paused_seconds = 0.0
        self._reviewer: Reviewer | None = None
        self._clarify: Clarifier | None = None

    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str,
            *, reviewer: Reviewer | None = None, clarify: Clarifier | None = None,
            finalizer: Callable[[dict, AuditLog | None], None] | None = None) -> dict:
        self._reviewer, self._clarify = reviewer, clarify
        self._paused_seconds = 0.0
        report = super().run(request, host, approver, audit_path, job_id, finalizer=finalizer)
        report.setdefault("removal_mode", "permanent")
        report.setdefault("recoverable", False)
        return report

    def _check_time(self, started: float) -> None:
        if time.monotonic() - started - self._paused_seconds > self.limits.seconds:
            raise Deadline()

    def _wait_for_person(self, callback, *args):
        began = time.monotonic()
        try:
            return callback(*args)
        finally:
            self._paused_seconds += time.monotonic() - began

    def _emit(self, kind: str, **data) -> None:
        self.progress({"kind": kind, **data})

    @staticmethod
    def _record_recheck_failure(audit: AuditLog, report: dict, action: Action,
                                failed_guards: list[dict]) -> None:
        """Keep a changed approved target visible in the report and audit chain."""
        alert = {"id": "UX-APPROVAL-TARGET-CHANGED", "target": action.target,
                 "reason": "safety check changed after approval"}
        report["alerts"].append(alert)
        audit.write("recheck_failed", op=action.op, target=action.target,
                    observation_id=action.observation_id, view=action.view,
                    verdicts=[(g["name"], g["verdict"]) for g in failed_guards])
        audit.write("alert", **alert)

    def _model_call(self, chooser, report: dict, audit: AuditLog, stage: str, result: dict) -> None:
        report["model_calls"] += 1
        telemetry = getattr(chooser, "last_call", None)
        telemetry = {k: telemetry.get(k) for k in
                     ("prompt_sha256", "response_sha256", "prompt_tokens", "completion_tokens",
                      "total_tokens", "latency_s")} if isinstance(telemetry, dict) else {}
        usage = report["model_usage"]
        prompt, completion, total = (telemetry.get(k) for k in
                                     ("prompt_tokens", "completion_tokens", "total_tokens"))
        if all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in
               (prompt, completion, total)):
            usage["prompt_tokens"] += prompt
            usage["completion_tokens"] += completion
            usage["total_tokens"] += total
        else:
            usage["unknown_calls"] += 1
        latency = telemetry.get("latency_s")
        if isinstance(latency, (int, float)) and latency >= 0:
            usage["latency_s"] = round(usage["latency_s"] + latency, 3)
        usage["reserved_token_slots"] += self.limits.model_context_tokens
        error_category = result.get("error_category") if result.get("type") == "error" else None
        if error_category not in ("timeout", "truncated", "transport", "invalid_response", "other"):
            error_category = None
        audit.write("model_investigation", stage=stage, result_type=result.get("type"),
                    error_category=error_category, telemetry=telemetry,
                    offered=result.get("offered", []),
                    selected_ids=[o.get("id") for o in result.get("selected", [])] if stage == "finish" else [])
        self._emit("model", stage=stage, result_type=result.get("type"), error_category=error_category)

    def _identify_v3(self, request: str, host: Host, audit: AuditLog, report: dict, started: float):
        literal = request_literal(request)
        wanted = request_name(request) or literal
        if not wanted:
            report["status"] = "not_found"
            report["notes"].append("no app name in the request")
            return [], wanted
        self._emit("phase", stage="identify", message="Finding the requested app")
        cands, info = collect(host, wanted, literal=literal, max_entries=self.limits.scan_entries,
                              max_depth=self.limits.scan_depth,
                              check_deadline=lambda: self._check_time(started),
                              on_path=lambda p: self._emit("path", path=p, stage="identify"))
        report["scan_limited"] = info.limited
        report["scan_errors"] = info.errors
        if info.limited:
            report["notes"].append("app-identification scan reached its entry limit")
        audit.write("candidates", count=len(cands), scanned=info.entries, limited=info.limited,
                    top=[c.view() | {"match": c.match} for c in cands[:8]])

        def on_choice(page, views, choice):
            self._model_call(self.chooser, report, audit, "identify",
                             {"type": "choice", "choice": choice, "page": page})

        def permit() -> bool:
            return (report["model_calls"] < 6 and
                    report["model_usage"]["reserved_token_slots"] + self.limits.model_context_tokens <=
                    self.limits.model_token_slots)

        emit_model_wait = self._emit
        chooser = self.chooser

        class _ObservedChooser:
            def choose(_self, prompt: str, options: list[dict]) -> str | None:
                emit_model_wait("model_wait", stage="identify", state="started", timeout_s=120)
                try:
                    choice = chooser.choose(prompt, options)
                except Exception as exc:
                    category = getattr(exc, "code", "other")
                    if category not in ("timeout", "truncated", "transport", "invalid_response", "other"):
                        category = "other"
                    emit_model_wait("model_wait", stage="identify", state="failed", error_category=category)
                    raise
                emit_model_wait("model_wait", stage="identify", state="finished")
                return choice

        exact_files = [c for c in cands if c.kind == "portable" and
                       _installer_explicitly_requested(c, request)]
        if len(exact_files) == 1:
            chosen, method = exact_files, "explicit_file"
        elif len(exact_files) > 1:
            chosen, method = [], "ambiguous"
        else:
            chosen, method = identify(cands, request, _ObservedChooser() if self.chooser else None,
                                      on_choice, permit_model_call=permit)
        report["identified"] = [c.view() for c in chosen]
        report["method"] = method
        audit.write("identified", method=method, chosen=[c.cid for c in chosen])
        if not chosen:
            report["status"] = "not_found" if method != "ambiguous" else "blocked"
            if method == "ambiguous":
                report["notes"].append("several apps match; name one more precisely")
            elif method == "installer_file_only":
                report["notes"].append(
                    "Only downloaded setup files were found. They are not the installed app; "
                    "name a setup file exactly if you intend to delete that file.")
        return chosen, wanted

    def _ensure_model(self) -> None:
        if self.chooser is None or not hasattr(self.chooser, "investigate_step"):
            raise InvestigationError("v3 requires a local residual investigator")
        start = getattr(self.chooser, "start_required", None)
        if callable(start):
            start()

    def _clarify_user(self, request):
        if self._clarify is None:
            return None
        close = getattr(self.chooser, "close", None)
        if callable(close):
            close()
        answer = self._wait_for_person(self._clarify, request)
        self._ensure_model()
        return answer

    def _profile(self, ctx: AppContext, host: Host) -> dict:
        cand = ctx.candidate
        out = {"exe": cand.exe, "name": cand.name, "publisher": cand.publisher, "kind": cand.kind}
        if cand.exe:
            try:
                snap = host.path_snapshot(cand.exe, deep=False)
            except (OSError, ValueError):
                snap = None
            out["exe_digest"] = getattr(snap, "digest", None)
            try:
                pe = host.pe_info(cand.exe)
            except (OSError, ValueError):
                pe = None
            if pe:
                out["product_name"] = pe.product_name
                out["company"] = pe.company
                out["original_name"] = pe.original_name
        return out

    def _remove_portable(self, ctx: AppContext, host: Host, gate: Gate, approver: Approver,
                         audit: AuditLog, job_id: str, report: dict) -> bool | None:
        exe = ctx.candidate.exe
        if not exe:
            return None
        single_file = ctx.explicit_installer_file or ctx.direct_portable_file
        target = exe if single_file else (
            ctx.portable_scope if ctx.portable_scope and ctx.portable_scope != exe else parent(exe))
        snap = None
        snapshot_error = None
        # Do not hash a shared folder when the app's own folder has not even
        # been established. The gate still records the denial in the report.
        if single_file or (ctx.portable_scope and target.casefold() == ctx.portable_scope.casefold()):
            try:
                snap = host.path_snapshot(target, deep=not single_file)
            except (OSError, ValueError) as exc:
                snapshot_error = type(exc).__name__
        action = Action("delete_path", target, "portable", "primary", observation_id="P1", snapshot=snap)
        guards = gate.check(action, ctx)
        if snapshot_error:
            guards.append({"name": "snapshot", "verdict": "deny",
                           "reason": f"removal target could not be completely observed ({snapshot_error})"})
        if snap is None and not snapshot_error and not any(g["verdict"] == "deny" for g in guards):
            guards.append({"name": "snapshot", "verdict": "deny",
                           "reason": "removal target was not completely observed"})
        row = {"op": "delete_path", "target": target, "stage": "portable", "source": "primary",
               "guards": guards, "approved": None, "executed": False, "error": None,
               "recoverable": False}
        report["actions"].append(row)
        audit.write("gate", op="delete_path", target=target,
                    verdicts=[(g["name"], g["verdict"]) for g in guards])
        if any(g["verdict"] == "deny" for g in guards):
            report["notes"].append("portable removal target was left in place: " + "; ".join(
                g["reason"] for g in guards if g["verdict"] == "deny"))
            return None
        if single_file:
            if ctx.explicit_installer_file:
                req = ApprovalRequest("Permanently delete the requested installer file?", (target,),
                                      f"Permanently delete this explicitly requested file "
                                      f"(cannot be restored):\n{target}", "This action cannot be undone")
            else:
                req = ApprovalRequest("Permanently delete the portable executable?", (target,),
                                      f"This portable app has no dedicated folder. Permanently delete its "
                                      f"executable (cannot be restored):\n{target}",
                                      "This action cannot be undone")
        else:
            req = ApprovalRequest("Permanently delete the portable app folder?", (target,),
                                  f"Permanently delete this entire app folder and its "
                                  f"{max(0, snap.entry_count - 1)} contents (cannot be restored):\n{target}",
                                  "This action cannot be undone")
        row["approved"] = bool(self._wait_for_person(approver, req))
        audit.write("approval", op="delete_path", targets=[target], approved=row["approved"])
        if not row["approved"]:
            return None
        again = gate.check(action, ctx)
        failed = [g for g in again if g["verdict"] == "deny"]
        if failed:
            row["error"] = "safety check changed before deletion"
            self._record_recheck_failure(audit, report, action, failed)
            return False
        audit.write("delete_attempt", op="delete_path", target=target, observation_id="P1")
        try:
            host.delete_path_permanent(target, snap)
            row["executed"] = host.stat(target) is None
            if row["executed"]:
                gate.count_change()
        except OSError as exc:
            row["error"] = f"{type(exc).__name__}: permanent deletion failed"
        audit.write("outcome", op="delete_path", target=target, ok=row["executed"], error=row["error"])
        self._emit("delete", path=target, ok=row["executed"])
        return row["executed"]

    def _remove_primary(self, cand, ctx, host, gate, approver, audit, job_id, report, started):
        return super()._remove_primary(
            cand, ctx, host, gate, lambda req: self._wait_for_person(approver, req),
            audit, job_id, report, started)

    @staticmethod
    def _covers(parent_obs, child_obs) -> bool:
        if parent_obs.kind == "dir" and child_obs.kind not in ("registry_key", "registry_value"):
            return (parent_obs.target != child_obs.target and
                    is_within(child_obs.target, parent_obs.target))
        if parent_obs.kind == "registry_key" and child_obs.kind in ("registry_key", "registry_value"):
            if parent_obs.view != child_obs.view or not parent_obs.key or not child_obs.key:
                return False
            a, b = parent_obs.key.casefold(), child_obs.key.casefold()
            return b.startswith(a + "\\") or (child_obs.kind == "registry_value" and a == b)
        return False

    def _review_and_delete(self, entries: list[tuple[object, AppContext, Gate]], host: Host, approver: Approver,
                           audit: AuditLog, job_id: str, report: dict, started: float,
                           supporting_observations: dict | None = None) -> bool:
        observations = {obs.id: obs for obs, _ctx, _gate in entries}
        gate_observations = {**(supporting_observations or {}), **observations}
        contexts = {obs.id: (ctx, gate) for obs, ctx, gate in entries}
        # Keep overlapping children visible. A person may uncheck a folder but keep one safe child.
        ids = list(observations)
        ids.sort(key=lambda oid: (0 if observations[oid].kind in ("dir", "registry_key") else 1,
                                  observations[oid].target.count("\\")))
        if len(ids) > MAX_CHANGES:
            report["notes"].append(f"more than {MAX_CHANGES} deletion targets were proposed")
            ids = ids[:MAX_CHANGES]
            report["investigation"]["limited"].append("delete_targets")
        review_items = []
        guards_by_id = {}
        for oid in ids:
            self._check_time(started)
            obs = observations[oid]
            ctx, gate = contexts[oid]
            op = ("delete_registry_key" if obs.kind == "registry_key" else
                  "delete_registry_value" if obs.kind == "registry_value" else "delete_path")
            action = Action(op, obs.target, "residual", "model_observed", key=obs.key, name=obs.name,
                            observation_id=obs.id, snapshot=obs.snapshot, view=obs.view)
            guards = gate.check_v3(action, ctx, gate_observations)
            allowed = not any(g["verdict"] == "deny" for g in guards)
            guards_by_id[oid] = (action, guards, gate)
            count = getattr(obs.snapshot, "entry_count", 0) or 0
            evidence = "Model: " + safe_text(obs.model_reason, 160)
            if obs.review_evidence:
                evidence += "; " + "; ".join(obs.review_evidence)
            if getattr(obs, "source_parent_id", None):
                evidence += "; Approving every chunk also removes its empty parent folders."
            denied = [g["reason"] for g in guards if g["verdict"] == "deny"]
            cautions = [g["reason"] for g in guards if g["verdict"] == "warn"]
            if denied:
                warning = "Blocked by safety checks: " + "; ".join(denied)
            else:
                prefix = "Safety note: " + "; ".join(cautions) + ". " if cautions else ""
                warning = prefix + "Permanent deletion; cannot be restored"
            review_items.append(ReviewItem(oid, obs.target, obs.kind, evidence, count, allowed, allowed,
                                           warning))
            audit.write("gate", op=op, target=obs.target, observation_id=oid,
                        verdicts=[(g["name"], g["verdict"]) for g in guards])
        allowed_observations = [observations[item.id] for item in review_items if item.allowed]
        # A selected folder and its selected descendants represent one physical
        # deletion footprint. Count each path once before applying the safety cap.
        physical = sum(max(1, getattr(obs.snapshot, "entry_count", 0) or 0)
                       for obs in allowed_observations
                       if not any(parent_obs is not obs and self._covers(parent_obs, obs)
                                  for parent_obs in allowed_observations))
        if physical > MAX_PHYSICAL_DELETIONS:
            report["notes"].append("physical deletion count exceeds the safety limit")
            report["investigation"]["limited"].append("physical_deletions")
            review_items = [ReviewItem(i.id, i.target, i.kind, i.evidence, i.children_count, False, False,
                                       "physical deletion safety limit exceeded") for i in review_items]
        if not review_items:
            return True
        req = ReviewRequest("Review permanent deletion targets", tuple(review_items))
        if self._reviewer:
            approved = set(self._wait_for_person(self._reviewer, req))
        else:
            approved = set()
            for item in review_items:
                if item.allowed and self._wait_for_person(approver, ApprovalRequest(
                        "Permanently delete this leftover?", (item.target,),
                        f"{item.target}\nEvidence: {item.evidence}\nThis cannot be restored.",
                        "Permanent deletion")):
                    approved.add(item.id)
        allowed_ids = {i.id for i in review_items if i.allowed}
        approved &= allowed_ids
        audit.write("approval", title=req.title, targets=[observations[i].target for i in approved],
                    approved_ids=sorted(approved), displayed_ids=ids, irreversible=True)
        complete = approved == allowed_ids and not any(not i.allowed for i in review_items)
        completed_parents = []
        for item in review_items:
            self._check_time(started)
            obs = observations[item.id]
            action, guards, gate = guards_by_id[item.id]
            row = {"op": action.op, "target": action.target, "stage": "residual", "source": "model_observed",
                   "observation_id": obs.id, "evidence_ids": list(obs.model_evidence), "guards": guards,
                   "approved": item.id in approved, "executed": False, "error": None, "recoverable": False}
            report["actions"].append(row)
            if item.id not in approved:
                if item.allowed and not any(self._covers(observations[i], obs) for i in approved):
                    report["investigation"].setdefault("declined_paths", []).append(item.target)
                continue
            covering = next((p for p in completed_parents if self._covers(p, obs)), None)
            if covering is not None:
                row["covered_by"] = covering.id
                row["executed"] = True
                audit.write("covered_by_parent", observation_id=obs.id, parent_id=covering.id)
                continue
            self._check_time(started)
            again = gate.check_v3(action, contexts[item.id][0], gate_observations)
            failed = [g for g in again if g["verdict"] == "deny"]
            if failed:
                row["error"] = "safety check changed before permanent deletion"
                self._record_recheck_failure(audit, report, action, failed)
                complete = False
                continue
            audit.write("delete_attempt", op=action.op, target=action.target, observation_id=obs.id,
                        view=obs.view)
            try:
                if action.op == "delete_path":
                    host.delete_path_permanent(obs.target, obs.snapshot)
                elif action.op == "delete_registry_value":
                    host.delete_registry_value_permanent(obs.key, obs.name, view=obs.view, expected=obs.snapshot)
                else:
                    host.delete_registry_key_permanent(obs.key, view=obs.view, expected=obs.snapshot)
                row["executed"] = True
                gate.count_change()
                if obs.kind in ("dir", "registry_key"):
                    completed_parents.append(obs)
            except (OSError, ValueError) as exc:
                row["error"] = f"{type(exc).__name__}: permanent deletion failed"
                complete = False
            audit.write("outcome", op=action.op, target=action.target, observation_id=obs.id,
                        ok=row["executed"], error=row["error"])
            self._emit("delete", path=obs.target, ok=row["executed"])
        return complete

    def _cleanup_empty_split_parents(self, parents: list[tuple[dict, AppContext, Gate]],
                                     entries: list[tuple[object, AppContext, Gate]],
                                     observations: dict[str, Observation], host: Host,
                                     audit: AuditLog, report: dict, started: float,
                                     review_complete: bool) -> bool:
        """Remove only empty ancestors of wholly approved, model-selected chunks."""
        if not parents:
            return review_complete
        investigation = report["investigation"]
        action_rows = {row.get("observation_id"): row for row in report["actions"]
                       if row.get("stage") == "residual"}
        selected = {obs.id: obs for obs, _ctx, _gate in entries}
        all_ok = review_complete
        seen = set()
        for index, (planned, ctx, gate) in enumerate(parents, 1):
            self._check_time(started)
            path = planned["path"]
            source_path = planned["source_parent_path"]
            source_id = planned["source_parent_id"]
            if path.casefold() in seen:
                continue
            seen.add(path.casefold())
            source = observations.get(source_id)
            chunks = [obs for obs in selected.values()
                      if obs.source_parent_id == source_id and is_within(obs.target, path)]
            unresolved = any(is_within(item, path) for item in investigation["snapshot_unresolved_paths"])
            approved_children = bool(chunks) and all(
                action_rows.get(obs.id, {}).get("approved") is True and
                action_rows.get(obs.id, {}).get("executed") is True for obs in chunks)
            if not (review_complete and source is not None and source.target == source_path and
                    source.model_evidence and is_within(path, source_path) and
                    approved_children and not unresolved):
                investigation["unresolved_paths"].append(path)
                all_ok = False
                continue
            try:
                children = host.list_dir(path)
                snapshot = host.path_snapshot(path, deep=True) if not children else None
            except (OSError, ValueError):
                snapshot = None
            if snapshot is None or snapshot.kind != "dir" or snapshot.entry_count != 1:
                investigation["unresolved_paths"].append(path)
                investigation["errors"].append(f"split parent is not empty after chunk deletion: "
                                                f"{safe_text(path, 100)}")
                all_ok = False
                continue
            cleanup_id = f"{source_id}_empty_{index}"
            cleanup = Observation(cleanup_id, path, "dir", snapshot, source.root,
                                  model_reason=source.model_reason,
                                  model_evidence=source.model_evidence,
                                  source_parent_id=source_id if path != source_path else None,
                                  source_parent_path=source_path if path != source_path else None)
            gate_observations = {**observations, cleanup_id: cleanup}
            action = Action("delete_path", path, "residual", "model_selected_parent_cleanup",
                            observation_id=cleanup_id, snapshot=snapshot)
            guards = gate.check_v3(action, ctx, gate_observations)
            allowed = not any(item["verdict"] == "deny" for item in guards)
            row = {"op": "delete_path", "target": path, "stage": "residual",
                   "source": "model_selected_parent_cleanup", "observation_id": cleanup_id,
                   "evidence_ids": list(source.model_evidence), "guards": guards,
                   "approved": approved_children, "executed": False, "error": None,
                   "recoverable": False, "approved_chunk_ids": [obs.id for obs in chunks]}
            report["actions"].append(row)
            audit.write("gate", op="delete_path", target=path, observation_id=cleanup_id,
                        verdicts=[(item["name"], item["verdict"]) for item in guards])
            if not allowed:
                row["error"] = "empty parent failed the safety check"
                investigation["unresolved_paths"].append(path)
                all_ok = False
                continue
            audit.write("derived_cleanup_authorized", target=path, source_parent_id=source_id,
                        approved_chunk_ids=[obs.id for obs in chunks])
            again = gate.check_v3(action, ctx, gate_observations)
            failed = [item for item in again if item["verdict"] == "deny"]
            if failed:
                row["error"] = "safety check changed before empty parent deletion"
                self._record_recheck_failure(audit, report, action, failed)
                investigation["unresolved_paths"].append(path)
                all_ok = False
                continue
            audit.write("delete_attempt", op="delete_path", target=path, observation_id=cleanup_id)
            try:
                host.delete_path_permanent(path, snapshot)
                row["executed"] = True
                gate.count_change()
            except (OSError, ValueError) as exc:
                row["error"] = f"{type(exc).__name__}: empty parent deletion failed"
                investigation["unresolved_paths"].append(path)
                all_ok = False
            audit.write("outcome", op="delete_path", target=path, observation_id=cleanup_id,
                        ok=row["executed"], error=row["error"])
            self._emit("delete", path=path, ok=row["executed"])
        return all_ok

    def _run(self, request: str, host: Host, approver: Approver, audit: AuditLog, job_id: str,
             report: dict, started: float) -> None:
        try:
            self._run_impl(request, host, approver, audit, job_id, report, started)
        except (Deadline, AuditError):
            raise
        except Exception as exc:
            if not any(a.get("executed") for a in report["actions"]):
                raise
            report["status"] = "incomplete_cleanup"
            report.setdefault("investigation", {}).setdefault("errors", []).append(
                f"post-removal stage failed: {type(exc).__name__}")
            self._emit("status", status=report["status"])

    def _run_impl(self, request: str, host: Host, approver: Approver, audit: AuditLog, job_id: str,
             report: dict, started: float) -> None:
        report["removal_mode"] = "permanent"
        report["recoverable"] = False
        report["investigation"] = {"observed": 0, "selected": 0, "selected_ids": [], "uncertain_ids": [],
                                   "limited": [], "errors": [], "scanned_entries": 0, "scanned_roots": {},
                                   "appdata_anchors": [], "unresolved_paths": [], "declined_paths": [],
                                   "candidates_total": 0, "candidates_deferred": 0,
                                   "candidates_ineligible": 0, "candidates_covered": 0,
                                   "deferred_paths": [], "uncertain_paths": [],
                                   "split_parent_paths": [], "snapshot_unresolved_paths": [],
                                   "unreadable_unrelated": 0, "installer_media_checked": 0,
                                   "unparsed_media_paths": [], "unassessed_paths": [],
                                   "user_files_scanned_entries": 0, "msi_checks": 0,
                                   "unassessed_count": 0, "media_anchor_paths": []}
        chosen, wanted = self._identify_v3(request, host, audit, report, started)
        if not chosen:
            return
        try:
            self._ensure_model()
        except Exception as exc:
            report["status"] = "blocked"
            report["notes"].append(f"local residual model unavailable before removal: {type(exc).__name__}")
            return
        gate = Gate(host)
        gate.chosen(chosen)
        contexts = [(cand, self._context(cand, gate, wanted)) for cand in chosen]
        for cand, ctx in contexts:
            ctx.explicit_installer_file = (_downloaded_installer(cand) and
                                           _installer_explicitly_requested(cand, request))
            if cand.kind == "portable" and cand.exe and not _downloaded_installer(cand):
                roots = [gate.folders[k] for k in PORTABLE_AREAS if k in gate.folders]
                ctx.direct_portable_file = any(path_key(parent(cand.exe)) == path_key(root) for root in roots)
        profiles = {cand.cid: self._profile(ctx, host) for cand, ctx in contexts}
        for cand, ctx in contexts:
            ctx.exe_digest = profiles[cand.cid].get("exe_digest")
        close = getattr(self.chooser, "close", None)
        if callable(close):
            close()
        primary = []
        for cand, ctx in contexts:
            self._emit("phase", stage="primary", message=f"Removing {safe_text(cand.name)}")
            if cand.kind == "portable":
                done = self._remove_portable(ctx, host, gate, approver, audit, job_id, report)
            else:
                done = self._remove_primary(cand, ctx, host, gate, approver, audit, job_id, report, started)
            primary.append(bool(done))
        if not any(primary):
            if report.get("primary_removed_vendor_incomplete"):
                report["status"] = "incomplete_cleanup"
            else:
                report["status"] = "uninstaller_failed" if report.get("uninstaller_failed") else "blocked"
            self._emit("status", status=report["status"])
            return
        all_entries = []
        supporting_observations = {}
        split_parent_entries = []
        try:
            try:
                self._ensure_model()
            except Exception as exc:
                report["investigation"]["errors"].append(
                    f"local residual model could not restart: {type(exc).__name__}")
                report["status"] = "incomplete_cleanup"
                return
            for index, ((cand, ctx), ok) in enumerate(zip(contexts, primary), 1):
                if not ok or ctx.explicit_installer_file:
                    continue
                remaining_calls = self.limits.model_max_calls - report["model_calls"]
                remaining_slots = (self.limits.model_token_slots -
                                   report["model_usage"]["reserved_token_slots"]) // self.limits.model_context_tokens
                if min(remaining_calls, remaining_slots) < 1:
                    report["investigation"]["limited"].append("model_budget")
                    report["status"] = "incomplete_cleanup"
                    return
                def investigation_progress(event: dict) -> None:
                    if event.get("kind") in ("model_plan", "model_page", "snapshot_plan", "snapshot_chunk"):
                        audit.write("investigation_progress", **{k: v for k, v in event.items()
                                                                if k not in ("kind", "stage")},
                                    stage=event["kind"])
                    self.progress(event)

                investigator = ResidualInvestigator(host, gate, ctx, self.chooser, request,
                                                     identity=profiles[cand.cid], progress=investigation_progress,
                                                     clarify=self._clarify_user if self._clarify else None,
                                                     limits=replace(InvestigationLimits(), model_calls=min(
                                                         InvestigationLimits.model_calls,
                                                         remaining_calls, remaining_slots)),
                                                     on_model=lambda stage, result: self._model_call(
                                                         self.chooser, report, audit, stage, result),
                                                     check_deadline=lambda: self._check_time(started),
                                                     prefix=f"R{index}_")
                try:
                    observations, selected, summary = investigator.run()
                except (Deadline, AuditError):
                    raise
                except Exception as exc:
                    # The investigator may have found candidates before a model
                    # response failed. Preserve that read-only work in the report.
                    partial = investigator.partial_summary()
                    investigation = report["investigation"]
                    investigation["observed"] += partial["observed"]
                    investigation["scanned_entries"] += partial["scanned_entries"]
                    investigation["unreadable_unrelated"] += partial["unreadable_unrelated"]
                    investigation["installer_media_checked"] += partial.get("installer_media_checked", 0)
                    investigation["user_files_scanned_entries"] += partial.get("user_files_scanned_entries", 0)
                    investigation["msi_checks"] += partial.get("msi_checks", 0)
                    investigation["unassessed_count"] += partial.get("unassessed_count", 0)
                    investigation["media_anchor_paths"].extend(partial.get("media_anchor_paths", []))
                    investigation["unparsed_media_paths"].extend(partial.get("unparsed_media_paths", []))
                    investigation["unassessed_paths"].extend(partial.get("unassessed_paths", []))
                    for key in ("candidates_total", "candidates_deferred",
                                "candidates_ineligible", "candidates_covered"):
                        investigation[key] += partial.get(key, 0)
                    investigation["split_parent_paths"].extend(partial.get("split_parent_paths", []))
                    investigation["snapshot_unresolved_paths"].extend(
                        partial.get("snapshot_unresolved_paths", []))
                    investigation["deferred_paths"].extend(partial.get("deferred_paths", []))
                    investigation["uncertain_paths"].extend(partial.get("uncertain_paths", []))
                    investigation["scanned_roots"].update(
                        {f"{cand.cid}:{key}": count for key, count in partial["scanned_roots"].items()})
                    investigation["appdata_anchors"].extend(partial["appdata_anchors"])
                    investigation["limited"].extend(partial["limited"])
                    investigation["errors"].extend(partial["errors"])
                    for path in partial["appdata_anchors"]:
                        try:
                            if host.stat(path) is not None:
                                investigation["unresolved_paths"].append(path)
                        except (OSError, ValueError):
                            investigation["unresolved_paths"].append(path)
                    category = getattr(exc, "code", None)
                    if category not in ("timeout", "truncated", "transport", "invalid_response", "other"):
                        category = None
                    investigation["errors"].append(
                        f"model investigation failed: {type(exc).__name__}"
                        + (f" ({category})" if category else ""))
                    if category:
                        report["notes"].append(f"Residual AI decision failed: {category.replace('_', ' ')}.")
                    report["status"] = "incomplete_cleanup"
                    return
                report["investigation"]["observed"] += summary["observed"]
                report["investigation"]["selected"] += summary["selected"]
                report["investigation"]["selected_ids"].extend(summary["selected_ids"])
                report["investigation"]["uncertain_ids"].extend(summary["uncertain_ids"])
                report["investigation"]["limited"].extend(summary["limited"])
                report["investigation"]["errors"].extend(summary["errors"])
                report["investigation"]["scanned_entries"] += summary["scanned_entries"]
                report["investigation"]["unreadable_unrelated"] += summary["unreadable_unrelated"]
                report["investigation"]["installer_media_checked"] += summary.get("installer_media_checked", 0)
                report["investigation"]["user_files_scanned_entries"] += summary.get("user_files_scanned_entries", 0)
                report["investigation"]["msi_checks"] += summary.get("msi_checks", 0)
                report["investigation"]["unassessed_count"] += summary.get("unassessed_count", 0)
                report["investigation"]["media_anchor_paths"].extend(summary.get("media_anchor_paths", []))
                report["investigation"]["unparsed_media_paths"].extend(summary.get("unparsed_media_paths", []))
                report["investigation"]["unassessed_paths"].extend(summary.get("unassessed_paths", []))
                for key in ("candidates_total", "candidates_deferred",
                            "candidates_ineligible", "candidates_covered"):
                    report["investigation"][key] += summary.get(key, 0)
                report["investigation"]["deferred_paths"].extend(summary.get("deferred_paths", []))
                report["investigation"]["uncertain_paths"].extend(summary.get("uncertain_paths", []))
                report["investigation"]["scanned_roots"].update(
                    {f"{cand.cid}:{key}": count for key, count in summary["scanned_roots"].items()})
                report["investigation"]["appdata_anchors"].extend(summary["appdata_anchors"])
                supporting_observations.update(observations)
                split_parent_entries.extend((item, ctx, gate) for item in summary.get("split_parent_paths", []))
                report["investigation"]["split_parent_paths"].extend(summary.get("split_parent_paths", []))
                report["investigation"]["snapshot_unresolved_paths"].extend(
                    summary.get("snapshot_unresolved_paths", []))
                for oid in selected:
                    all_entries.append((observations[oid], ctx, gate))
        finally:
            if callable(close):
                close()
        complete = self._review_and_delete(all_entries, host, approver, audit, job_id, report, started,
                                           supporting_observations=supporting_observations)
        complete = self._cleanup_empty_split_parents(split_parent_entries, all_entries,
                                                     supporting_observations, host, audit, report,
                                                     started, complete)
        investigation = report["investigation"]
        for path in dict.fromkeys(investigation["appdata_anchors"]):
            try:
                if host.stat(path) is not None:
                    investigation["unresolved_paths"].append(path)
            except (OSError, ValueError):
                investigation["unresolved_paths"].append(path)
                investigation["errors"].append(f"cannot verify app-data cleanup: {safe_text(path, 100)}")
        for path in dict.fromkeys(investigation["media_anchor_paths"]):
            try:
                if host.stat(path) is not None:
                    investigation["unresolved_paths"].append(path)
            except (OSError, ValueError):
                investigation["unresolved_paths"].append(path)
                investigation["errors"].append(f"cannot verify installer-file cleanup: {safe_text(path, 100)}")
        declined = set(investigation["declined_paths"])
        investigation["unresolved_paths"] = list(dict.fromkeys(
            p for p in investigation["unresolved_paths"] if p not in declined))
        if investigation["unresolved_paths"]:
            report["notes"].append(
                f"{len(investigation['unresolved_paths'])} observed possible leftover(s) remain: "
                + ", ".join(safe_text(path, 100) for path in investigation["unresolved_paths"][:3]))
        if all(primary) and complete and not report["scan_limited"] and not investigation["uncertain_ids"] and \
                not investigation["limited"] and not investigation["errors"] and not investigation["unresolved_paths"]:
            report["status"] = "removed"
        else:
            report["status"] = "incomplete_cleanup"
        self._emit("status", status=report["status"])
