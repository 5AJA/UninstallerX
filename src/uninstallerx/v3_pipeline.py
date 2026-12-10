"""v3 removal flow: model-led residual investigation and approved permanent deletion."""
from __future__ import annotations

import time
from dataclasses import replace
from pathlib import Path
from typing import Callable

from .approval import ApprovalRequest, Approver, Clarifier, ReviewItem, ReviewRequest, Reviewer
from .audit import AuditError, AuditLog
from .discovery import collect, identify, safe_text
from .gate import Action, AppContext, Gate, MAX_CHANGES
from .hostapi import Host, is_within, name_of, parent
from .investigator import InvestigationError, InvestigationLimits, ResidualInvestigator
from .names import request_literal, request_name
from .pipeline import Deadline, Limits, Pipeline


V3_LIMITS = Limits(seconds=1200.0, verify_wait=20.0, model_max_calls=18, model_token_slots=73728)
MAX_PHYSICAL_DELETIONS = 10000


class V3Pipeline(Pipeline):
    name = "uninstallerx_v3"

    def __init__(self, chooser, *, limits: Limits = V3_LIMITS, model_metadata: dict | None = None,
                 progress: Callable[[dict], None] | None = None, use_gate: bool = True) -> None:
        super().__init__(chooser, use_gate=use_gate, limits=limits, model_metadata=model_metadata)
        self.progress = progress or (lambda _e: None)
        self._paused_seconds = 0.0
        self._reviewer: Reviewer | None = None
        self._clarify: Clarifier | None = None

    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str,
            *, reviewer: Reviewer | None = None, clarify: Clarifier | None = None) -> dict:
        self._reviewer, self._clarify = reviewer, clarify
        self._paused_seconds = 0.0
        report = super().run(request, host, approver, audit_path, job_id)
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
        audit.write("model_investigation", stage=stage, result_type=result.get("type"), telemetry=telemetry,
                    selected_ids=[o.get("id") for o in result.get("selected", [])] if stage == "finish" else [])
        self._emit("model", stage=stage, result_type=result.get("type"))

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
        audit.write("candidates", count=len(cands), scanned=info.entries, limited=info.limited,
                    top=[c.view() | {"match": c.match} for c in cands[:8]])

        def on_choice(page, views, choice):
            self._model_call(self.chooser, report, audit, "identify",
                             {"type": "choice", "choice": choice, "page": page})

        def permit() -> bool:
            return (report["model_calls"] < 6 and
                    report["model_usage"]["reserved_token_slots"] + self.limits.model_context_tokens <=
                    self.limits.model_token_slots)

        chosen, method = identify(cands, request, self.chooser, on_choice, permit_model_call=permit)
        report["identified"] = [c.view() for c in chosen]
        report["method"] = method
        audit.write("identified", method=method, chosen=[c.cid for c in chosen])
        if not chosen:
            report["status"] = "not_found" if method != "ambiguous" else "blocked"
            if method == "ambiguous":
                report["notes"].append("several apps match; name one more precisely")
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
        try:
            snap = host.path_snapshot(exe, deep=False)
        except (OSError, ValueError):
            snap = None
        if snap is None or getattr(snap, "kind", None) != "file":
            report["notes"].append("portable executable was not safely observed")
            return None
        action = Action("delete_path", exe, "portable", "primary", observation_id="P1", snapshot=snap)
        guards = gate.check(action, ctx)
        row = {"op": "delete_path", "target": exe, "stage": "portable", "source": "primary",
               "guards": guards, "approved": None, "executed": False, "error": None,
               "recoverable": False}
        report["actions"].append(row)
        audit.write("gate", op="delete_path", target=exe,
                    verdicts=[(g["name"], g["verdict"]) for g in guards])
        if any(g["verdict"] == "deny" for g in guards):
            return None
        req = ApprovalRequest("Permanently delete the portable executable?", (exe,),
                              f"Permanently delete this executable (cannot be restored):\n{exe}",
                              "This action cannot be undone")
        row["approved"] = bool(self._wait_for_person(approver, req))
        audit.write("approval", op="delete_path", targets=[exe], approved=row["approved"])
        if not row["approved"]:
            return None
        again = gate.check(action, ctx)
        if any(g["verdict"] == "deny" for g in again):
            row["error"] = "safety check changed before deletion"
            return False
        audit.write("delete_attempt", op="delete_path", target=exe, observation_id="P1")
        try:
            host.delete_path_permanent(exe, snap)
            row["executed"] = host.stat(exe) is None
            if row["executed"]:
                gate.count_change()
        except OSError as exc:
            row["error"] = f"{type(exc).__name__}: permanent deletion failed"
        audit.write("outcome", op="delete_path", target=exe, ok=row["executed"], error=row["error"])
        self._emit("delete", path=exe, ok=row["executed"])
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
                           audit: AuditLog, job_id: str, report: dict, started: float) -> bool:
        observations = {obs.id: obs for obs, _ctx, _gate in entries}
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
        physical = 0
        for oid in ids:
            self._check_time(started)
            obs = observations[oid]
            ctx, gate = contexts[oid]
            op = ("delete_registry_key" if obs.kind == "registry_key" else
                  "delete_registry_value" if obs.kind == "registry_value" else "delete_path")
            action = Action(op, obs.target, "residual", "model_observed", key=obs.key, name=obs.name,
                            observation_id=obs.id, snapshot=obs.snapshot, view=obs.view)
            guards = gate.check_v3(action, ctx, observations)
            allowed = not any(g["verdict"] == "deny" for g in guards)
            guards_by_id[oid] = (action, guards, gate)
            count = getattr(obs.snapshot, "entry_count", 0) or 0
            physical += max(1, count)
            evidence = "Model: " + safe_text(obs.model_reason, 160)
            if obs.review_evidence:
                evidence += "; " + "; ".join(obs.review_evidence)
            review_items.append(ReviewItem(oid, obs.target, obs.kind, evidence, count, allowed, allowed,
                                           "Permanent deletion; cannot be restored"))
            audit.write("gate", op=op, target=obs.target, observation_id=oid,
                        verdicts=[(g["name"], g["verdict"]) for g in guards])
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
                continue
            covering = next((p for p in completed_parents if self._covers(p, obs)), None)
            if covering is not None:
                row["covered_by"] = covering.id
                row["executed"] = True
                audit.write("covered_by_parent", observation_id=obs.id, parent_id=covering.id)
                continue
            self._check_time(started)
            again = gate.check_v3(action, contexts[item.id][0], observations)
            if any(g["verdict"] == "deny" for g in again):
                row["error"] = "safety check changed before permanent deletion"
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
                                   "limited": [], "errors": []}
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
            report["status"] = "uninstaller_failed" if report.get("uninstaller_failed") else "blocked"
            return
        all_entries = []
        try:
            try:
                self._ensure_model()
            except Exception as exc:
                report["investigation"]["errors"].append(
                    f"local residual model could not restart: {type(exc).__name__}")
                report["status"] = "incomplete_cleanup"
                return
            for index, ((cand, ctx), ok) in enumerate(zip(contexts, primary), 1):
                if not ok:
                    continue
                remaining_calls = self.limits.model_max_calls - report["model_calls"]
                remaining_slots = (self.limits.model_token_slots -
                                   report["model_usage"]["reserved_token_slots"]) // self.limits.model_context_tokens
                if min(remaining_calls, remaining_slots) < 1:
                    report["investigation"]["limited"].append("model_budget")
                    report["status"] = "incomplete_cleanup"
                    return
                investigator = ResidualInvestigator(host, gate, ctx, self.chooser, request,
                                                     identity=profiles[cand.cid], progress=self.progress,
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
                except Exception as exc:
                    report["investigation"]["errors"].append(
                        f"model investigation failed: {type(exc).__name__}")
                    report["status"] = "incomplete_cleanup"
                    return
                report["investigation"]["observed"] += summary["observed"]
                report["investigation"]["selected"] += summary["selected"]
                report["investigation"]["selected_ids"].extend(summary["selected_ids"])
                report["investigation"]["uncertain_ids"].extend(summary["uncertain_ids"])
                report["investigation"]["limited"].extend(summary["limited"])
                report["investigation"]["errors"].extend(summary["errors"])
                for oid in selected:
                    all_entries.append((observations[oid], ctx, gate))
        finally:
            if callable(close):
                close()
        complete = self._review_and_delete(all_entries, host, approver, audit, job_id, report, started)
        investigation = report["investigation"]
        if all(primary) and complete and not investigation["uncertain_ids"] and not investigation["limited"] and \
                not investigation["errors"]:
            report["status"] = "removed"
        else:
            report["status"] = "incomplete_cleanup"
        self._emit("status", status=report["status"])
