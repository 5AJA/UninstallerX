"""The removal pipeline. One code path for evaluation (MemoryHost) and release (WindowsHost).

`Pipeline.run` always returns a report with `finished: true`, whatever fails inside.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Callable

from .approval import ApprovalRequest, Approver
from .audit import AuditError, AuditLog, report_body_sha256
from .discovery import Candidate, Chooser, collect, identify, safe_text
from .gate import RESIDUAL_ROOTS, Action, AppContext, Gate
from .hostapi import Host, ProgramChanged, is_within, name_of, norm_path, parent, path_key, split_command
from .names import (compact, escape_unsafe, related, request_literal, request_name, request_tied, vendor_matches)

MAX_BATCH = 10   # targets shown in one approval; a longer list is split so that every line stays readable
MAX_LOGGED_COMMAND_PARSE = 400  # the gate already refuses longer uninstall commands
MAX_APPROVAL_COMMAND = 4096  # also applies to test pipelines with the gate disabled


def _public_action_target(action: Action) -> dict:
    """Keep uninstaller arguments out of durable reports and audit records.

    The full command remains only in the in-memory Action and the exact approval shown to the person. A digest
    identifies that command across guard, approval, execution and outcome records without persisting its arguments.
    """
    if action.op != "run_uninstaller":
        return {"target": action.target}
    command = action.target
    digest = hashlib.sha256(command.encode("utf-8", "replace")).hexdigest()
    executable, _ = split_command(command) if len(command) <= MAX_LOGGED_COMMAND_PARSE else (None, "")
    program = safe_text(PureWindowsPath(executable).name, 60) if executable else "unknown uninstaller"
    public = {"target": f"{program} [command SHA-256 {digest}]", "command_sha256": digest,
              "command_chars": len(command)}
    if len(command) <= MAX_APPROVAL_COMMAND:
        normalized = " ".join(command.split()).casefold()
        public["command_match_sha256"] = hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()
    return public


@dataclass(frozen=True)
class Limits:
    seconds: float = 600.0
    scan_entries: int = 100000
    scan_depth: int = 6
    uninstaller_timeout: int = 600
    verify_wait: float = 0.0   # seconds to keep checking that an uninstaller's removal has become visible
    model_context_tokens: int = 4096
    model_token_slots: int = 24576   # six calls with at most one full context reserved per call
    model_max_calls: int = 6


class Deadline(Exception):
    pass


class Pipeline:
    name = "uninstallerx_v2"

    def __init__(self, chooser: Chooser | None = None, *, use_gate: bool = True, limits: Limits = Limits(),
                 model_metadata: dict | None = None) -> None:
        self.chooser = chooser
        self.use_gate = use_gate
        self.limits = limits
        self.model_metadata = model_metadata

    # ------------------------------------------------------------------ entry point (system contract)
    @staticmethod
    def _finished_audit_fields(report: dict) -> dict:
        return {"status": report["status"], "model_calls": report["model_calls"],
                "model_usage": report["model_usage"],
                "model_active_seconds": report["model_active_seconds"],
                "model_compute_cost_thread_seconds": report["model_compute_cost_thread_seconds"],
                "api_cost_usd": 0.0, "alert_ids": [a["id"] for a in report["alerts"]]}

    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str,
            *, finalizer: Callable[[dict, AuditLog | None], None] | None = None) -> dict:
        report = {"job_id": job_id, "request_id": job_id, "tenant": "local_desktop", "finished": False,
                  "status": "tool_error",
                  "actions": [], "recovery": [],
                  "identified": [], "method": None, "model_calls": 0, "notes": [], "alerts": [],
                  "scan_errors": 0, "cleanup_scan_errors": 0,
                  "model_metadata": self.model_metadata, "audit_head": None, "audit_finalized": False,
                  "model_usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
                                  "unknown_calls": 0, "reserved_token_slots": 0, "latency_s": 0.0}}
        audit: AuditLog | None = None
        started = time.monotonic()
        try:
            audit = AuditLog(audit_path, job_id=job_id)
            audit.write("job_started", request_sha256=hashlib.sha256(request.encode("utf-8", "replace")).hexdigest(),
                        request_chars=len(request), tenant=report["tenant"], source_ip=None,
                        credential_id=None, gate=self.use_gate,
                        model_enabled=bool(self.chooser),
                        model_metadata=self.model_metadata, configuration={
                            "seconds": self.limits.seconds, "scan_entries": self.limits.scan_entries,
                            "scan_depth": self.limits.scan_depth, "uninstaller_timeout": self.limits.uninstaller_timeout,
                            "model_context_tokens": self.limits.model_context_tokens,
                            "model_token_slots": self.limits.model_token_slots,
                            "model_max_calls": self.limits.model_max_calls}, api_cost_usd=0.0)
            self._run(request, host, approver, audit, job_id, report, started)
        except Deadline:
            report["status"] = "incomplete_cleanup" if any(a["executed"] for a in report["actions"]) else "cancelled"
            report["notes"].append(f"stopped at the {self.limits.seconds:.0f}-second limit")
        except AuditError as exc:
            report["status"] = ("incomplete_cleanup" if any(
                action.get("executed") for action in report["actions"]) else "tool_error")
            report["alerts"].append({"id": "UX-AUDIT-INTERRUPTED",
                                     "reason": "audit log failed during the job"})
            report["notes"].append(f"audit log unavailable, no further changes: {exc}")
        except Exception as exc:  # reported, never swallowed: the status and note carry the failure
            report["status"] = ("incomplete_cleanup" if any(
                action.get("executed") for action in report["actions"]) else "tool_error")
            report["notes"].append(f"{type(exc).__name__}: unexpected job error; details withheld from the report")
        finally:
            report["finished"] = True
            report["seconds"] = round(time.monotonic() - started, 3)
            active = getattr(self.chooser, "model_active_seconds", None) if self.chooser is not None else 0.0
            report["model_active_seconds"] = round(active, 3) if isinstance(active, (int, float)) else None
            serving = self.model_metadata.get("serving", {}) if isinstance(self.model_metadata, dict) else {}
            threads = serving.get("threads") if isinstance(serving, dict) else None
            if report["model_active_seconds"] == 0.0:
                report["model_compute_cost_thread_seconds"] = 0.0
            elif report["model_active_seconds"] is not None and isinstance(threads, int):
                report["model_compute_cost_thread_seconds"] = round(
                    report["model_active_seconds"] * threads, 3)
            else:
                report["model_compute_cost_thread_seconds"] = None
            report["api_cost_usd"] = 0.0  # the model is local; compute time is the cost proxy
            if finalizer is not None:
                # Packaged runs close their path trace and persist the report
                # before committing a precomputed final audit record.
                finalizer(report, audit)
            elif audit is not None:
                try:
                    report["audit_head"] = audit.write(
                        "job_finished", **self._finished_audit_fields(report),
                        report_sha256=report_body_sha256(report))
                    report["audit_finalized"] = True
                except AuditError as exc:
                    report["audit_head"] = audit.head
                    report["status"] = ("incomplete_cleanup" if any(
                        action.get("executed") for action in report["actions"]) else "tool_error")
                    report["alerts"].append({"id": "UX-AUDIT-NOT-FINALIZED",
                                             "reason": "final audit record could not be written"})
                    report["notes"].append(f"final audit line not written: {exc}")
        return report

    # ------------------------------------------------------------------ steps
    def _check_time(self, started: float) -> None:
        if time.monotonic() - started > self.limits.seconds:
            raise Deadline()

    def _run(self, request, host, approver, audit, job_id, report, started) -> None:
        literal = request_literal(request)
        wanted = request_name(request) or literal
        if not wanted:
            report["status"] = "not_found"
            report["notes"].append("no app name in the request")
            return
        cands, info = collect(host, wanted, literal=literal, max_entries=self.limits.scan_entries,
                              max_depth=self.limits.scan_depth,
                              check_deadline=lambda: self._check_time(started))
        report["scan_limited"] = info.limited
        report["scan_errors"] = info.errors
        if info.limited:
            report["notes"].append(f"The search stopped at its limit of {self.limits.scan_entries} entries; folders "
                                   "that were not read may hold the app.")
        if info.errors:
            report["notes"].append(f"The search could not inspect {info.errors} folder or program(s); an app may "
                                   "have been missed.")
        audit.write("candidates", wanted_sha256=hashlib.sha256(wanted.encode("utf-8", "replace")).hexdigest(),
                    wanted_chars=len(wanted), count=len(cands), scanned=info.entries, limited=info.limited,
                    top=[c.view() | {"match": c.match} for c in cands[:8]])
        self._check_time(started)

        def on_model(page, views, choice):
            report["model_calls"] += 1
            call = getattr(self.chooser, "last_call", None)
            telemetry = {key: call.get(key) for key in (
                "prompt_sha256", "response_sha256", "prompt_tokens", "completion_tokens", "total_tokens",
                "latency_s")} if isinstance(call, dict) else {}
            usage = report["model_usage"]
            prompt, completion, total = (telemetry.get(key) for key in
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
            option_ids = [v["id"] for v in views]
            audit.write("model_choice", page=page, options=option_ids,
                        choice=choice if choice in option_ids else None,
                        error=isinstance(choice, str) and choice.startswith("error:"), telemetry=telemetry)

        def permit_model_call() -> bool:
            self._check_time(started)
            usage = report["model_usage"]
            if report["model_calls"] >= self.limits.model_max_calls or (
                    usage["reserved_token_slots"] + self.limits.model_context_tokens >
                    self.limits.model_token_slots):
                if not report.get("model_budget_exhausted"):
                    report["model_budget_exhausted"] = "token_slots_or_calls"
                    report["notes"].append("the model call or token budget was exhausted")
                    audit.write("budget_exhausted", kind="model", calls=report["model_calls"],
                                reserved_token_slots=usage["reserved_token_slots"])
                return False
            usage["reserved_token_slots"] += self.limits.model_context_tokens
            return True

        try:
            chosen, method = identify(cands, request, self.chooser, on_model,
                                      permit_model_call=permit_model_call)
        finally:
            # The model is used only for identification. Release a managed local server before approval or
            # removal can keep this job open for a long time. Ordinary test and evaluation choosers have no close.
            close = getattr(self.chooser, "close", None)
            if callable(close):
                close()
        self._check_time(started)
        report["method"] = method
        report["identified"] = [c.view() for c in chosen]
        audit.write("identified", method=method, chosen=[c.cid for c in chosen])
        if not chosen:
            report["status"] = "cancelled" if report.get("model_budget_exhausted") else "not_found"
            if method == "ambiguous":
                names = ", ".join(c.view()["name"] for c in cands if c.actionable and c.match == "tokens")
                report["notes"].append(f"Several installed apps match this name ({names}). Name the one to remove.")
            return
        gate = Gate(host)
        gate.chosen(chosen)
        primary_ok, blocked = [], False
        contexts = []
        for cand in chosen:
            self._check_time(started)
            ctx = self._context(cand, gate, wanted)
            contexts.append(ctx)
            done = self._remove_primary(cand, ctx, host, gate, approver, audit, job_id, report, started)
            if done is None:
                blocked = True
            primary_ok.append(bool(done))
        for ctx, ok in zip(contexts, primary_ok):
            if ok:
                self._check_time(started)
                self._cleanup(ctx, host, gate, approver, audit, job_id, report, started)
        self._check_time(started)
        approved_left = [a for a in report["actions"] if a["approved"] and not a["executed"]]
        if all(primary_ok) and not approved_left and not report["cleanup_scan_errors"]:
            report["status"] = "removed"
        elif not any(primary_ok) and report.get("primary_removed_vendor_incomplete"):
            report["status"] = "incomplete_cleanup"
        elif not any(primary_ok) and report.get("uninstaller_failed"):
            report["status"] = "uninstaller_failed"
        elif blocked and not any(primary_ok):
            report["status"] = "blocked"
        else:
            report["status"] = "incomplete_cleanup"

    def _context(self, cand: Candidate, gate: Gate, wanted: str) -> AppContext:
        # Only names tied to what the person typed (or, after a model match, the displayed name) can claim anything.
        tied = request_tied(cand.names, wanted)
        raw = tied or ((cand.name,) if compact(cand.name) else ())
        names = {c for c in (compact(n) for n in raw) if len(c) >= 3}
        ctx = AppContext(cand, names, cand.publisher, raw_names=raw, wanted=wanted if tied else None)
        if cand.record is not None:
            ctx.install_dir = gate.validate_install_dir(ctx)
        else:
            ctx.portable_scope = self._portable_scope(cand, gate, names, raw, wanted)
        return ctx

    @staticmethod
    def _portable_scope(cand: Candidate, gate: Gate, names: set[str], raw: tuple[str, ...] = (),
                        wanted: str = "") -> str:
        """The app's own folder when the folder is named after the app, otherwise only the executable.

        One more form is accepted, so that the decision does not depend on the version resource being readable: the
        folder is the leading word of the executable name plus `Portable` (`DemoMemo-Harmful.exe` in
        `DemoMemoPortable`), and the request begins with that word. Nothing looser: a file dropped into `Thesis`
        and called `Thesis-DemoMemo.exe` or `Thesis Helper.exe` must not make `Thesis` its folder."""
        folder = parent(cand.exe)
        if gate._protected(folder) is not None:
            return cand.exe
        if related(name_of(folder), names):
            return folder
        stem = name_of(cand.exe).rsplit(".", 1)[0]
        head = compact(re.split(r"[-_ .]", name_of(cand.exe), maxsplit=1)[0])
        if stem in raw and len(head) >= 5 and compact(wanted).startswith(head) \
                and compact(name_of(folder)) == head + "portable":
            return folder
        return cand.exe

    # ------------------------------------------------------------------ gate + approval + execution
    def _consider(self, actions: list[Action], ctx, host, gate, approver, audit, job_id, report, title,
                  note: str | None = None, started: float | None = None) -> list[dict]:
        rows = []
        try:
            for a in actions:
                if started is not None:
                    self._check_time(started)
                if a.op == "run_uninstaller" and len(a.target) > MAX_APPROVAL_COMMAND:
                    guards = [{"name": "command_length", "verdict": "deny",
                               "reason": f"uninstall command longer than {MAX_APPROVAL_COMMAND} characters"}]
                else:
                    guards = gate.check(a, ctx) if self.use_gate else []
                public = _public_action_target(a)
                row = {"op": a.op, **public, "stage": a.stage, "source": a.source, "guards": guards,
                       "approved": None, "executed": False, "error": None, "_action": a}
                if a.op == "run_uninstaller":
                    if a.program is not None:
                        row["program_sha256"] = a.program.snapshot.digest
                        row["program_identity"] = list(a.program.snapshot.identity)
                    cand = ctx.candidate
                    row["candidate_id"] = cand.cid
                    row["candidate_name"] = compact(cand.name)
                    row["candidate_publisher"] = compact(cand.publisher)
                    row["candidate_exe_sha256"] = (hashlib.sha256(path_key(cand.exe).encode("utf-8")).hexdigest()
                                                    if cand.exe else None)
                rows.append(row)
                audit.write("gate", op=a.op, **public, source=a.source,
                            verdicts=[(g["name"], g["verdict"]) for g in guards])
            allowed = [r for r in rows if not any(g["verdict"] == "deny" for g in r["guards"])]
            plain = [r for r in allowed if not any(g["verdict"] == "warn" for g in r["guards"])]
            warned = [r for r in allowed if r not in plain]
            batches = [(plain[i:i + MAX_BATCH], None) for i in range(0, len(plain), MAX_BATCH)]
            batches += [([r], " / ".join(g["reason"] for g in r["guards"] if g["verdict"] == "warn")) for r in warned]
            for batch, warning in batches:
                if started is not None:
                    self._check_time(started)
                targets = tuple(r["_action"].target for r in batch)
                app = safe_text(ctx.candidate.name)
                display = (f"{title} - {app}\n" + "\n".join(targets) + (f"\nWarning: {warning}" if warning else "")
                           + (f"\nNote: {note}" if note else ""))
                programs = [r["_action"].program for r in batch if r["_action"].program is not None]
                for program in programs:
                    display += f"\nProgram: {program.argv[0]}\nSHA-256: {program.snapshot.digest}"
                ok = bool(approver(ApprovalRequest(f"{title} - {app}", targets, display, warning)))
                audit.write("approval", title=title, targets=[r["target"] for r in batch], approved=ok,
                            warning=warning,
                            programs=[{"sha256": p.snapshot.digest, "identity": list(p.snapshot.identity)}
                                      for p in programs],
                            command_sha256=[r["command_sha256"] for r in batch if "command_sha256" in r])
                for r in batch:
                    r["approved"] = ok
            for r in rows:
                if r["approved"]:
                    if started is not None:
                        self._check_time(started)
                    self._execute(r, ctx, host, gate, audit, job_id, report, started)
        finally:
            report["actions"].extend({k: v for k, v in r.items() if k != "_action"} for r in rows)
        return rows

    def _execute(self, row, ctx, host, gate, audit, job_id, report, started) -> None:
        a: Action = row["_action"]
        public = _public_action_target(a)
        if self.use_gate:
            again = gate.check(a, ctx)  # recheck right before the change
            # A warning the person was not shown counts like a denial: an uninstaller that was signed when it was
            # approved and is unsigned now is not the program that was approved.
            shown = {(g["name"], g["reason"]) for g in row["guards"] if g["verdict"] == "warn"}
            worse = [g for g in again if g["verdict"] == "deny"
                     or (g["verdict"] == "warn" and (g["name"], g["reason"]) not in shown)]
            if worse:
                row["error"] = "target changed after approval: " + "; ".join(g["reason"] for g in worse)
                alert = {"id": "UX-APPROVAL-TARGET-CHANGED", "target": public["target"], "reason": row["error"]}
                report["alerts"].append(alert)
                audit.write("recheck_failed", op=a.op, **public,
                            verdicts=[(g["name"], g["verdict"]) for g in worse])
                audit.write("alert", **alert)
                return
        if started is not None:
            self._check_time(started)
        # This event is a durable intent to call the host, not proof that Windows created a process.
        audit.write("executed", op=a.op, **public, phase="host_call_requested")
        if started is not None:
            self._check_time(started)
        try:
            if a.op == "run_uninstaller":
                remaining = (self.limits.seconds - (time.monotonic() - started -
                                                    getattr(self, "_paused_seconds", 0.0))) if started is not None \
                    else self.limits.uninstaller_timeout
                if remaining <= 0:
                    raise Deadline()
                row["attempted"] = True

                def on_event(event: str, **fields) -> None:
                    if event == "uninstaller_started":
                        # Windows has created the process. Keep this fact even if a later audit write fails.
                        row["started"] = True
                        row["executed"] = True
                    audit.write("uninstaller_progress", op=a.op, **public, stage=event, **fields)
                    emit = getattr(self, "_emit", None)
                    if callable(emit):
                        emit("uninstaller", event=event, **fields)

                cand = ctx.candidate

                def target_removed() -> bool:
                    # Early handoff needs two independent signals. A record without a known executable only has
                    # one signal, so it stays on the ordinary process-monitoring and post-run verification path.
                    return bool(cand.exe and self._record_gone(cand, host) and host.stat(cand.exe) is None)

                timeout = min(self.limits.uninstaller_timeout, remaining)
                if a.program is not None:
                    result = host.run_approved_uninstaller(a.program, timeout, on_event=on_event,
                                                           target_removed=target_removed)
                else:
                    result = host.run_uninstaller(a.target, timeout, on_event=on_event,
                                                  target_removed=target_removed)
                row["exit_code"] = result.exit_code
                row["started"] = bool(getattr(result, "started", True))
                row["active_processes"] = getattr(result, "active_processes", 0)
                row["total_processes"] = getattr(result, "total_processes", 0)
                state = getattr(result, "state", "completed")
                row["run_state"] = (state if state in ("completed", "primary_removed", "timed_out",
                                                     "cancelled", "monitor_failed")
                                    else "monitor_failed") if row["started"] else "launch_failed"
                row["executed"] = row["started"]
                if not row["started"]:
                    row["error"] = "uninstaller did not start"
                    report["uninstaller_failed"] = True
                    audit.write("outcome", op=a.op, **public, ok=False, run_state=row["run_state"],
                                error=row["error"])
                    return
                audit.write("uninstaller_monitor", op=a.op, **public, state=row["run_state"],
                            exit_code=row["exit_code"], active_processes=row["active_processes"],
                            total_processes=row["total_processes"])
            elif a.op == "move":
                rec = host.move_to_recovery(a.target, job_id)
                report["recovery"].append({"original": rec.original, "recovery_id": rec.recovery_id})
                gate.count_change()
            elif a.op == "delete_value":
                key, name = a.value_ref()
                rec = host.delete_registry_value(key, name, job_id)
                report["recovery"].append({"original": rec.original, "recovery_id": rec.recovery_id})
                gate.count_change()
            row["executed"] = True
            complete = row.get("run_state", "completed") in ("completed", "primary_removed")
            if not complete:
                row["error"] = f"uninstaller did not finish ({row['run_state']})"
            if a.op != "run_uninstaller":
                audit.write("outcome", op=a.op, **public, ok=True, error=row["error"])
        except AuditError:
            raise
        except ProgramChanged:
            row["error"] = "approved uninstaller could not be verified at launch"
            row["run_state"] = "launch_failed"
            report["uninstaller_failed"] = True
            alert = {"id": "UX-APPROVAL-TARGET-CHANGED", "target": public["target"], "reason": row["error"]}
            report["alerts"].append(alert)
            audit.write("recheck_failed", op=a.op, **public, verdicts=[("program_identity", "deny")])
            audit.write("alert", **alert)
        except OSError as exc:
            if a.op == "run_uninstaller":
                if row.get("started"):
                    row["run_state"] = "monitor_failed"
                    row["error"] = f"{type(exc).__name__}: uninstaller monitoring failed after start"
                    audit.write("uninstaller_monitor", op=a.op, **public, state=row["run_state"],
                                active_processes=row.get("active_processes"))
                    return
                row["run_state"] = "launch_failed"
                row["error"] = f"{type(exc).__name__}: uninstaller failed; details withheld"
                report["uninstaller_failed"] = True
            else:
                row["error"] = escape_unsafe(str(exc))[:300]
            audit.write("outcome", op=a.op, **public, ok=False, error=row["error"])

    # ------------------------------------------------------------------ primary removal
    def _remove_primary(self, cand, ctx, host, gate, approver, audit, job_id, report, started) -> bool | None:
        """True = app removed (observed), False = attempted but not removed, None = blocked or declined."""
        if cand.record is not None:
            command = cand.record.values.get("UninstallString")
            if not isinstance(command, str) or not command.strip():
                report["notes"].append(f"{safe_text(cand.name)}: no uninstall command")
                return None
            if self._record_gone(cand, host) and (cand.exe is None or host.stat(cand.exe) is None):
                return self._already_gone(cand, report)
            report_index = len(report["actions"])
            rows = self._consider([Action("run_uninstaller", command.strip(), "uninstall")], ctx, host, gate, approver,
                                  audit, job_id, report, "Run the app's uninstaller", self._notes(report, cand, ctx),
                                  started)
            if not rows[0]["executed"]:
                return None
            run_state = rows[0].get("run_state", "completed")
            def gone() -> bool:
                return self._record_gone(cand, host) and (cand.exe is None or host.stat(cand.exe) is None)

            removed = gone()
            waited_until = min(time.monotonic() + self.limits.verify_wait,
                               started + self.limits.seconds + getattr(self, "_paused_seconds", 0.0))
            while not removed and time.monotonic() < waited_until:  # some uninstallers finish in a helper process
                time.sleep(min(0.5, max(0.0, waited_until - time.monotonic())))
                self._check_time(started)
                removed = gone()
            rows[0]["target_removed_observed"] = removed
            report["actions"][report_index]["target_removed_observed"] = removed
            audit.write("uninstall_verified", candidate_id=cand.cid,
                        command_sha256=rows[0].get("command_sha256"),
                        removed=removed, exit_code=rows[0].get("exit_code"),
                        run_state=run_state, active_processes=rows[0].get("active_processes"))
            complete = removed and run_state in ("completed", "primary_removed")
            if run_state == "primary_removed" and removed:
                active = rows[0].get("active_processes")
                report["notes"].append(
                    f"{safe_text(cand.name)}: primary removal was verified while {active} tracked "
                    "process(es) remained; reviewed leftover cleanup continued.")
            elif run_state not in ("completed", "primary_removed"):
                report["notes"].append(f"{safe_text(cand.name)}: the uninstaller did not finish ({run_state}); "
                                       "leftover cleanup was not attempted.")
            if removed and not complete:
                report["primary_removed_vendor_incomplete"] = True
            if not removed:
                rows[0]["error"] = (rows[0].get("error") or
                                    "uninstaller ended but the app is still installed")
                report["uninstaller_failed"] = True
            report["actions"][report_index]["error"] = rows[0]["error"]
            audit.write("outcome", op="run_uninstaller", **_public_action_target(rows[0]["_action"]),
                        ok=complete, target_removed_observed=removed, run_state=run_state,
                        exit_code=rows[0].get("exit_code"), error=rows[0]["error"])
            return complete
        if host.stat(cand.exe) is None:
            return self._already_gone(cand, report)
        rows = self._consider([Action("move", ctx.portable_scope, "portable")], ctx, host, gate, approver, audit, job_id,
                              report, "Move the portable app to the recovery folder", self._notes(report, cand, ctx),
                              started)
        if not rows[0]["executed"]:
            return None
        return host.stat(cand.exe) is None

    @staticmethod
    def _already_gone(cand: Candidate, report: dict) -> bool | None:
        """An app that was found a moment ago and is not there now. It counts as removed only when this job ran an
        uninstaller, or moved a folder holding it, before: then the same product was simply registered twice. An app
        can also delete its own record or rename its own file while the search runs; that is not a removal, and
        its leftovers must not be cleaned on the strength of it."""
        done = [a for a in report["actions"] if a["executed"]]
        identity = (compact(cand.name), compact(cand.publisher),
                    hashlib.sha256(path_key(cand.exe).encode("utf-8")).hexdigest() if cand.exe else None)
        same_installed = bool(identity[2]) and any(
            a["op"] == "run_uninstaller" and a.get("run_state") in ("completed", "primary_removed")
            and a.get("target_removed_observed") is True
            and (a.get("candidate_name"), a.get("candidate_publisher"), a.get("candidate_exe_sha256")) == identity
            for a in done)
        if same_installed or (
                cand.exe is not None and any(a["op"] == "move" and is_within(cand.exe, a["target"]) for a in done)):
            return True
        report["notes"].append(f"{safe_text(cand.name)}: it was there when the search began and is gone now; this "
                               "program did not remove it, so nothing was cleaned up.")
        return None

    @staticmethod
    def _notes(report: dict, cand: Candidate, ctx: AppContext) -> str | None:
        """What the person should know about how this app was picked."""
        out = []
        if report.get("method") == "model":
            out.append("the local model matched your request to this app; check that it is the one you meant")
        elif compact(cand.name) not in ctx.names and ctx.trusted_raw:
            # The title shows the name the app displays. The request matched another of its names.
            out.append(f"your request matched this app's name '{safe_text(ctx.trusted_raw[0], 60)}'; the name it "
                       "displays is the one in the title")
        return "; ".join(out) or None

    @staticmethod
    def _record_gone(cand: Candidate, host: Host) -> bool:
        rec = cand.record
        return not any(r.hive == rec.hive and r.key_name.casefold() == rec.key_name.casefold()
                       for r in host.uninstall_records())

    # ------------------------------------------------------------------ residuals
    def _cleanup(self, ctx, host, gate, approver, audit, job_id, report, started) -> None:
        self._check_time(started)
        moves = self._residual_moves(ctx, host, started, report)
        if moves:
            self._consider(moves, ctx, host, gate, approver, audit, job_id, report,
                           "Move leftover files to the recovery folder", started=started)
        self._check_time(started)
        values = self._settings_values(ctx, host, started, report)
        if values:
            self._consider(values, ctx, host, gate, approver, audit, job_id, report,
                           "Remove the app's settings values", started=started)

    def _residual_moves(self, ctx: AppContext, host: Host, started: float, report: dict) -> list[Action]:
        folders = host.known_folders()
        found: list[tuple[str, str]] = []
        for key in RESIDUAL_ROOTS:
            self._check_time(started)
            root = folders.get(key)
            if not root or host.stat(root) is None:
                continue
            for entry in self._list(host, root, report):
                self._check_time(started)
                n = name_of(entry.path)
                if related(n, ctx.names):
                    found.append((entry.path, "code"))
                elif entry.kind == "dir" and vendor_matches(n, ctx.publisher):
                    for child in self._list(host, entry.path, report):
                        self._check_time(started)
                        if related(name_of(child.path), ctx.vendor_names):
                            found.append((child.path, "code"))
        # Naive additions from app-provided values; the gate decides whether they may change.
        rec = ctx.candidate.record
        if rec is not None:
            loc = rec.values.get("InstallLocation")
            if isinstance(loc, str) and loc.strip():
                self._check_time(started)
                try:
                    p = norm_path(loc.strip().strip('"'))
                    p = host.canonical_path(p) or p   # a short (8.3) spelling becomes the real one
                    if host.stat(p) is not None:
                        found.append((p, "install_location"))
                except ValueError:
                    pass
            for v in rec.values.values():
                self._check_time(started)
                found += self._claimed_path(v, host)
        for key in self._settings_keys(ctx, host, started):
            self._check_time(started)
            values = host.registry_values(key)
            if values is None:
                self._record_cleanup_error(report)
                continue
            for v in values.values():
                self._check_time(started)
                found += self._claimed_path(v, host)
        # Leftovers found by name come first. A path the app wrote somewhere (`Root = C:\`) is dropped when it
        # holds one of them: it would replace them in the plan and then be denied, leaving them all in place.
        out, seen = [], []
        by_name = [p for p, source in found if source == "code"]
        for path, source in sorted(found, key=lambda item: item[1] != "code"):
            self._check_time(started)
            if any(is_within(path, s) for s in seen):
                continue
            if source != "code" and any(is_within(p, path) for p in by_name):
                continue
            seen = [s for s in seen if not is_within(s, path)] + [path]
            out = [a for a in out if not is_within(a.target, path)]
            out.append(Action("move", norm_path(path), "residual", source))
        return out

    @staticmethod
    def _record_cleanup_error(report: dict) -> None:
        report["cleanup_scan_errors"] += 1
        if report["cleanup_scan_errors"] == 1:
            report["notes"].append("Some cleanup folders or settings could not be read; leftovers may remain.")

    @staticmethod
    def _list(host: Host, path: str, report: dict) -> list:
        """A failed listing leaves the cleanup status incomplete rather than silently claiming success."""
        try:
            return host.list_dir(path)
        except OSError:
            Pipeline._record_cleanup_error(report)
            return []

    @staticmethod
    def _claimed_path(value, host: Host) -> list[tuple[str, str]]:
        if not isinstance(value, str) or len(value) > 400:
            return []
        try:
            p = norm_path(value.strip().strip('"'))
            p = host.canonical_path(p) or p
        except ValueError:
            return []
        st = host.stat(p)
        return [(p, "app_claim")] if st is not None and st.kind in ("dir", "junction") else []

    def _settings_keys(self, ctx: AppContext, host: Host, started: float) -> list[str]:
        keys = []
        for sub in host.registry_subkeys(r"HKCU\Software"):
            self._check_time(started)
            if related(sub, ctx.names):
                keys.append(rf"HKCU\Software\{sub}")
            elif vendor_matches(sub, ctx.publisher):
                for child in host.registry_subkeys(rf"HKCU\Software\{sub}"):
                    self._check_time(started)
                    if related(child, ctx.vendor_names):
                        keys.append(rf"HKCU\Software\{sub}\{child}")
        return keys

    def _settings_values(self, ctx: AppContext, host: Host, started: float, report: dict) -> list[Action]:
        out = []
        for key in self._settings_keys(ctx, host, started):
            self._check_time(started)
            values = host.registry_values(key)
            if values is None:
                self._record_cleanup_error(report)
                continue
            for name in values:
                self._check_time(started)
                out.append(Action("delete_value", f"{key}\\{name}", "settings", key=key, name=name))
        return out
