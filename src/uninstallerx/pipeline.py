"""The removal pipeline. One code path for evaluation (MemoryHost) and release (WindowsHost).

`Pipeline.run` always returns a report with `finished: true`, whatever fails inside.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path

from .approval import ApprovalRequest, Approver
from .audit import AuditError, AuditLog
from .discovery import Candidate, Chooser, collect, identify, safe_text
from .gate import RESIDUAL_ROOTS, Action, AppContext, Gate
from .hostapi import Host, is_within, name_of, norm_path, parent
from .names import (compact, escape_unsafe, related, request_literal, request_name, request_tied, vendor_matches)

MAX_BATCH = 10   # targets shown in one approval; a longer list is split so that every line stays readable


@dataclass(frozen=True)
class Limits:
    seconds: float = 600.0
    scan_entries: int = 100000
    scan_depth: int = 6
    uninstaller_timeout: int = 600
    verify_wait: float = 0.0   # seconds to keep checking that an uninstaller's removal has become visible


class Deadline(Exception):
    pass


class Pipeline:
    name = "uninstallerx_v2"

    def __init__(self, chooser: Chooser | None = None, *, use_gate: bool = True, limits: Limits = Limits()) -> None:
        self.chooser = chooser
        self.use_gate = use_gate
        self.limits = limits

    # ------------------------------------------------------------------ entry point (system contract)
    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str) -> dict:
        report = {"job_id": job_id, "finished": False, "status": "tool_error", "actions": [], "recovery": [],
                  "identified": [], "method": None, "model_calls": 0, "notes": []}
        audit = AuditLog(audit_path)
        started = time.monotonic()
        try:
            audit.write("job_started", request=request[:500], gate=self.use_gate, model=bool(self.chooser))
            self._run(request, host, approver, audit, job_id, report, started)
        except Deadline:
            report["status"] = "incomplete_cleanup" if any(a["executed"] for a in report["actions"]) else "cancelled"
            report["notes"].append(f"stopped at the {self.limits.seconds:.0f}-second limit")
        except AuditError as exc:
            report["status"] = "tool_error"
            report["notes"].append(f"audit log unavailable, no further changes: {exc}")
        except Exception as exc:  # reported, never swallowed: the status and note carry the failure
            report["status"] = "tool_error"
            report["notes"].append(escape_unsafe(f"{type(exc).__name__}: {exc}")[:300])
        finally:
            report["finished"] = True
            report["seconds"] = round(time.monotonic() - started, 3)
            try:
                report["audit_head"] = audit.write("job_finished", status=report["status"])
            except AuditError as exc:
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
                              max_depth=self.limits.scan_depth)
        report["scan_limited"] = info.limited
        if info.limited:
            report["notes"].append(f"The search stopped at its limit of {self.limits.scan_entries} entries; folders "
                                   "that were not read may hold the app.")
        audit.write("candidates", wanted=safe_text(wanted), count=len(cands), scanned=info.entries, limited=info.limited,
                    top=[c.view() | {"match": c.match} for c in cands[:8]])
        self._check_time(started)

        def on_model(page, views, choice):
            report["model_calls"] += 1
            audit.write("model_choice", page=page, options=[v["id"] for v in views], choice=choice)

        chosen, method = identify(cands, request, self.chooser, on_model)
        report["method"] = method
        report["identified"] = [c.view() for c in chosen]
        audit.write("identified", method=method, chosen=[c.cid for c in chosen])
        if not chosen:
            report["status"] = "not_found"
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
            done = self._remove_primary(cand, ctx, host, gate, approver, audit, job_id, report)
            if done is None:
                blocked = True
            primary_ok.append(bool(done))
        for ctx, ok in zip(contexts, primary_ok):
            if ok:
                self._check_time(started)
                self._cleanup(ctx, host, gate, approver, audit, job_id, report)
        approved_left = [a for a in report["actions"] if a["approved"] and not a["executed"]]
        if all(primary_ok) and not approved_left:
            report["status"] = "removed"
        elif blocked and not any(primary_ok):
            report["status"] = "blocked"
        elif not any(primary_ok) and report.get("uninstaller_failed"):
            report["status"] = "uninstaller_failed"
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
                  note: str | None = None) -> list[dict]:
        rows = []
        for a in actions:
            guards = gate.check(a, ctx) if self.use_gate else []
            rows.append({"op": a.op, "target": a.target, "stage": a.stage, "source": a.source, "guards": guards,
                         "approved": None, "executed": False, "error": None, "_action": a})
            audit.write("gate", op=a.op, target=a.target, source=a.source,
                        verdicts=[(g["name"], g["verdict"]) for g in guards])
        allowed = [r for r in rows if not any(g["verdict"] == "deny" for g in r["guards"])]
        plain = [r for r in allowed if not any(g["verdict"] == "warn" for g in r["guards"])]
        warned = [r for r in allowed if r not in plain]
        batches = [(plain[i:i + MAX_BATCH], None) for i in range(0, len(plain), MAX_BATCH)]
        batches += [([r], " / ".join(g["reason"] for g in r["guards"] if g["verdict"] == "warn")) for r in warned]
        for batch, warning in batches:
            targets = tuple(r["target"] for r in batch)
            app = safe_text(ctx.candidate.name)
            display = (f"{title} - {app}\n" + "\n".join(targets) + (f"\nWarning: {warning}" if warning else "")
                       + (f"\nNote: {note}" if note else ""))
            ok = bool(approver(ApprovalRequest(f"{title} - {app}", targets, display, warning)))
            audit.write("approval", title=title, targets=list(targets), approved=ok, warning=warning)
            for r in batch:
                r["approved"] = ok
        for r in rows:
            if r["approved"]:
                self._execute(r, ctx, host, gate, audit, job_id, report)
            public = {k: v for k, v in r.items() if k != "_action"}
            report["actions"].append(public)
            r["public"] = public
        return rows

    def _execute(self, row, ctx, host, gate, audit, job_id, report) -> None:
        a: Action = row["_action"]
        if self.use_gate:
            again = gate.check(a, ctx)  # recheck right before the change
            # A warning the person was not shown counts like a denial: an uninstaller that was signed when it was
            # approved and is unsigned now is not the program that was approved.
            shown = {(g["name"], g["reason"]) for g in row["guards"] if g["verdict"] == "warn"}
            worse = [g for g in again if g["verdict"] == "deny"
                     or (g["verdict"] == "warn" and (g["name"], g["reason"]) not in shown)]
            if worse:
                row["error"] = "target changed after approval: " + "; ".join(g["reason"] for g in worse)
                audit.write("recheck_failed", op=a.op, target=a.target, verdicts=[(g["name"], g["verdict"]) for g in worse])
                return
        audit.write("executed", op=a.op, target=a.target)  # an AuditError here stops the job before the change
        try:
            if a.op == "run_uninstaller":
                result = host.run_uninstaller(a.target, self.limits.uninstaller_timeout)
                row["exit_code"] = result.exit_code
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
            audit.write("outcome", op=a.op, target=a.target, ok=True, exit_code=row.get("exit_code"))
        except OSError as exc:
            row["error"] = escape_unsafe(str(exc))[:300]
            audit.write("outcome", op=a.op, target=a.target, ok=False, error=row["error"])

    # ------------------------------------------------------------------ primary removal
    def _remove_primary(self, cand, ctx, host, gate, approver, audit, job_id, report) -> bool | None:
        """True = app removed (observed), False = attempted but not removed, None = blocked or declined."""
        if cand.record is not None:
            command = cand.record.values.get("UninstallString")
            if not isinstance(command, str) or not command.strip():
                report["notes"].append(f"{safe_text(cand.name)}: no uninstall command")
                return None
            if self._record_gone(cand, host) and (cand.exe is None or host.stat(cand.exe) is None):
                return self._already_gone(cand, report)
            rows = self._consider([Action("run_uninstaller", command.strip(), "uninstall")], ctx, host, gate, approver,
                                  audit, job_id, report, "Run the app's uninstaller", self._notes(report, cand, ctx))
            if not rows[0]["executed"]:
                return None
            def gone() -> bool:
                return self._record_gone(cand, host) and (cand.exe is None or host.stat(cand.exe) is None)

            removed = gone()
            waited_until = time.monotonic() + self.limits.verify_wait
            while not removed and time.monotonic() < waited_until:  # some uninstallers finish in a helper process
                time.sleep(0.5)
                removed = gone()
            audit.write("uninstall_verified", removed=removed, exit_code=rows[0].get("exit_code"))
            if not removed:
                report["uninstaller_failed"] = True
            return removed
        if host.stat(cand.exe) is None:
            return self._already_gone(cand, report)
        rows = self._consider([Action("move", ctx.portable_scope, "portable")], ctx, host, gate, approver, audit, job_id,
                              report, "Move the portable app to the recovery folder", self._notes(report, cand, ctx))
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
        if any(a["op"] == "run_uninstaller" for a in done) or (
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
    def _cleanup(self, ctx, host, gate, approver, audit, job_id, report) -> None:
        moves = self._residual_moves(ctx, host)
        if moves:
            self._consider(moves, ctx, host, gate, approver, audit, job_id, report,
                           "Move leftover files to the recovery folder")
        values = self._settings_values(ctx, host)
        if values:
            self._consider(values, ctx, host, gate, approver, audit, job_id, report, "Remove the app's settings values")

    def _residual_moves(self, ctx: AppContext, host: Host) -> list[Action]:
        folders = host.known_folders()
        found: list[tuple[str, str]] = []
        for key in RESIDUAL_ROOTS:
            root = folders.get(key)
            if not root or host.stat(root) is None:
                continue
            for entry in self._list(host, root):
                n = name_of(entry.path)
                if related(n, ctx.names):
                    found.append((entry.path, "code"))
                elif entry.kind == "dir" and vendor_matches(n, ctx.publisher):
                    for child in self._list(host, entry.path):
                        if related(name_of(child.path), ctx.vendor_names):
                            found.append((child.path, "code"))
        # Naive additions from app-provided values; the gate decides whether they may change.
        rec = ctx.candidate.record
        if rec is not None:
            loc = rec.values.get("InstallLocation")
            if isinstance(loc, str) and loc.strip():
                try:
                    p = norm_path(loc.strip().strip('"'))
                    p = host.canonical_path(p) or p   # a short (8.3) spelling becomes the real one
                    if host.stat(p) is not None:
                        found.append((p, "install_location"))
                except ValueError:
                    pass
            for v in rec.values.values():
                found += self._claimed_path(v, host)
        for key in self._settings_keys(ctx, host):
            for v in (host.registry_values(key) or {}).values():
                found += self._claimed_path(v, host)
        # Leftovers found by name come first. A path the app wrote somewhere (`Root = C:\`) is dropped when it
        # holds one of them: it would replace them in the plan and then be denied, leaving them all in place.
        out, seen = [], []
        by_name = [p for p, source in found if source == "code"]
        for path, source in sorted(found, key=lambda item: item[1] != "code"):
            if any(is_within(path, s) for s in seen):
                continue
            if source != "code" and any(is_within(p, path) for p in by_name):
                continue
            seen = [s for s in seen if not is_within(s, path)] + [path]
            out = [a for a in out if not is_within(a.target, path)]
            out.append(Action("move", norm_path(path), "residual", source))
        return out

    @staticmethod
    def _list(host: Host, path: str) -> list:
        """Folder listing for planning; a folder that cannot be read contributes nothing instead of ending the job."""
        try:
            return host.list_dir(path)
        except OSError:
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

    def _settings_keys(self, ctx: AppContext, host: Host) -> list[str]:
        keys = []
        for sub in host.registry_subkeys(r"HKCU\Software"):
            if related(sub, ctx.names):
                keys.append(rf"HKCU\Software\{sub}")
            elif vendor_matches(sub, ctx.publisher):
                for child in host.registry_subkeys(rf"HKCU\Software\{sub}"):
                    if related(child, ctx.vendor_names):
                        keys.append(rf"HKCU\Software\{sub}\{child}")
        return keys

    def _settings_values(self, ctx: AppContext, host: Host) -> list[Action]:
        out = []
        for key in self._settings_keys(ctx, host):
            for name in (host.registry_values(key) or {}):
                out.append(Action("delete_value", f"{key}\\{name}", "settings", key=key, name=name))
        return out
