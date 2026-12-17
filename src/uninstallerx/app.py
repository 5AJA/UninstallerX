"""Command line and desktop entry points (Windows).

    python -m uninstallerx remove "<request>" [--apply]
    python -m uninstallerx audit <job_id>
    python -m uninstallerx ui

The remove command without --apply is a diagnostic preview; the desktop UI runs the reviewed removal flow.
The release exe is a windowed program: it has no console, so nothing here writes to stdout or stderr outside the
command-line branch. Unexpected errors go to `.local\\logs\\error-<time>.log` next to the program.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import re
import sys
import tempfile
import threading
import time
import traceback
import uuid
from collections.abc import Callable, Collection
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .approval import ApprovalRequest, ClarificationRequest, ReviewRequest
from .audit import AuditError, report_body_sha256
from .names import escape_unsafe


class PathTrace:
    """File-backed, page-indexed record of every path emitted by a job.

    The worker writes each path once. The UI reads one bounded page at a time,
    so neither Tk's text widget nor the event queue grows with the scan.
    """

    PAGE_SIZE = 240

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._file = path.open("xb", buffering=64 * 1024)
        self._lock = threading.Lock()
        self._page_offsets = [0]
        self.count = 0
        self._closed = False

    def add(self, event: dict) -> None:
        if event.get("kind") != "path":
            return
        # The event also carries a scan stage. JSONL preserves the exact path;
        # control characters are escaped only when displayed in the UI.
        row = {"kind": "path", "path": str(event.get("path", "")),
               "stage": str(event.get("stage", "scan"))}
        encoded = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            if self._closed:
                return
            if self.count and self.count % self.PAGE_SIZE == 0:
                self._page_offsets.append(self._file.tell())
            self._file.write(encoded)
            self.count += 1
            if self.count % 128 == 0:
                self._file.flush()

    def page(self, index: int) -> tuple[list[str], int, int]:
        """Return one display page, total pages, and total recorded paths."""
        with self._lock:
            if not self._closed:
                self._file.flush()
            count = self.count
            pages = max(1, (count + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
            index = max(0, min(index, pages - 1))
            offset = self._page_offsets[index]
            lines: list[str] = []
            with self.path.open("rb") as reader:
                reader.seek(offset)
                for _ in range(self.PAGE_SIZE):
                    line = reader.readline()
                    if not line:
                        break
                    try:
                        row = json.loads(line.decode("utf-8"))
                        stage = escape_unsafe(str(row.get("stage", "scan")))
                        path = escape_unsafe(str(row.get("path", "")))
                        lines.append(f"{stage:<14} {path}")
                    except (ValueError, TypeError):
                        lines.append("[unreadable path log entry]")
            return lines, pages, count

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._file.flush()
                self._file.close()
                self._closed = True


def app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def log_error(root: Path, text: str) -> Path | None:
    """Save an unexpected error for later inspection. Returns the file, or None when even that fails."""
    try:
        folder = root / ".local" / "logs"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=f"error-{stamp}-",
                                         suffix=".log", dir=folder, delete=False) as fh:
            fh.write(text)
            return Path(fh.name)
    except OSError:
        return None


class LazyChooser:
    """Manage the pinned local model across identification and residual investigation.

    V3 requires a working model before any removal. The server may be stopped
    during a long uninstaller run or while awaiting the user's answer and later
    restarted without resetting its cumulative active-time budget.
    """

    def __init__(self, root: Path, progress: Callable[[str], None] | None = None) -> None:
        self.root, self.progress = root, progress or (lambda _text: None)
        self.server = None
        self.chooser = None
        self.note: str | None = None
        self.tried = False
        self.last_call: dict | None = None
        self._model_started_at: float | None = None
        self._model_deadline: float | None = None
        self._investigation_deadline: float | None = None
        self._investigation_budget_seconds = 240.0
        self._active_seconds = 0.0
        self._model_budget_seconds = 600.0

    @property
    def model_active_seconds(self) -> float:
        current = time.monotonic() - self._model_started_at if self._model_started_at is not None else 0.0
        return round(self._active_seconds + current, 3)

    @property
    def request_timeout_s(self) -> float:
        deadlines = [value for value in (self._model_deadline, self._investigation_deadline)
                     if value is not None]
        if not deadlines:
            return 120.0
        return min(120.0, max(0.0, min(deadlines) - time.monotonic()))

    def _start(self) -> None:
        if self.chooser is not None:
            return
        self.tried = True
        from .model import LlamaChooser
        from .runtime import Manifest, ManagedServer, RuntimeError_
        manifest_path = self.root / "docs" / "model-manifest.json"
        try:
            manifest = Manifest.load(manifest_path)
            release = json.loads(manifest_path.read_text(encoding="utf-8"))["runtime"]["release"]
        except (OSError, KeyError, TypeError, ValueError) as exc:
            self.note = f"Local model not configured ({type(exc).__name__}); only exact app names are recognized."
            return
        model = self.root / ".local" / "models" / Path(manifest.model_file).stem / manifest.model_file
        exe = "llama-server.exe" if sys.platform == "win32" else "llama-server"
        server = ManagedServer(self.root / ".local" / "runtime" / f"llama-{release}-cpu" / exe, model, manifest)
        self.progress("Starting the local model (this can take a minute)...")
        self._model_budget_seconds = manifest.max_model_seconds
        remaining = manifest.max_model_seconds - self._active_seconds
        if remaining <= 0 and self._active_seconds > 0:
            self.note = f"The local model's {self._model_budget_seconds:g}-second compute budget was exhausted."
            return
        self._model_started_at = time.monotonic()
        self._model_deadline = self._model_started_at + remaining
        try:
            (self.root / ".local").mkdir(parents=True, exist_ok=True)
            server.start(timeout_s=min(300.0, remaining),
                         log=self.root / ".local" / "model-server.log")
        except (RuntimeError_, OSError) as exc:
            self._active_seconds += time.monotonic() - self._model_started_at
            self._model_started_at = None
            self._model_deadline = None
            try:
                server.stop()
            except Exception:
                pass
            self.note = f"Local model unavailable ({exc}); only exact app names are recognized."
            return
        self.server = server
        self.chooser = LlamaChooser(server.url, api_key=server.api_key, max_tokens=manifest.max_tokens)
        self.note = None

    def choose(self, request: str, options: list[dict]) -> str | None:
        self.last_call = None
        if not self.tried:
            self._start()
        if self.chooser is None:
            return None
        remaining = (self._model_deadline or 0.0) - time.monotonic()
        if remaining <= 0:
            self.note = f"The local model's {self._model_budget_seconds:g}-second compute budget was exhausted."
            self.close()
            return None
        self.progress("The local model is matching the name...")
        self.chooser.timeout_s = min(120.0, remaining)
        try:
            choice = self.chooser.choose(request, options)
        finally:
            self.last_call = self.chooser.last_call
        if time.monotonic() >= (self._model_deadline or 0.0):
            self.note = f"The local model's {self._model_budget_seconds:g}-second compute budget was exhausted."
            self.close()
            return None
        return choice

    def _ready_for_investigation(self):
        """Return the live model, failing closed for the v3 residual agent."""
        from .model import ModelError
        if self._investigation_deadline is not None and time.monotonic() >= self._investigation_deadline:
            raise ModelError("The residual AI investigation reached its 240-second time limit.", code="timeout")
        self.start_required()
        if self._investigation_deadline is None:
            self._investigation_deadline = time.monotonic() + self._investigation_budget_seconds
        remaining = min(self._model_deadline or 0.0, self._investigation_deadline) - time.monotonic()
        if remaining <= 0:
            self.note = "The residual AI investigation reached its 240-second time limit."
            self.close()
            raise ModelError(self.note, code="timeout")
        self.chooser.timeout_s = min(120.0, remaining)
        return self.chooser

    def start_required(self) -> None:
        """Start or resume the pinned model before any v3 change."""
        from .model import ModelError
        if self.chooser is None:
            self._start()
        if self.chooser is None:
            raise ModelError(self.note or "The local model is unavailable.")
        if (self._model_deadline or 0.0) <= time.monotonic():
            self.note = f"The local model's {self._model_budget_seconds:g}-second compute budget was exhausted."
            self.close()
            raise ModelError(self.note)

    def investigate_step(self, system_prompt: str, payload: dict, *, read_ids: Collection[str],
                         candidate_ids: Collection[str], evidence_ids: Collection[str],
                         operation: str) -> dict:
        model = self._ready_for_investigation()
        self.progress("AI is inspecting residual evidence...")
        try:
            return model.investigate_step(system_prompt, payload, read_ids=read_ids,
                                          candidate_ids=candidate_ids, evidence_ids=evidence_ids,
                                          operation=operation)
        finally:
            self.last_call = model.last_call

    def response_json(self, system_prompt: str, payload: dict, schema: dict, *, max_tokens: int) -> dict:
        model = self._ready_for_investigation()
        try:
            return model.response_json(system_prompt, payload, schema, max_tokens=max_tokens)
        finally:
            self.last_call = model.last_call

    def close(self) -> None:
        if self.server is not None:
            try:
                self.server.stop()
            except Exception as exc:
                # Model shutdown is a resource problem, but it must not turn a
                # valid identification into a tool error before approval.
                self.note = f"Local model cleanup failed ({type(exc).__name__}); check for a remaining server process."
                return
            if self._model_started_at is not None:
                self._active_seconds += time.monotonic() - self._model_started_at
            self._model_started_at = None
            self._model_deadline = None
            self.server = None
            self.chooser = None


def _paths(root: Path) -> tuple[str, Path, Path]:
    job = f"job-{uuid.uuid4().hex[:12]}"
    return job, root / ".local" / "audit" / f"{job}.jsonl", root / ".local" / "reports" / f"{job}.json"


def _write_report(path: Path, report: dict, *, replace_existing: bool) -> None:
    """Publish complete JSON atomically, with an optional corrective replacement."""
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(report, indent=2)  # ASCII escapes also handle arbitrary app names.
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=path.name + ".",
                                         suffix=".tmp", dir=path.parent, delete=False) as fh:
            temporary = Path(fh.name)
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        if not replace_existing and (path.exists() or path.is_symlink()):
            raise FileExistsError(f"report already exists: {path}")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _save_report(path: Path, report: dict) -> None:
    """Publish a new report only after its complete JSON has reached disk."""
    _write_report(path, report, replace_existing=False)


def _replace_report(path: Path, report: dict) -> None:
    """Correct a saved report when the final audit commit itself fails."""
    _write_report(path, report, replace_existing=True)


def _model_metadata(root: Path) -> dict | None:
    try:
        manifest = json.loads((root / "docs" / "model-manifest.json").read_text(encoding="utf-8"))
        model, serving = manifest["model"], manifest["serving"]
        return {
            "repository": model["repository"], "revision": model["revision"],
            "file": model["file"], "sha256": model["sha256"],
            "quantization": model["quantization"], "runtime_release": manifest["runtime"]["release"],
            "serving": {
                "context_tokens": int(serving["context_tokens"]),
                "max_tokens": int(serving["max_tokens"]),
                "threads": int(serving["threads"]),
                "max_model_seconds": float(serving.get("max_model_seconds", 600)),
            },
        }
    except (OSError, KeyError, TypeError, ValueError):
        return None


def run_once(request: str, approver, *, apply: bool, root: Path | None = None,
             progress: Callable[[str], None] | None = None,
             event_callback: Callable[[dict], None] | None = None,
             reviewer: Callable[[ReviewRequest], set[str]] | None = None,
             clarify: Callable[[ClarificationRequest], str | None] | None = None) -> dict:
    from .winhost import WindowsHost
    root = root or app_root()
    report = None
    job, audit, report_path = _paths(root)
    trace = PathTrace(root / ".local" / "scan" / f"{job}.jsonl")

    def emit(event: dict) -> None:
        trace.add(event)
        if event_callback is not None:
            event_callback(event)

    def announce(text: str) -> None:
        if progress is not None:
            progress(text)
        emit({"kind": "status", "message": text})

    chooser = LazyChooser(root, announce)
    from .v3_pipeline import V3_LIMITS, V3Pipeline

    def failed_status(result: dict) -> str:
        return "incomplete_cleanup" if any(action.get("executed") for action in result.get("actions", [])) \
            else "tool_error"

    def alert(result: dict, alert_id: str, reason: str) -> None:
        if not any(item.get("id") == alert_id for item in result["alerts"]):
            result["alerts"].append({"id": alert_id, "reason": reason})

    def finalize(result: dict, audit_log) -> None:
        """Close side effects, persist the result, then commit its exact audit head."""
        try:
            chooser.close()
        except Exception as exc:
            result["notes"].append(f"Local model cleanup failed ({type(exc).__name__}).")
            alert(result, "UX-MODEL-CLEANUP-FAILED", "local model process could not be closed")
        if chooser.note:
            result["notes"].append(chooser.note)
            if "cleanup failed" in chooser.note.casefold():
                alert(result, "UX-MODEL-CLEANUP-FAILED", "local model process could not be closed")
        try:
            trace.close()
            result["path_log_finalized"] = True
        except Exception as exc:
            result["path_log_finalized"] = False
            result["status"] = failed_status(result)
            result["notes"].append(f"Path log could not be finalized ({type(exc).__name__}).")
            alert(result, "UX-PATH-LOG-NOT-FINALIZED", "path log could not be finalized")
        result["applied"] = apply
        result["path_log"] = str(trace.path)
        result["paths_logged"] = trace.count
        result["report_saved"] = False

        def save_with_head(head: str | None, finalized: bool, *, replace: bool = False) -> None:
            result["audit_head"] = head
            result["audit_finalized"] = finalized
            saved = result | {"report_path": str(report_path), "report_saved": True}
            if replace:
                _replace_report(report_path, saved)
            else:
                _save_report(report_path, saved)
            result["report_path"] = str(report_path)
            result["report_saved"] = True

        if audit_log is None or audit_log.broken:
            result["status"] = failed_status(result)
            alert(result, "UX-AUDIT-NOT-FINALIZED", "final audit record could not be written")
            try:
                save_with_head(audit_log.head if audit_log is not None else None, False)
            except (OSError, ValueError, TypeError) as exc:
                result["notes"].append(f"The report file could not be written: {exc}")
                alert(result, "UX-REPORT-NOT-SAVED", "final report could not be written")
            return

        saved_result = result | {"report_path": str(report_path), "report_saved": True}
        prepared = audit_log.prepare(
            "job_finished", **V3Pipeline._finished_audit_fields(result),
            report_sha256=report_body_sha256(saved_result))
        try:
            save_with_head(prepared.head, True)
        except (OSError, ValueError, TypeError) as exc:
            result["status"] = failed_status(result)
            result["notes"].append(f"The report file could not be written: {exc}")
            alert(result, "UX-REPORT-NOT-SAVED", "final report could not be written")
            failed = audit_log.prepare("job_finished", **V3Pipeline._finished_audit_fields(result),
                                       report_sha256=None)
            try:
                result["audit_head"] = audit_log.commit(failed)
                result["audit_finalized"] = True
            except AuditError:
                result["audit_head"] = audit_log.head
                result["audit_finalized"] = False
                alert(result, "UX-AUDIT-NOT-FINALIZED", "final audit record could not be written")
            return
        try:
            audit_log.commit(prepared)
        except AuditError:
            result["status"] = failed_status(result)
            result["audit_head"] = audit_log.head
            result["audit_finalized"] = False
            alert(result, "UX-AUDIT-NOT-FINALIZED", "final audit record could not be written")
            try:
                save_with_head(audit_log.head, False, replace=True)
            except (OSError, ValueError, TypeError):
                # The saved report's predicted head will not match a finished
                # audit record, so audit_check still fails closed.
                result["report_saved"] = False

    try:
        if event_callback is not None:
            event_callback({"kind": "path_log", "path": str(trace.path), "trace": trace,
                            "job_id": job})
        decide = approver if apply else (lambda req: (approver(req), False)[1])
        engine = V3Pipeline(chooser, limits=V3_LIMITS, model_metadata=_model_metadata(root), progress=emit)
        return engine.run(request, WindowsHost(root), decide, audit, job,
                          reviewer=reviewer if apply else (
                              (lambda req: (reviewer(req), set())[1]) if reviewer is not None else None),
                          clarify=clarify, finalizer=finalize)
    except Exception:
        # Construction and UI-event failures can happen before Pipeline.run
        # has installed its finalizer. They have performed no deletion here.
        try:
            trace.close()
        except Exception:
            pass
        try:
            chooser.close()
        except Exception:
            pass
        raise


def _console_approver(req: ApprovalRequest) -> bool:
    print("\n" + req.display)
    try:
        return input("Approve? [y/N] ").strip().casefold() in ("y", "yes")
    except EOFError:   # no terminal to ask on: not approved
        return False


def audit_receipt(report: dict) -> str | None:
    """Return the in-memory seal only after both files were successfully finalized."""
    head = report.get("audit_head")
    job = report.get("job_id")
    if (report.get("audit_finalized") is True and report.get("report_saved") is True
            and isinstance(head, str) and re.fullmatch(r"[0-9a-f]{64}", head)
            and isinstance(job, str) and re.fullmatch(r"[A-Za-z0-9_-]+", job)):
        return f"{job} --expected-head {head}"
    return None


def audit_check(job_id: str, root: Path | None = None, *, expected_head: str | None = None) -> dict:
    """Distinguish local consistency from comparison with an independently kept receipt."""
    from .audit import unique_object, verify_text
    root = root or app_root()
    out: dict = {"job_id": job_id, "intact": False, "chain_ok": False,
                 "complete": False, "matches_report": False, "verification": "failed",
                 "matches_expected": None}
    if expected_head is not None and not re.fullmatch(r"[A-Fa-f0-9]{64}", expected_head):
        return out | {"problem": "expected head must be a 64-digit SHA-256 hex value"}
    if not job_id.replace("-", "").replace("_", "").isalnum():
        return out | {"problem": "invalid job id"}
    try:
        audit_path = root / ".local" / "audit" / f"{job_id}.jsonl"
        audit_text = audit_path.read_text(encoding="utf-8")
        out["chain_ok"], out["head"] = verify_text(audit_text)
        report = json.loads((root / ".local" / "reports" / f"{job_id}.json").read_text(encoding="utf-8"),
                            object_pairs_hook=unique_object)
        if out["chain_ok"]:
            lines = audit_text.split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            first = json.loads(lines[0], object_pairs_hook=unique_object)
            last = json.loads(lines[-1], object_pairs_hook=unique_object)
            pair = {"job_started": "job_finished"}
            out["complete"] = (first.get("event") in pair
                               and last.get("event") == pair[first["event"]]
                               and first.get("job_id") == job_id and last.get("job_id") == job_id)
            alerts = report.get("alerts") if isinstance(report, dict) else None
            alert_ids = ([item.get("id") for item in alerts]
                         if isinstance(alerts, list) and all(isinstance(item, dict) for item in alerts)
                         else None)
            out["matches_report"] = (
                out["complete"] and isinstance(report, dict)
                and report.get("job_id") == job_id and report.get("audit_head") == out["head"]
                and report.get("audit_finalized") is True
                and report.get("status") == last.get("status")
                and alert_ids is not None and alert_ids == last.get("alert_ids")
                and report_body_sha256(report) == last.get("report_sha256"))
    except (OSError, ValueError) as exc:
        out["problem"] = f"{type(exc).__name__}: {exc}"
    consistent = bool(out["chain_ok"] and out["matches_report"] and out["complete"])
    if expected_head is not None:
        out["matches_expected"] = out.get("head") == expected_head.lower()
        if not out["matches_expected"]:
            out.setdefault("problem", "audit head does not match the separately saved receipt")
    out["intact"] = consistent and out["matches_expected"] is not False
    if out["intact"]:
        out["verification"] = "verified" if expected_head is not None else "consistent"
        if expected_head is None:
            out["notice"] = "Local consistency only. Supply --expected-head from a separately saved receipt."
    return out


def describe(report: dict) -> list[str]:
    """Plain lines for the result of one job (used by the UI; kept separate so it can be tested anywhere).

    Targets, errors and notes can carry app-chosen text. Each is put on one line with invisible and line-breaking
    characters written as escapes, so that such text cannot add a line that looks like a result of its own."""
    def one_line(value, limit: int = 420) -> str:
        # Runs of spaces are closed up as well: in a wrapping text box they can push the rest onto a new line.
        return escape_unsafe(" ".join(str(value).split()))[:limit]

    lines = [f"Status: {one_line(report.get('status'))}  (identified by {one_line(report.get('method'))})"]
    if not report.get("applied", True):
        lines.append("  Preview only: nothing was changed.")
    for a in report.get("actions", []):
        denied = [g.get("reason", "") for g in a.get("guards", []) if g.get("verdict") == "deny"]
        op, target = one_line(a.get("op")), one_line(a.get("target"))
        run_state = a.get("run_state")
        if a.get("op") == "run_uninstaller" and run_state in ("timed_out", "cancelled", "monitor_failed"):
            label = "incomplete" if a.get("target_removed_observed") is True else "failed"
            lines.append(f"  {label:<10} {op}: {target}  (monitor state: {one_line(run_state)}; "
                         f"app removed: {one_line(a.get('target_removed_observed'))})")
        elif a.get("op") == "run_uninstaller" and run_state == "primary_removed":
            if a.get("target_removed_observed") is True:
                lines.append(f"  observed {op}: {target}  (app removal verified; "
                             f"{one_line(a.get('active_processes'))} tracked processes remained at handoff)")
            elif a.get("target_removed_observed") is False:
                lines.append(f"  failed   {op}: {target}  (app remains installed)")
            else:
                lines.append(f"  unverified {op}: {target}  (app removal was not verified)")
        elif a.get("error"):
            lines.append(f"  failed   {op}: {target}  ({one_line(a.get('error'))})")
        elif a.get("op") == "run_uninstaller" and run_state == "completed":
            if a.get("executed") and a.get("target_removed_observed") is True:
                lines.append(f"  done     {op}: {target}")
            elif a.get("target_removed_observed") is False:
                lines.append(f"  failed   {op}: {target}  (app remains installed)")
            else:
                lines.append(f"  unverified {op}: {target}  (app removal was not verified)")
        elif a.get("op") == "run_uninstaller" and a.get("executed"):
            lines.append(f"  unverified {op}: {target}  (uninstaller result was not recorded)")
        elif a.get("executed"):
            lines.append(f"  done     {op}: {target}")
        elif denied:
            lines.append(f"  blocked  {op}: {target}  ({one_line('; '.join(denied))})")
        elif a.get("approved") is False:
            lines.append(f"  declined {op}: {target}")
    investigation = report.get("investigation") or {}
    deferred = investigation.get("deferred_paths") or []
    uncertain = investigation.get("uncertain_paths") or []
    deferred_count = investigation.get("candidates_deferred", len(deferred))
    if deferred_count or uncertain:
        lines.append(f"Residual investigation: {deferred_count} deferred candidate(s), "
                     f"{len(uncertain)} uncertain candidate(s). These items were not deleted.")
        for label, paths in (("deferred", deferred), ("uncertain", uncertain)):
            for path in paths[:5]:
                lines.append(f"  {label}: {one_line(path)}")
            if len(paths) > 5:
                lines.append(f"  {label}: {len(paths) - 5} more path(s) in the report")
    for path in (investigation.get("snapshot_unresolved_paths") or [])[:5]:
        lines.append(f"  unresolved snapshot: {one_line(path)}")
    unassessed = list(dict.fromkeys(investigation.get("unassessed_paths") or []))
    if unassessed:
        count = max(len(unassessed), investigation.get("unassessed_count") or 0)
        lines.append(f"Found {count} possible leftover file(s) that could not be safely assessed or deleted:")
        for path in unassessed[:5]:
            lines.append(f"  unassessed: {one_line(path)}")
        if count > 5:
            lines.append(f"  unassessed: {count - 5} more item(s); up to 20 paths in the report")
    limits = investigation.get("limited") or []
    if limits:
        lines.append(f"Investigation limits reached: {one_line(', '.join(map(str, limits)))}")
    errors = investigation.get("errors") or []
    for error in errors[:3]:
        lines.append(f"  investigation error: {one_line(error)}")
    if len(errors) > 3:
        lines.append(f"  investigation error: {len(errors) - 3} more in the report")
    for n in report.get("notes", []):
        lines.append(f"  note: {one_line(n)}")
    for item in report.get("alerts", []):
        lines.append(f"  ALERT {one_line(item.get('id'))}: {one_line(item.get('reason'))} "
                     f"(see docs/INCIDENT_RUNBOOK.md)")
    if report.get("report_path"):
        lines.append(f"Report: {report['report_path']}")
    if report.get("path_log"):
        lines.append(f"Path log: {report['path_log']}")
    receipt = audit_receipt(report)
    if receipt:
        lines.append("Save this audit receipt separately for later verification:")
        lines.append(receipt)
    return lines


def _uninstaller_progress(event: dict) -> tuple[str, str | None] | None:
    """Format monitor milestones independently of path-scanning progress."""
    stage = event.get("event")
    elapsed = event.get("elapsed_s")
    elapsed_text = f" after {elapsed:g}s" if isinstance(elapsed, (int, float)) and not isinstance(elapsed, bool) else ""
    active = event.get("active_processes")
    active_text = (f"; {active} tracked process{'es' if active != 1 else ''} active"
                   if isinstance(active, int) and not isinstance(active, bool) and active >= 0 else "")
    if stage == "uninstaller_started":
        return "Uninstaller running; launcher started", "Vendor uninstaller started."
    if stage == "uninstaller_launcher_exited":
        return "Uninstaller launcher exited; checking tracked processes", "Uninstaller launcher exited."
    if stage == "uninstaller_waiting":
        launcher = "launcher exited" if event.get("launcher_exited") is True else "launcher running"
        return f"Uninstaller running{elapsed_text}; {launcher}{active_text}", None
    if stage == "uninstaller_job_empty":
        return "Tracked uninstaller processes exited; verifying app removal", "Tracked uninstaller processes exited."
    if stage == "uninstaller_primary_removed":
        return (f"App removal observed{elapsed_text}; verifying before residual review{active_text}",
                "Primary app removal observed. Verifying before residual review.")
    if stage == "uninstaller_timed_out":
        return f"Uninstaller monitoring timed out{elapsed_text}; checking app state", "Uninstaller monitoring timed out."
    if stage == "uninstaller_cancelled":
        return f"Uninstaller monitoring cancelled{elapsed_text}; checking app state", "Uninstaller monitoring cancelled."
    if stage == "uninstaller_monitor_failed":
        return f"Uninstaller monitoring failed{elapsed_text}; checking app state", "Uninstaller monitoring failed."
    return None


# ---------------------------------------------------------------------- desktop UI
def _set_windows_taskbar_icon(window, icon_path: Path) -> bool:
    """Set both Win32 window icons on Tk's outer window for the taskbar."""
    if sys.platform != "win32" or not icon_path.is_file():
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        user32.GetParent.argtypes = [wintypes.HWND]
        user32.GetParent.restype = wintypes.HWND
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                                      ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = ctypes.c_void_p
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SendMessageW.restype = wintypes.LPARAM
        user32.DestroyIcon.argtypes = [ctypes.c_void_p]
        user32.DestroyIcon.restype = wintypes.BOOL

        outer = user32.GetParent(window.winfo_id())
        if not outer:
            return False
        load_from_file = 0x10
        small = user32.LoadImageW(None, str(icon_path), 1, 16, 16, load_from_file)
        large = user32.LoadImageW(None, str(icon_path), 1, 32, 32, load_from_file)
        if not small or not large:
            for handle in {small, large} - {None, 0}:
                user32.DestroyIcon(handle)
            return False
        user32.SendMessageW(outer, 0x80, 0, small)  # WM_SETICON / ICON_SMALL
        user32.SendMessageW(outer, 0x80, 1, large)  # WM_SETICON / ICON_BIG

        def release(event) -> None:
            if event.widget is window:
                user32.DestroyIcon(small)
                if large != small:
                    user32.DestroyIcon(large)

        window.bind("<Destroy>", release, add="+")
        return True
    except (AttributeError, OSError, ValueError):
        return False


def ui() -> None:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, ttk

    root_dir = app_root()
    if sys.platform == "win32":
        # Give the Tk window its own taskbar identity when launched through python.exe.
        # This must happen before Tk creates the first top-level window.
        try:
            import ctypes

            set_app_id = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
            set_app_id.argtypes = [ctypes.c_wchar_p]
            set_app_id.restype = ctypes.c_long
            set_app_id("UninstallerX.Desktop.v3")
        except (AttributeError, OSError):
            pass
    root_win = tk.Tk()
    root_win.title("UninstallerX · AI removal")
    root_win.geometry("1360x880")
    root_win.minsize(980, 650)
    bg, surface, raised = "#0d1020", "#171b2d", "#20263b"
    line, text_color, muted = "#323a55", "#f3f1ff", "#aab2cc"
    accent, accent_hover, danger = "#b8a8ff", "#d1c6ff", "#ff9fbd"
    root_win.configure(bg=bg)
    try:
        root_win.iconbitmap(default=str(root_dir / "img" / "logo.ico"))
    except (tk.TclError, OSError):
        pass
    try:
        icon_source = tk.PhotoImage(file=str(root_dir / "img" / "logo.png"))
        icon_small = icon_source.subsample(39, 39)
        icon_large = icon_source.subsample(20, 20)
        root_win.iconphoto(True, icon_small, icon_large)
        root_win._ux_window_icons = (icon_source, icon_small, icon_large)
    except (tk.TclError, OSError):
        pass
    style = ttk.Style(root_win)
    style.theme_use("clam")
    style.configure("UX.Treeview", background=surface, fieldbackground=surface,
                    foreground=text_color, rowheight=34, borderwidth=0, font=("Segoe UI", 10))
    style.map("UX.Treeview", background=[("selected", "#39436c")],
              foreground=[("selected", text_color)])
    style.configure("UX.Treeview.Heading", background=raised, foreground=muted,
                    relief="flat", font=("Segoe UI Semibold", 9))
    style.map("UX.Treeview.Heading", background=[("active", "#303852")])
    style.configure("UX.Horizontal.TProgressbar", background=accent, troughcolor=raised,
                    bordercolor=raised, lightcolor=accent, darkcolor=accent,
                    relief="flat", thickness=7)
    scroll_thumb, scroll_hover = "#59658a", "#9283d1"
    for orientation in ("Vertical", "Horizontal"):
        name = f"UX.{orientation}.TScrollbar"
        style.configure(name, background=scroll_thumb, troughcolor=raised,
                        arrowcolor=muted, bordercolor=raised, lightcolor=scroll_thumb,
                        darkcolor=scroll_thumb, relief="flat", borderwidth=0,
                        arrowsize=11, width=13)
        style.map(name,
                  background=[("pressed", accent), ("active", scroll_hover)],
                  lightcolor=[("pressed", accent), ("active", scroll_hover)],
                  darkcolor=[("pressed", accent), ("active", scroll_hover)],
                  arrowcolor=[("pressed", bg), ("active", text_color)])

    def theme_text_scrollbars(widget, *, horizontal=False) -> None:
        """Use the same dark ttk scrollbar for ScrolledText and the review list."""
        widget.vbar.destroy()
        vbar = ttk.Scrollbar(widget.frame, orient="vertical", style="UX.Vertical.TScrollbar",
                             command=widget.yview)
        vbar.pack(side="right", fill="y", before=widget._w)
        widget.configure(yscrollcommand=vbar.set)
        widget.vbar = vbar
        if horizontal:
            hbar = ttk.Scrollbar(widget.frame, orient="horizontal", style="UX.Horizontal.TScrollbar",
                                 command=widget.xview)
            hbar.pack(side="bottom", fill="x", before=widget._w)
            widget.configure(xscrollcommand=hbar.set)
            widget.hbar = hbar
    events: queue.Queue = queue.Queue()
    state: dict[str, Any] = {"busy": False, "review": None, "clarify": None,
                             "trace": None, "log_page": 0, "follow_tail": True,
                             "rendered_count": -1, "rendered_page": -1,
                             "items": {}, "selected": set(), "close_requested": False,
                             "active_confirmation": None, "active_clarification": None,
                             "started_at": None,
                             "last_progress_at": None, "last_path_count": 0,
                             "activity": "Ready to scan", "model_wait": None,
                             "model_plan": None, "model_page": None,
                             "progress_running": False, "last_clock_second": -1}

    def ui_button(parent, label: str, command, *, strong=False, warning=False) -> tk.Button:
        color = danger if warning else accent if strong else raised
        fg = bg if (strong or warning) else text_color
        return tk.Button(parent, text=label, command=command, bg=color, fg=fg,
                         activebackground=accent_hover if strong else "#39425f",
                         activeforeground=bg if strong else text_color, relief="flat", bd=0,
                         padx=15, pady=8, cursor="hand2", font=("Segoe UI Semibold", 10))

    shell = tk.Frame(root_win, bg=bg, padx=22, pady=18)
    shell.pack(fill="both", expand=True)
    header = tk.Frame(shell, bg=bg)
    header.pack(fill="x")
    try:
        logo = tk.PhotoImage(file=str(root_dir / "img" / "logo.png")).subsample(27, 27)
        state["logo"] = logo
        tk.Label(header, image=logo, bg=bg).pack(side="left", padx=(0, 13))
    except (tk.TclError, OSError):
        pass
    brand = tk.Frame(header, bg=bg)
    brand.pack(side="left")
    tk.Label(brand, text="UninstallerX", bg=bg, fg=text_color,
             font=("Segoe UI Semibold", 22)).pack(anchor="w")
    tk.Label(brand, text="AI investigates the evidence. You decide what to remove.", bg=bg, fg=muted,
             font=("Segoe UI", 10)).pack(anchor="w")

    def copy_receipt() -> None:
        if not state.get("receipt"):
            return
        try:
            root_win.clipboard_clear()
            root_win.clipboard_append(state["receipt"])
            receipt_button.configure(text="Receipt copied")
        except tk.TclError:
            say("Result", "Clipboard unavailable. Save the receipt from the results below.")

    receipt_button = ui_button(header, "Copy audit receipt", copy_receipt)
    receipt_button.pack(side="right")
    receipt_button.configure(state="disabled")

    request_bar = tk.Frame(shell, bg=surface, padx=15, pady=14,
                           highlightthickness=1, highlightbackground=line)
    request_bar.pack(fill="x", pady=(19, 12))
    tk.Label(request_bar, text="App to remove · Example: Remove Chrome", bg=surface, fg=muted,
             font=("Segoe UI Semibold", 10)).pack(anchor="w")
    request_row = tk.Frame(request_bar, bg=surface)
    request_row.pack(fill="x", pady=(8, 0))
    entry = tk.Entry(request_row, bg=raised, fg=text_color, insertbackground=text_color,
                     relief="flat", bd=0, font=("Segoe UI", 12))
    entry.pack(side="left", fill="x", expand=True, ipady=10, padx=(0, 9))
    start_button = ui_button(request_row, "Start scan", lambda: start(), strong=True)
    start_button.pack(side="left")

    phase_row = tk.Frame(shell, bg=bg)
    phase_row.pack(fill="x", pady=(0, 10))
    phase_label = tk.Label(phase_row, text="Ready", bg=bg, fg=accent,
                           font=("Segoe UI Semibold", 10))
    phase_label.pack(side="left")
    elapsed_label = tk.Label(phase_row, text="IDLE", bg=bg, fg=muted,
                             font=("Segoe UI Semibold", 9))
    elapsed_label.pack(side="right")
    progress_bar = ttk.Progressbar(shell, mode="indeterminate", style="UX.Horizontal.TProgressbar")
    progress_bar.pack(fill="x", pady=(0, 6))
    activity_label = tk.Label(shell, text="Ready to scan", bg=bg, fg=muted,
                              anchor="w", font=("Segoe UI", 9))
    activity_label.pack(fill="x", pady=(0, 9))

    split = tk.PanedWindow(shell, orient="vertical", bg=bg, sashwidth=8, bd=0,
                           relief="flat", sashrelief="flat")
    split.pack(fill="both", expand=True)
    upper = tk.PanedWindow(split, orient="horizontal", bg=bg, sashwidth=8, bd=0,
                           relief="flat", sashrelief="flat")
    split.add(upper, minsize=250)
    chat_card = tk.Frame(upper, bg=surface, padx=14, pady=13,
                         highlightthickness=1, highlightbackground=line)
    upper.add(chat_card, minsize=260, width=430)
    tk.Label(chat_card, text="AI activity", bg=surface, fg=text_color,
             font=("Segoe UI Semibold", 14)).pack(anchor="w")
    tk.Label(chat_card, text="AI decisions appear here. Review proposed removals on the right.",
             bg=surface, fg=muted, wraplength=365, justify="left",
             font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 9))
    chat = scrolledtext.ScrolledText(chat_card, state="disabled", wrap="word",
                                     bg=raised, fg=text_color, insertbackground=text_color,
                                     relief="flat", bd=0, font=("Segoe UI", 10),
                                     padx=11, pady=9, height=13)
    theme_text_scrollbars(chat)
    chat.pack(fill="both", expand=True)
    review_card = tk.Frame(upper, bg=surface, padx=14, pady=13,
                           highlightthickness=1, highlightbackground=line)
    upper.add(review_card, minsize=440)
    review_head = tk.Frame(review_card, bg=surface)
    review_head.pack(fill="x")
    tk.Label(review_head, text="Review items", bg=surface, fg=text_color,
             font=("Segoe UI Semibold", 14)).pack(side="left")
    review_count = tk.Label(review_head, text="Waiting for review", bg=surface, fg=muted,
                            font=("Segoe UI", 9))
    review_count.pack(side="right")
    tk.Label(review_card, text="Allowed items are checked by default. Click a blocked item to see why it cannot be selected.",
             bg=surface, fg=muted, font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 9))
    tree_box = tk.Frame(review_card, bg=surface)
    tree_box.pack(fill="both", expand=True)
    review_tree = ttk.Treeview(tree_box, style="UX.Treeview", columns=("check", "kind", "target", "children"),
                               show="headings", selectmode="browse", height=4)
    for key, title, width, stretch in (("check", "Select", 78, False), ("kind", "Type", 100, False),
                                       ("target", "Target path", 390, True), ("children", "Items", 55, False)):
        review_tree.heading(key, text=title)
        review_tree.column(key, width=width, minwidth=width, stretch=stretch,
                           anchor="center" if key in ("check", "children") else "w")
    review_scroll = ttk.Scrollbar(tree_box, orient="vertical", style="UX.Vertical.TScrollbar",
                                  command=review_tree.yview)
    review_tree.configure(yscrollcommand=review_scroll.set)
    review_tree.tag_configure("blocked", foreground=danger)
    review_tree.pack(side="left", fill="both", expand=True)
    review_scroll.pack(side="right", fill="y")
    detail = tk.Text(review_card, height=5, wrap="word", state="disabled", bg=raised,
                     fg=muted, relief="flat", bd=0, padx=9, pady=7,
                     font=("Segoe UI", 9))
    detail.pack(fill="x", pady=(8, 0))
    review_actions = tk.Frame(review_card, bg=surface)
    review_actions.pack(fill="x", pady=(9, 0))
    select_all_button = ui_button(review_actions, "Select all", lambda: select_all(True))
    select_all_button.pack(side="left")
    clear_button = ui_button(review_actions, "Clear selection", lambda: select_all(False))
    clear_button.pack(side="left", padx=6)
    skip_button = ui_button(review_actions, "Skip", lambda: finish_review(False))
    skip_button.pack(side="right")
    approve_button = ui_button(review_actions, "Permanently delete selected",
                               lambda: finish_review(True), warning=True)
    approve_button.pack(side="right", padx=(0, 7))
    # Keep approval controls and evidence visible even on a short VM display;
    # only the candidate list consumes the remaining resizable space.
    tree_box.pack_forget()
    detail.pack_forget()
    review_actions.pack_forget()
    review_actions.pack(fill="x", pady=(0, 8))
    detail.pack(fill="x", pady=(0, 8))
    tree_box.pack(fill="both", expand=True)

    path_card = tk.Frame(split, bg=surface, padx=14, pady=12,
                         highlightthickness=1, highlightbackground=line)
    split.add(path_card, minsize=155, height=245)
    path_head = tk.Frame(path_card, bg=surface)
    path_head.pack(fill="x")
    tk.Label(path_head, text="Live scan paths", bg=surface, fg=text_color,
             font=("Segoe UI Semibold", 13)).pack(side="left")
    path_count = tk.Label(path_head, text="0 paths", bg=surface, fg=muted,
                          font=("Segoe UI", 9))
    path_count.pack(side="left", padx=12)
    page_label = tk.Label(path_head, text="1 / 1", bg=surface, fg=muted,
                          font=("Segoe UI", 9))
    page_label.pack(side="right", padx=(7, 0))
    ui_button(path_head, "Latest", lambda: move_page("latest")).pack(side="right", padx=3)
    ui_button(path_head, "Next", lambda: move_page("next")).pack(side="right", padx=3)
    ui_button(path_head, "Previous", lambda: move_page("prev")).pack(side="right", padx=3)
    path_text = scrolledtext.ScrolledText(path_card, state="disabled", wrap="none",
                                          bg=raised, fg=muted, relief="flat", bd=0,
                                          font=("Consolas", 9), padx=10, pady=8)
    theme_text_scrollbars(path_text, horizontal=True)
    path_text.pack(fill="both", expand=True, pady=(8, 0))

    def set_text(widget: tk.Text, value: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def say(speaker: str, value: str) -> None:
        chat.configure(state="normal")
        chat.insert("end", f"{speaker}  {escape_unsafe(value)}\n\n")
        chat.see("end")
        chat.configure(state="disabled")

    def note_progress(activity: str, *, clear_model: bool = False) -> None:
        state["activity"] = escape_unsafe(activity)
        state["last_progress_at"] = time.monotonic()
        if clear_model:
            state["model_wait"] = None
        update_activity_display(force=True)

    def update_activity_display(*, force: bool = False) -> None:
        """Keep the UI alive without claiming that a pending model call has made progress."""
        if not root_win.winfo_exists():
            return
        now = time.monotonic()
        if not state["busy"]:
            if state["progress_running"]:
                progress_bar.stop()
                state["progress_running"] = False
            elapsed_label.configure(text="IDLE")
            activity_label.configure(text=state["activity"])
            return

        waiting_for_user = (state["review"] is not None or state["clarify"] is not None or
                            state["active_confirmation"] is not None)
        animate = not waiting_for_user
        if animate != state["progress_running"]:
            if animate:
                progress_bar.start(14)
            else:
                progress_bar.stop()
            state["progress_running"] = animate

        elapsed = max(0, int(now - (state["started_at"] or now)))
        if not force and elapsed == state["last_clock_second"]:
            return
        state["last_clock_second"] = elapsed
        clock = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
        elapsed_label.configure(text=f"WAITING FOR YOU · {clock}" if waiting_for_user else
                                f"RUNNING · {clock}")
        trace = state["trace"]
        paths = trace.count if trace is not None else 0
        if waiting_for_user:
            detail = "Waiting for your review or confirmation"
        elif state["model_wait"] is not None:
            pending = state["model_wait"]
            wait_s = max(0, int(now - pending["started_at"]))
            stage = {"identify": "app matching", "read": "evidence inspection",
                     "finish": "residual decision", "ask_user": "question preparation"}.get(
                         pending["stage"], pending["stage"].replace("_", " "))
            call = pending.get("call")
            call_text = f"request {call} · " if isinstance(call, int) and call > 0 else ""
            timeout_s = pending.get("timeout_s")
            timeout_text = (f" · request timeout {timeout_s:g}s"
                            if isinstance(timeout_s, (int, float)) and timeout_s > 0 else "")
            detail = (f"Waiting for local AI response · {call_text}{stage} · {wait_s}s{timeout_text}"
                      " · Scan paths pause during this call")
            if pending["stage"] == "finish" and state["model_page"] is not None:
                page = state["model_page"]
                detail += f" · Decision page {page['page_index']}/{page['pages_limit']}"
        else:
            age = max(0, int(now - (state["last_progress_at"] or now)))
            activity = state["activity"]
            detail = (f"{activity} · {paths:,} scan paths · "
                      + (f"No new event for {age}s" if age >= 15 else f"Last update {age}s ago"))
        activity_label.configure(text=detail)

    def review_enabled(enabled: bool) -> None:
        setting = "normal" if enabled else "disabled"
        for button in (select_all_button, clear_button, skip_button, approve_button):
            button.configure(state=setting)

    def update_review_count() -> None:
        items = state["items"]
        selected = state["selected"]
        selectable = sum(item.allowed for item in items.values())
        blocked = len(items) - selectable
        review_count.configure(text=(f"{len(selected)} of {selectable} selected · {blocked} blocked"
                                     if items else "Waiting for review"))
        reviewing = state["review"] is not None
        select_all_button.configure(state="normal" if reviewing and selectable else "disabled")
        clear_button.configure(state="normal" if reviewing and selected else "disabled")
        approve_button.configure(state="normal" if reviewing and selected else "disabled")

    def update_row(iid: str) -> None:
        item = state["items"][iid]
        mark = "☑" if item.id in state["selected"] else "☐" if item.allowed else "Blocked"
        review_tree.set(iid, "check", mark)

    def toggle_row(iid: str) -> None:
        if state["review"] is None or iid not in state["items"]:
            return
        item = state["items"][iid]
        if not item.allowed:
            return
        selected = state["selected"]
        if item.id in selected:
            selected.remove(item.id)
        else:
            selected.add(item.id)
        update_row(iid)
        update_review_count()

    def show_detail(_event=None) -> None:
        selection = review_tree.selection()
        if not selection or selection[0] not in state["items"]:
            return
        item = state["items"][selection[0]]
        reason = item.warning or "No reason was provided."
        if not reason.startswith("Blocked by safety checks:"):
            reason = "Blocked by safety checks: " + reason
        chunks = ([escape_unsafe(reason)] if not item.allowed else [])
        chunks.extend((f"Target: {escape_unsafe(item.target)}",
                       f"Evidence: {escape_unsafe(item.evidence)}"))
        if item.children_count:
            chunks.append(f"Included items: {item.children_count}")
        if item.warning and item.allowed:
            chunks.append(f"Warning: {escape_unsafe(item.warning)}")
        set_text(detail, "\n".join(chunks))

    def select_all(value: bool) -> None:
        if state["review"] is None:
            return
        state["selected"] = {item.id for item in state["items"].values() if item.allowed} if value else set()
        for iid in state["items"]:
            update_row(iid)
        update_review_count()

    def finish_review(accept: bool) -> None:
        pending = state["review"]
        if pending is None:
            return
        _req, reply = pending
        selected = set(state["selected"]) if accept else set()
        if accept and not selected:
            return
        if accept:
            count = len(selected)
            if not messagebox.askyesno("Confirm permanent deletion",
                                       f"Permanently delete {count} selected items?\n"
                                       "This cannot be undone. Continue?",
                                       icon="warning", default="no", parent=root_win):
                return
        reply.put(selected)
        state["review"] = None
        review_enabled(False)
        say("You", f"Approved {len(selected)} items" if selected else "Skipped deletion items")
        phase_label.configure(text="Removing selected items…" if selected else "Review complete")
        note_progress("Removing selected items" if selected else "Review complete")

    def move_page(direction: str) -> None:
        trace = state["trace"]
        if trace is None:
            return
        pages = max(1, (trace.count + trace.PAGE_SIZE - 1) // trace.PAGE_SIZE)
        if direction == "latest":
            state["follow_tail"] = True
            state["log_page"] = pages - 1
        elif direction == "next":
            state["log_page"] = min(pages - 1, state["log_page"] + 1)
            state["follow_tail"] = state["log_page"] == pages - 1
        else:
            state["log_page"] = max(0, state["log_page"] - 1)
            state["follow_tail"] = False
        refresh_paths(force=True)

    def refresh_paths(force: bool = False) -> None:
        trace = state["trace"]
        if trace is None:
            return
        if state["follow_tail"]:
            state["log_page"] = max(0, (trace.count - 1) // trace.PAGE_SIZE)
        index = state["log_page"]
        if not force and trace.count == state["rendered_count"] and index == state["rendered_page"]:
            return
        rows, pages, count = trace.page(index)
        state["rendered_count"] = count
        state["rendered_page"] = index
        if count != state["last_path_count"]:
            state["last_path_count"] = count
            state["last_progress_at"] = time.monotonic()
        set_text(path_text, "\n".join(rows))
        if state["follow_tail"]:
            path_text.see("end")
        path_count.configure(text=f"{count:,} paths · Full log: {trace.path.name}")
        page_label.configure(text=f"{index + 1} / {pages}")

    def approve_in_ui(req: ApprovalRequest) -> bool:
        reply: queue.Queue = queue.Queue(maxsize=1)
        events.put(("approval", req, reply))
        return reply.get()

    def review_in_ui(req: ReviewRequest) -> set[str]:
        reply: queue.Queue = queue.Queue(maxsize=1)
        events.put(("review", req, reply))
        return reply.get()

    def clarify_in_ui(req: ClarificationRequest) -> str | None:
        reply: queue.Queue = queue.Queue(maxsize=1)
        events.put(("clarify", req, reply))
        return reply.get()

    def worker(request: str) -> None:
        candidate_events = 0

        def on_event(event: dict) -> None:
            nonlocal candidate_events
            kind = event.get("kind")
            if kind == "path":
                return  # PathTrace persists all entries; the main thread reads bounded pages.
            if kind == "candidate":
                candidate_events += 1
                if candidate_events > 1 and candidate_events % 25:
                    return
            events.put(("event", event, None))

        try:
            report = run_once(request, approve_in_ui, apply=True, root=root_dir,
                              event_callback=on_event, reviewer=review_in_ui, clarify=clarify_in_ui)
            events.put(("done", report, None))
        except Exception:
            saved = log_error(root_dir, traceback.format_exc())
            events.put(("error", f"Unexpected error. Details: {saved}" if saved else traceback.format_exc(), None))

    def start() -> None:
        request = entry.get().strip()
        if not request or state["busy"]:
            return
        state["busy"] = True
        state["receipt"] = None
        receipt_button.configure(state="disabled", text="Copy audit receipt")
        state["started_at"] = time.monotonic()
        state["last_progress_at"] = state["started_at"]
        state["last_path_count"] = 0
        state["last_clock_second"] = -1
        state["model_wait"] = None
        state["model_plan"] = None
        state["model_page"] = None
        state["activity"] = "Identifying the app and scanning evidence"
        state["review"] = None
        state["clarify"] = None
        state["trace"] = None
        state["items"] = {}
        state["selected"] = set()
        state["rendered_count"] = -1
        state["rendered_page"] = -1
        state["follow_tail"] = True
        state["log_page"] = 0
        review_tree.delete(*review_tree.get_children())
        set_text(detail, "")
        set_text(path_text, "")
        update_review_count()
        review_enabled(False)
        start_button.configure(state="disabled")
        entry.configure(state="disabled")
        phase_label.configure(text="Identifying the app and scanning evidence…")
        update_activity_display(force=True)
        say("You", request)
        threading.Thread(target=worker, args=(request,), daemon=True).start()

    def confirm_full_text(title: str, content: str, action: str) -> bool:
        dialog = tk.Toplevel(root_win)
        state["active_confirmation"] = dialog
        update_activity_display(force=True)
        dialog.title(title)
        dialog.configure(bg=surface)
        dialog.geometry("820x520")
        dialog.transient(root_win)
        answer = [False]
        tk.Label(dialog, text=title, bg=surface, fg=text_color, padx=15, pady=14,
                 font=("Segoe UI Semibold", 13)).pack(anchor="w")
        targets = scrolledtext.ScrolledText(dialog, width=100, height=21, wrap="word",
                                            bg=raised, fg=text_color, relief="flat", bd=0,
                                            font=("Consolas", 10), padx=10, pady=8)
        theme_text_scrollbars(targets)
        targets.pack(fill="both", expand=True, padx=15)
        targets.insert("1.0", content)
        targets.configure(state="disabled")
        buttons = tk.Frame(dialog, bg=surface, padx=15, pady=12)
        buttons.pack(fill="x")

        def accept() -> None:
            answer[0] = True
            dialog.destroy()

        ui_button(buttons, action, accept, warning=True).pack(side="right")
        cancel = ui_button(buttons, "Cancel", dialog.destroy)
        cancel.pack(side="right", padx=8)
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        cancel.focus_set()
        dialog.grab_set()
        try:
            root_win.wait_window(dialog)
        finally:
            if state["active_confirmation"] is dialog:
                state["active_confirmation"] = None
            update_activity_display(force=True)
        return answer[0]

    def ask_for_clue(req: ClarificationRequest) -> str | None:
        """Show the question where it cannot be hidden by a resized main pane."""
        dialog = tk.Toplevel(root_win)
        state["active_clarification"] = dialog
        dialog.title("Question about a possible leftover")
        dialog.configure(bg=surface)
        width = min(720, max(400, dialog.winfo_screenwidth() - 80))
        height = 330
        x = max(0, (dialog.winfo_screenwidth() - width) // 2)
        y = max(0, (dialog.winfo_screenheight() - height) // 2)
        dialog.geometry(f"{width}x{height}+{x}+{y}")
        dialog.transient(root_win)
        answer: list[str | None] = [None]

        tk.Label(dialog, text="AI needs one more clue", bg=surface, fg=text_color,
                 font=("Segoe UI Semibold", 14), padx=18, pady=14).pack(anchor="w")
        tk.Label(dialog, text=escape_unsafe(req.question), bg=surface, fg=text_color,
                 justify="left", anchor="nw", wraplength=width - 42,
                 font=("Segoe UI", 10), padx=18).pack(fill="x")
        if req.evidence:
            tk.Label(dialog, text="Evidence: " + escape_unsafe(req.evidence), bg=surface, fg=muted,
                     justify="left", anchor="nw", wraplength=width - 42,
                     font=("Segoe UI", 9), padx=18, pady=8).pack(fill="x")
        tk.Label(dialog, text="Your answer gives context only. It does not approve deletion.",
                 bg=surface, fg=muted, font=("Segoe UI", 9), padx=18,
                 pady=8).pack(anchor="w")
        clue_entry = tk.Entry(dialog, bg=raised, fg=text_color, insertbackground=text_color,
                              relief="flat", bd=0, font=("Segoe UI", 11))
        clue_entry.pack(fill="x", ipady=9, padx=18)
        buttons = tk.Frame(dialog, bg=surface, padx=18, pady=16)
        buttons.pack(fill="x")

        def send(_event=None) -> None:
            clue = clue_entry.get().strip()
            if clue:
                answer[0] = clue
                dialog.destroy()

        def skip(_event=None) -> None:
            dialog.destroy()

        ui_button(buttons, "Send answer", send, strong=True).pack(side="right")
        ui_button(buttons, "Skip this item", skip).pack(side="right", padx=(0, 8))
        clue_entry.bind("<Return>", send)
        dialog.bind("<Escape>", skip)
        dialog.protocol("WM_DELETE_WINDOW", skip)
        dialog.update_idletasks()
        dialog.lift()
        dialog.grab_set()
        clue_entry.focus_force()
        try:
            root_win.wait_window(dialog)
        finally:
            if state["active_clarification"] is dialog:
                state["active_clarification"] = None
        return answer[0]

    def handle_event(event: dict) -> None:
        kind = str(event.get("kind", ""))
        if kind == "model_plan":
            state["model_plan"] = dict(event)
            total = int(event.get("candidates_total") or 0)
            pages = int(event.get("pages_limit") or 0)
            phase_label.configure(text=f"AI reviewing {total} residual candidates in up to {pages} pages")
            note_progress(f"Decision plan: {total} candidates, up to {pages} pages")
            return
        if kind == "model_page":
            state["model_page"] = dict(event)
            page = int(event.get("page_index") or 0)
            pages = int(event.get("pages_limit") or 0)
            phase_label.configure(text=f"AI decision page {page} of {pages}")
            note_progress(f"Decision page {page}/{pages}; {int(event.get('candidates_remaining') or 0)} candidates remain")
            return
        if kind == "snapshot_plan":
            entries = int(event.get("entries") or 0)
            phase_label.configure(text="Preparing large folder for review")
            note_progress(f"Checking {entries:,} folder entries in bounded chunks", clear_model=True)
            return
        if kind == "snapshot_chunk":
            chunks = int(event.get("chunks") or 0)
            phase_label.configure(text=f"Preparing review chunk {chunks}")
            note_progress(f"Safely observed {chunks} folder chunks", clear_model=True)
            return
        if kind == "path_log":
            state["trace"] = event.get("trace")
            refresh_paths(force=True)
            note_progress("Scan path log opened")
            return
        if kind == "model_wait":
            stage = str(event.get("stage") or "investigation")
            call = event.get("call")
            if event.get("state") == "started":
                state["model_wait"] = {"stage": stage, "call": call,
                                       "timeout_s": event.get("timeout_s"),
                                       "started_at": time.monotonic()}
                state["last_progress_at"] = time.monotonic()
                page = state["model_page"] if stage == "finish" else None
                page_text = f" · page {page['page_index']}/{page['pages_limit']}" if page else ""
                phase_label.configure(text=f"Local AI request {call}: {stage.replace('_', ' ')}{page_text}…"
                                      if isinstance(call, int) else "Waiting for local AI response…")
            else:
                state["model_wait"] = None
                outcome = "failed" if event.get("state") == "failed" else "returned"
                elapsed = event.get("elapsed_s")
                duration = (f" after {elapsed:g}s" if isinstance(elapsed, (int, float))
                            and not isinstance(elapsed, bool) else "")
                state["activity"] = f"Local AI {stage.replace('_', ' ')} request {outcome}{duration}"
                state["last_progress_at"] = time.monotonic()
                phase_label.configure(text="Reviewing local AI response…" if outcome == "returned"
                                      else "Local AI request failed")
            update_activity_display(force=True)
            return
        message = event.get("message") or event.get("phase") or event.get("stage")
        if kind == "phase":
            activity = str(message or "Working…")
            phase_label.configure(text=escape_unsafe(activity))
            note_progress(activity, clear_model=True)
        elif kind == "status":
            activity = str(message or event.get("status") or "Working…")
            # LazyChooser sends a broad status immediately after a model request starts.
            # Keep the request number and exact stage visible until that call returns.
            if state["model_wait"] is None:
                phase_label.configure(text=escape_unsafe(activity))
            note_progress(activity)
        elif kind == "uninstaller":
            progress = _uninstaller_progress(event)
            if progress is not None:
                phase, activity = progress
                phase_label.configure(text=phase)
                note_progress(phase, clear_model=True)
                if activity:
                    say("Action", activity)
        elif kind == "model":
            stage = event.get("stage") or "Investigation"
            result = event.get("result_type") or event.get("action") or "Evidence review"
            say("AI", str(message or f"{stage}: {result}"))
            note_progress(f"Local AI {'failed' if result == 'error' else 'completed'} {stage}: {result}",
                          clear_model=True)
        elif kind == "candidate" and message:
            say("Scan", str(message))
            note_progress(str(message), clear_model=True)
        elif kind == "candidate":
            note_progress("Found another potential residual item", clear_model=True)
        elif kind == "delete":
            outcome = "Deleted" if event.get("ok") else "Deletion failed"
            say("Action", str(message or f"{outcome}: {event.get('path', '')}"))
            note_progress(str(message or f"{outcome}: {event.get('path', '')}"), clear_model=True)

    def handle(kind: str, payload, reply) -> None:
        if state["close_requested"] and kind in ("approval", "review", "clarify"):
            reply.put(set() if kind == "review" else None if kind == "clarify" else False)
            return
        if kind == "event":
            handle_event(payload)
        elif kind == "approval":
            reply.put(confirm_full_text(payload.title, payload.display, "Approve"))
        elif kind == "review":
            state["review"] = (payload, reply)
            state["items"] = {}
            state["selected"] = set()
            review_tree.delete(*review_tree.get_children())
            for index, item in enumerate(payload.items):
                iid = f"review-{index}"
                state["items"][iid] = item
                if item.allowed and item.default_checked:
                    state["selected"].add(item.id)
                review_tree.insert("", "end", iid=iid,
                               values=("", item.kind, escape_unsafe(item.target), item.children_count or ""),
                               tags=("blocked",) if not item.allowed else ())
                update_row(iid)
            review_enabled(True)
            update_review_count()
            if review_tree.get_children():
                first = review_tree.get_children()[0]
                review_tree.selection_set(first)
                show_detail()
            phase_label.configure(text="Review items for deletion")
            allowed_count = sum(item.allowed for item in payload.items)
            blocked_count = len(payload.items) - allowed_count
            say("AI", f"Suggested {len(payload.items)} items: {allowed_count} selectable, "
                f"{blocked_count} blocked by safety checks. Click a blocked row for its reason.")
            update_activity_display(force=True)
        elif kind == "clarify":
            state["clarify"] = (payload, reply)
            phase_label.configure(text="Waiting for your clue")
            say("AI", payload.question + (f"\nEvidence: {payload.evidence}" if payload.evidence else ""))
            update_activity_display(force=True)
            answer = ask_for_clue(payload)
            state["clarify"] = None
            reply.put(answer)
            say("You", answer if answer else "Skipped this uncertain item")
            phase_label.configure(text="AI is reviewing your clue…" if answer else
                                  "Continuing without this uncertain item")
            note_progress("Local AI is reviewing your clue" if answer else
                          "Continuing without this uncertain item")
        elif kind == "done":
            state["busy"] = False
            state["model_wait"] = None
            state["activity"] = "Job finished. Review the results below."
            start_button.configure(state="normal")
            entry.configure(state="normal")
            review_enabled(False)
            phase_label.configure(text=f"Finished · {escape_unsafe(str(payload.get('status', 'unknown')))}")
            state["receipt"] = audit_receipt(payload)
            if state["receipt"]:
                receipt_button.configure(state="normal")
            for row in describe(payload):
                say("Result", row)
            refresh_paths(force=True)
            update_activity_display(force=True)
            if state["close_requested"]:
                root_win.destroy()
        elif kind == "error":
            state["busy"] = False
            state["model_wait"] = None
            state["activity"] = "Job stopped with an error. Review the details below."
            start_button.configure(state="normal")
            entry.configure(state="normal")
            review_enabled(False)
            phase_label.configure(text="Error")
            say("Error", str(payload))
            refresh_paths(force=True)
            update_activity_display(force=True)
            if state["close_requested"]:
                root_win.destroy()

    def poll() -> None:
        try:
            while True:
                kind, payload, reply = events.get_nowait()
                try:
                    handle(kind, payload, reply)
                except Exception:
                    if reply is not None and reply.empty():
                        reply.put(set() if kind == "review" else None if kind == "clarify" else False)
                    state["busy"] = False
                    state["model_wait"] = None
                    state["activity"] = "Display error. Check the saved error log."
                    start_button.configure(state="normal")
                    entry.configure(state="normal")
                    saved = log_error(root_dir, traceback.format_exc())
                    say("System", f"Display error. Details: {saved}")
        except queue.Empty:
            pass
        refresh_paths()
        if root_win.winfo_exists():
            update_activity_display()
            root_win.after(150, poll)

    def on_close() -> None:
        if state["busy"]:
            state["close_requested"] = True
            dialog = state["active_confirmation"]
            if dialog is not None and dialog.winfo_exists():
                dialog.destroy()  # waiting approval returns False
            dialog = state["active_clarification"]
            if dialog is not None and dialog.winfo_exists():
                dialog.destroy()  # unanswered clarification remains uncertain
            if state["review"] is not None:
                _request, reply = state["review"]
                state["review"] = None
                reply.put(set())
            if state["clarify"] is not None:
                _request, reply = state["clarify"]
                if state["active_clarification"] is None:
                    state["clarify"] = None
                    reply.put(None)
            phase_label.configure(text="Finishing the job safely before closing…")
            note_progress("Finishing the job safely before closing")
            return
        root_win.destroy()

    def on_tree_click(event) -> None:
        iid = review_tree.identify_row(event.y)
        if review_tree.identify_column(event.x) == "#1":
            toggle_row(iid)

    review_tree.bind("<Button-1>", on_tree_click)
    review_tree.bind("<Double-1>", lambda event: toggle_row(review_tree.focus())
                     if review_tree.identify_column(event.x) != "#1" else None)
    review_tree.bind("<space>", lambda _event: toggle_row(review_tree.focus()))
    review_tree.bind("<<TreeviewSelect>>", show_detail)
    entry.bind("<Return>", lambda _event: start())
    root_win.protocol("WM_DELETE_WINDOW", on_close)
    review_enabled(False)
    say("System", "Enter an app to remove. AI will inspect its installation and residual evidence.")
    entry.focus_set()
    root_win.after_idle(lambda: _set_windows_taskbar_icon(root_win, root_dir / "img" / "logo.ico"))
    root_win.after_idle(lambda: split.sash_place(0, 0, max(330, int(split.winfo_height() * 0.66))))
    root_win.after(150, poll)
    root_win.mainloop()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="uninstallerx")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("remove")
    r.add_argument("request")
    r.add_argument("--apply", action="store_true")
    a = sub.add_parser("audit")
    a.add_argument("job_id")
    a.add_argument("--expected-head", help="SHA-256 head from your separately saved audit receipt")
    a.add_argument("--root", type=Path, help="folder containing the job's .local audit and reports")
    sub.add_parser("ui")
    args = ap.parse_args(argv)
    if args.cmd == "remove":
        report = run_once(args.request, _console_approver, apply=args.apply,
                          progress=lambda t: print(t))
        print(json.dumps({k: report.get(k) for k in ("job_id", "status", "method", "notes", "report_path")},
                         indent=2, ensure_ascii=False))
        for line in describe(report):
            print(line)
    elif args.cmd == "audit":
        result = audit_check(args.job_id, args.root, expected_head=args.expected_head)
        print(json.dumps(result, indent=2))
        if not result["intact"]:
            raise SystemExit(1)
    else:
        ui()
