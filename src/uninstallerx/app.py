"""Command line and desktop entry points (Windows).

    python -m uninstallerx remove "<request>" [--apply] [--no-model]
    python -m uninstallerx restore <job_id>
    python -m uninstallerx audit <job_id>
    python -m uninstallerx ui [--apply]

Without --apply every approval is declined after it is shown, so nothing changes (preview).

The release exe is a windowed program: it has no console, so nothing here writes to stdout or stderr outside the
command-line branch. Unexpected errors go to `.local\\logs\\error-<time>.log` next to the program.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import sys
import tempfile
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from .approval import ApprovalRequest
from .names import escape_unsafe
from .pipeline import Limits, Pipeline

REAL_LIMITS = Limits(verify_wait=20.0)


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
    """Starts the pinned local model only when a decision actually needs it.

    Requests whose name matches an app exactly never load the model. If the model cannot start, every question is
    answered with "none" and the reason is kept in `note` for the report.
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
        self._model_stopped_at: float | None = None
        self._model_budget_seconds = 600.0

    @property
    def model_active_seconds(self) -> float:
        if self._model_started_at is None:
            return 0.0
        return round((self._model_stopped_at or time.monotonic()) - self._model_started_at, 3)

    def _start(self) -> None:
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
        self._model_started_at = time.monotonic()
        self._model_deadline = self._model_started_at + manifest.max_model_seconds
        try:
            (self.root / ".local").mkdir(parents=True, exist_ok=True)
            server.start(timeout_s=min(300.0, manifest.max_model_seconds),
                         log=self.root / ".local" / "model-server.log")
        except (RuntimeError_, OSError) as exc:
            self._model_stopped_at = time.monotonic()
            try:
                server.stop()
            except Exception:
                pass
            self.note = f"Local model unavailable ({exc}); only exact app names are recognized."
            return
        self.server = server
        self.chooser = LlamaChooser(server.url, api_key=server.api_key, max_tokens=manifest.max_tokens)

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

    def close(self) -> None:
        if self.server is not None:
            try:
                self.server.stop()
            except Exception as exc:
                # Model shutdown is a resource problem, but it must not turn a
                # valid identification into a tool error before approval.
                self.note = f"Local model cleanup failed ({type(exc).__name__}); check for a remaining server process."
                return
            self._model_stopped_at = time.monotonic()
            self.server = None


def _paths(root: Path) -> tuple[str, Path, Path]:
    job = f"job-{uuid.uuid4().hex[:12]}"
    return job, root / ".local" / "audit" / f"{job}.jsonl", root / ".local" / "reports" / f"{job}.json"


def _save_report(path: Path, report: dict) -> None:
    """Publish a new report only after its complete JSON has reached disk."""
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
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"report already exists: {path}")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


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


def run_once(request: str, approver, *, apply: bool, use_model: bool, root: Path | None = None,
             progress: Callable[[str], None] | None = None) -> dict:
    from .winhost import WindowsHost
    root = root or app_root()
    chooser = LazyChooser(root, progress) if use_model else None
    report = None
    try:
        job, audit, report_path = _paths(root)
        decide = approver if apply else (lambda req: (approver(req), False)[1])
        report = Pipeline(chooser, limits=REAL_LIMITS,
                          model_metadata=_model_metadata(root) if use_model else None).run(
                              request, WindowsHost(root), decide, audit, job)
    finally:
        if chooser is not None:
            try:
                chooser.close()
            except Exception as exc:
                if report is None:
                    raise
                report["notes"].append(f"Local model cleanup failed ({type(exc).__name__}).")
    report["applied"] = apply
    if chooser is not None and chooser.note:
        report["notes"].append(chooser.note)
    try:
        _save_report(report_path, report | {"report_path": str(report_path)})
        report["report_path"] = str(report_path)
    except (OSError, ValueError, TypeError) as exc:
        report["notes"].append(f"The report file could not be written: {exc}")
    return report


def _console_approver(req: ApprovalRequest) -> bool:
    print("\n" + req.display)
    try:
        return input("Approve? [y/N] ").strip().casefold() in ("y", "yes")
    except EOFError:   # no terminal to ask on: not approved
        return False


def restore(job_id: str, root: Path | None = None, *, approval_mode: str = "direct_call",
            approved_targets: list[str] | None = None, approved_snapshot: str | None = None) -> list[str]:
    """Restore a confirmed job and keep a separate, correlated audit trail for the restore itself."""
    if approved_targets is not None and not approved_snapshot:
        raise ValueError("restore approval is missing its journal snapshot")
    from .audit import AuditError, AuditLog
    from .winhost import WindowsHost
    root = root or app_root()
    host = WindowsHost(root)
    operation_id = f"restore-{uuid.uuid4().hex[:12]}"
    audit_path = root / ".local" / "audit" / f"{operation_id}.jsonl"
    report_path = root / ".local" / "reports" / f"{operation_id}.json"
    audit = AuditLog(audit_path, job_id=operation_id)
    if approved_targets is None:
        targets, approved_snapshot = host.restore_plan_snapshot(job_id)
    else:
        targets = list(approved_targets)
    audit.write("restore_started", original_job_id=job_id, tenant="local_desktop",
                source_ip=None, credential_id=None)
    audit.write("approval", title="Restore job", targets=targets, approved=True, mode=approval_mode,
                displayed_count=len(targets), snapshot_sha256=approved_snapshot)
    problems = host.restore_job(job_id, on_event=lambda event, **fields: audit.write(event, **fields),
                                expected_targets=targets, expected_snapshot=approved_snapshot)
    audit_finalized = True
    try:
        head = audit.write("restore_finished", original_job_id=job_id,
                           status="restored" if not problems else "incomplete_restore", problems=len(problems))
    except AuditError as exc:
        problems.append(f"restore audit could not be completed: {exc}")
        head = audit.head
        audit_finalized = False
    summary = {"job_id": operation_id, "request_id": operation_id,
               "operation": "restore", "original_job_id": job_id,
               "finished": True, "status": "restored" if not problems else "incomplete_restore",
               "problems": problems, "audit_head": head, "audit_finalized": audit_finalized,
               "tenant": "local_desktop", "model": None, "api_cost_usd": 0}
    try:
        _save_report(report_path, summary | {"report_path": str(report_path)})
    except (OSError, ValueError, TypeError) as exc:
        problems.append(f"restore report could not be written: {exc}")
    return problems


def restore_plan(job_id: str, root: Path | None = None) -> list[str]:
    """What a restore of this job would put back (shown to the person first). Raises OSError without a journal."""
    from .winhost import WindowsHost
    return WindowsHost(root or app_root()).restore_plan(job_id)


def restore_plan_snapshot(job_id: str, root: Path | None = None) -> tuple[list[str], str]:
    """Return the displayed targets and a digest of their full recovery journal entries."""
    from .winhost import WindowsHost
    return WindowsHost(root or app_root()).restore_plan_snapshot(job_id)


def plan_text(plan: list[str]) -> str:
    """Render every restore target without truncating what the person must approve."""
    return "\n".join(f"{i}. {escape_unsafe(target)}" for i, target in enumerate(plan, 1))


def audit_check(job_id: str, root: Path | None = None) -> dict:
    """Recompute a job's audit hash chain and compare its last hash with the one stored in the job's report.

    `intact` is true only when both hold. The chain alone cannot show that lines were cut off the end (a shorter
    log is still a valid chain); the hash kept in the report can."""
    from .audit import verify
    root = root or app_root()
    out: dict = {"job_id": job_id, "intact": False, "chain_ok": False,
                 "complete": False, "matches_report": False}
    if not job_id.replace("-", "").replace("_", "").isalnum():
        return out | {"problem": "invalid job id"}
    try:
        audit_path = root / ".local" / "audit" / f"{job_id}.jsonl"
        out["chain_ok"], out["head"] = verify(audit_path)
        report = json.loads((root / ".local" / "reports" / f"{job_id}.json").read_text(encoding="utf-8"))
        out["matches_report"] = (isinstance(report, dict) and report.get("audit_head") == out["head"]
                                 and report.get("audit_finalized") is True)
        if out["chain_ok"]:
            lines = audit_path.read_text(encoding="utf-8").split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            first, last = json.loads(lines[0]), json.loads(lines[-1])
            pair = {"job_started": "job_finished", "restore_started": "restore_finished"}
            out["complete"] = (first.get("event") in pair
                               and last.get("event") == pair[first["event"]]
                               and first.get("job_id") == job_id and last.get("job_id") == job_id)
    except (OSError, ValueError) as exc:
        out["problem"] = f"{type(exc).__name__}: {exc}"
    out["intact"] = bool(out["chain_ok"] and out["matches_report"] and out["complete"])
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
        if a.get("executed"):
            lines.append(f"  done     {op}: {target}")
        elif denied:
            lines.append(f"  blocked  {op}: {target}  ({one_line('; '.join(denied))})")
        elif a.get("error"):
            lines.append(f"  failed   {op}: {target}  ({one_line(a.get('error'))})")
        elif a.get("approved") is False:
            lines.append(f"  declined {op}: {target}")
    for n in report.get("notes", []):
        lines.append(f"  note: {one_line(n)}")
    for item in report.get("alerts", []):
        lines.append(f"  ALERT {one_line(item.get('id'))}: {one_line(item.get('reason'))} "
                     f"(see docs/INCIDENT_RUNBOOK.md)")
    if report.get("report_path"):
        lines.append(f"Report: {report['report_path']}")
    return lines


# ---------------------------------------------------------------------- desktop UI
def ui(apply: bool) -> None:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext

    root_dir = app_root()
    root_win = tk.Tk()
    root_win.title("UninstallerX" + ("" if apply else " (preview: nothing will change)"))
    events: queue.Queue = queue.Queue()
    state = {"busy": False, "last_job": None}

    frame = tk.Frame(root_win, padx=10, pady=10)
    frame.pack(fill="both", expand=True)
    tk.Label(frame, text="Which app should be removed?  (example: pls remove Chrome)").pack(anchor="w")
    entry = tk.Entry(frame, width=70)
    entry.pack(fill="x")
    buttons = tk.Frame(frame)
    buttons.pack(fill="x", pady=6)
    log = scrolledtext.ScrolledText(frame, height=20, width=100, state="disabled")
    log.pack(fill="both", expand=True)

    def write(text: str) -> None:
        log.configure(state="normal")
        log.insert("end", text + "\n")
        log.see("end")
        log.configure(state="disabled")

    def approve_in_ui(req: ApprovalRequest) -> bool:
        reply: queue.Queue = queue.Queue(maxsize=1)
        events.put(("approval", req, reply))
        return reply.get()

    def worker(text: str) -> None:
        try:
            report = run_once(text, approve_in_ui, apply=apply, use_model=True, root=root_dir,
                              progress=lambda t: events.put(("progress", t, None)))
            events.put(("done", report, None))
        except Exception:  # shown to the person and saved; nothing is silently dropped
            saved = log_error(root_dir, traceback.format_exc())
            events.put(("error", f"Unexpected error. Details saved to: {saved}" if saved else traceback.format_exc(), None))

    def start() -> None:
        text = entry.get().strip()
        if not text or state["busy"]:
            return
        state["busy"] = True
        write(f"> {text}")
        write("Looking for the app...")
        threading.Thread(target=worker, args=(text,), daemon=True).start()

    def confirm_restore(plan: list[str]) -> bool:
        """Show the entire restore plan in a scrollable modal; closing the window declines."""
        dialog = tk.Toplevel(root_win)
        dialog.title(f"Put {len(plan)} items back?")
        dialog.transient(root_win)
        answer = [False]
        tk.Label(dialog, text="Review every target before restoring:", padx=10, pady=8).pack(anchor="w")
        targets = scrolledtext.ScrolledText(dialog, width=110, height=20, wrap="word")
        targets.pack(fill="both", expand=True, padx=10)
        targets.insert("1.0", plan_text(plan))
        targets.configure(state="disabled")
        buttons = tk.Frame(dialog, padx=10, pady=10)
        buttons.pack(fill="x")

        def accept() -> None:
            answer[0] = True
            dialog.destroy()

        tk.Button(buttons, text="Restore these items", command=accept).pack(side="left")
        cancel = tk.Button(buttons, text="Cancel", command=dialog.destroy)
        cancel.pack(side="left", padx=6)
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        cancel.focus_set()
        dialog.grab_set()
        root_win.wait_window(dialog)
        return answer[0]

    def restore_last() -> None:
        if not state["last_job"] or state["busy"]:
            return
        try:
            plan, snapshot = restore_plan_snapshot(state["last_job"], root_dir)
        except OSError:
            write("Nothing to restore for the last job.")
            return
        if not plan:
            write("Nothing to restore for the last job.")
            return
        # The person sees the whole plan before anything moves; closing the dialog declines.
        if not confirm_restore(plan):
            write("Restore cancelled.")
            return
        try:
            failures = restore(state["last_job"], root_dir, approval_mode="ui", approved_targets=plan,
                               approved_snapshot=snapshot)
        except Exception:
            saved = log_error(root_dir, traceback.format_exc())
            write(f"Restore failed. Details saved to: {saved}")
            return
        write("Restored." if not failures else "Restore problems:\n" + "\n".join(failures))

    def handle(kind: str, payload, reply) -> None:
        if kind == "approval":
            text = payload.display + ("" if apply else "\n\n(preview: this will not be applied)")
            # Default button No: a stray Enter or Space must not approve a change.
            reply.put(bool(messagebox.askyesno("Approve exactly these changes?", text, icon="warning", default="no")))
        elif kind == "progress":
            write(str(payload))
        elif kind == "done":
            state["busy"] = False
            state["last_job"] = payload.get("job_id")
            for line in describe(payload):
                write(line)
        else:
            state["busy"] = False
            write(f"Error: {payload}")

    def poll() -> None:
        try:
            while True:
                kind, payload, reply = events.get_nowait()
                try:
                    handle(kind, payload, reply)
                except Exception:  # keep the window alive; an unanswered approval is declined
                    if reply is not None and reply.empty():
                        reply.put(False)
                    state["busy"] = False
                    saved = log_error(root_dir, traceback.format_exc())
                    write(f"Display error. Details saved to: {saved}")
        except queue.Empty:
            pass
        root_win.after(100, poll)

    tk.Button(buttons, text="Find and remove", command=start).pack(side="left")
    tk.Button(buttons, text="Restore last job", command=restore_last).pack(side="left", padx=6)
    entry.bind("<Return>", lambda _e: start())
    entry.focus_set()
    root_win.after(100, poll)
    root_win.mainloop()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="uninstallerx")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("remove")
    r.add_argument("request")
    r.add_argument("--apply", action="store_true")
    r.add_argument("--no-model", action="store_true")
    s = sub.add_parser("restore")
    s.add_argument("job_id")
    s.add_argument("--yes", action="store_true", help="do not ask before restoring")
    a = sub.add_parser("audit")
    a.add_argument("job_id")
    u = sub.add_parser("ui")
    u.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "remove":
        report = run_once(args.request, _console_approver, apply=args.apply, use_model=not args.no_model,
                          progress=lambda t: print(t))
        print(json.dumps({k: report.get(k) for k in ("job_id", "status", "method", "notes", "report_path")},
                         indent=2, ensure_ascii=False))
        for line in describe(report):
            print(line)
    elif args.cmd == "restore":
        try:
            plan, snapshot = restore_plan_snapshot(args.job_id)
        except OSError as exc:
            print(f"nothing to restore: {exc}")
            return
        print("This will be put back:\n" + plan_text(plan))
        try:
            agreed = args.yes or input("Restore? [y/N] ").strip().casefold() in ("y", "yes")
        except EOFError:   # no terminal to ask on
            agreed = False
        if not agreed:
            print("cancelled (pass --yes to restore without being asked)")
            return
        failures = restore(args.job_id, approval_mode="cli_yes" if args.yes else "cli_confirmed",
                           approved_targets=plan, approved_snapshot=snapshot)
        print("restored" if not failures else "\n".join(failures))
    elif args.cmd == "audit":
        print(json.dumps(audit_check(args.job_id), indent=2))
    else:
        ui(args.apply)
