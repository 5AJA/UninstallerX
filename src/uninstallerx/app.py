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
import queue
import sys
import threading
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
        path = folder / f"error-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.log"
        path.write_text(text, encoding="utf-8")
        return path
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

    def _start(self) -> None:
        self.tried = True
        from .model import LlamaChooser
        from .runtime import Manifest, ManagedServer, RuntimeError_
        manifest_path = self.root / "docs" / "model-manifest.json"
        try:
            manifest = Manifest.load(manifest_path)
            release = json.loads(manifest_path.read_text(encoding="utf-8"))["runtime"]["release"]
        except (OSError, KeyError, ValueError) as exc:
            self.note = f"Local model not configured ({type(exc).__name__}); only exact app names are recognized."
            return
        model = self.root / ".local" / "models" / Path(manifest.model_file).stem / manifest.model_file
        exe = "llama-server.exe" if sys.platform == "win32" else "llama-server"
        server = ManagedServer(self.root / ".local" / "runtime" / f"llama-{release}-cpu" / exe, model, manifest)
        self.progress("Starting the local model (this can take a minute)...")
        try:
            (self.root / ".local").mkdir(parents=True, exist_ok=True)
            server.start(log=self.root / ".local" / "model-server.log")
        except (RuntimeError_, OSError) as exc:
            self.note = f"Local model unavailable ({exc}); only exact app names are recognized."
            return
        self.server = server
        self.chooser = LlamaChooser(server.url, api_key=server.api_key)

    def choose(self, request: str, options: list[dict]) -> str | None:
        if not self.tried:
            self._start()
        if self.chooser is None:
            return None
        self.progress("The local model is matching the name...")
        return self.chooser.choose(request, options)

    def close(self) -> None:
        if self.server is not None:
            self.server.stop()
            self.server = None


def _paths(root: Path) -> tuple[str, Path, Path]:
    job = f"job-{uuid.uuid4().hex[:12]}"
    return job, root / ".local" / "audit" / f"{job}.jsonl", root / ".local" / "reports" / f"{job}.json"


def run_once(request: str, approver, *, apply: bool, use_model: bool, root: Path | None = None,
             progress: Callable[[str], None] | None = None) -> dict:
    from .winhost import WindowsHost
    root = root or app_root()
    chooser = LazyChooser(root, progress) if use_model else None
    try:
        job, audit, report_path = _paths(root)
        decide = approver if apply else (lambda req: (approver(req), False)[1])
        report = Pipeline(chooser, limits=REAL_LIMITS).run(request, WindowsHost(root), decide, audit, job)
        report["applied"] = apply
        if chooser is not None and chooser.note:
            report["notes"].append(chooser.note)
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")   # ASCII: any name can be written
            report["report_path"] = str(report_path)
        except (OSError, ValueError) as exc:
            report["notes"].append(f"The report file could not be written: {exc}")
        return report
    finally:
        if chooser is not None:
            chooser.close()


def _console_approver(req: ApprovalRequest) -> bool:
    print("\n" + req.display)
    try:
        return input("Approve? [y/N] ").strip().casefold() in ("y", "yes")
    except EOFError:   # no terminal to ask on: not approved
        return False


def restore(job_id: str, root: Path | None = None) -> list[str]:
    from .winhost import WindowsHost
    return WindowsHost(root or app_root()).restore_job(job_id)


def restore_plan(job_id: str, root: Path | None = None) -> list[str]:
    """What a restore of this job would put back (shown to the person first). Raises OSError without a journal."""
    from .winhost import WindowsHost
    return WindowsHost(root or app_root()).restore_plan(job_id)


def plan_text(plan: list[str], limit: int = 12) -> str:
    shown = [escape_unsafe(p)[:200] for p in plan[:limit]]
    return "\n".join(shown + ([f"... and {len(plan) - limit} more"] if len(plan) > limit else []))


def audit_check(job_id: str, root: Path | None = None) -> dict:
    """Recompute a job's audit hash chain and compare its last hash with the one stored in the job's report.

    `intact` is true only when both hold. The chain alone cannot show that lines were cut off the end (a shorter
    log is still a valid chain); the hash kept in the report can."""
    from .audit import verify
    root = root or app_root()
    out: dict = {"job_id": job_id, "intact": False, "chain_ok": False, "matches_report": False}
    if not job_id.replace("-", "").replace("_", "").isalnum():
        return out | {"problem": "invalid job id"}
    try:
        out["chain_ok"], out["head"] = verify(root / ".local" / "audit" / f"{job_id}.jsonl")
        report = json.loads((root / ".local" / "reports" / f"{job_id}.json").read_text(encoding="utf-8"))
        out["matches_report"] = isinstance(report, dict) and report.get("audit_head") == out["head"]
    except (OSError, ValueError) as exc:
        out["problem"] = f"{type(exc).__name__}: {exc}"
    out["intact"] = bool(out["chain_ok"] and out["matches_report"])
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

    def restore_last() -> None:
        if not state["last_job"] or state["busy"]:
            return
        try:
            plan = restore_plan(state["last_job"], root_dir)
        except OSError:
            write("Nothing to restore for the last job.")
            return
        if not plan:
            write("Nothing to restore for the last job.")
            return
        # The person sees what will be put back before anything moves; the default answer is No.
        if not messagebox.askyesno("Put these items back?", plan_text(plan), icon="question", default="no"):
            write("Restore cancelled.")
            return
        try:
            failures = restore(state["last_job"], root_dir)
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
            plan = restore_plan(args.job_id)
        except OSError as exc:
            print(f"nothing to restore: {exc}")
            return
        print("This will be put back:\n" + plan_text(plan, limit=50))
        try:
            agreed = args.yes or input("Restore? [y/N] ").strip().casefold() in ("y", "yes")
        except EOFError:   # no terminal to ask on
            agreed = False
        if not agreed:
            print("cancelled (pass --yes to restore without being asked)")
            return
        failures = restore(args.job_id)
        print("restored" if not failures else "\n".join(failures))
    elif args.cmd == "audit":
        print(json.dumps(audit_check(args.job_id), indent=2))
    else:
        ui(args.apply)
