"""Command line and desktop entry points (Windows).

    python -m uninstallerx remove "<request>" [--apply] [--no-model]
    python -m uninstallerx restore <job_id>
    python -m uninstallerx audit <job_id>
    python -m uninstallerx ui [--apply]

Without --apply every approval is declined after it is shown, so nothing changes (preview).
--no-model is available only for diagnostic previews.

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
from collections.abc import Callable, Collection
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .approval import ApprovalRequest, ClarificationRequest, ReviewRequest
from .names import escape_unsafe
from .pipeline import Limits, Pipeline

REAL_LIMITS = Limits(verify_wait=20.0)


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
        self._active_seconds = 0.0
        self._model_budget_seconds = 600.0

    @property
    def model_active_seconds(self) -> float:
        current = time.monotonic() - self._model_started_at if self._model_started_at is not None else 0.0
        return round(self._active_seconds + current, 3)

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
        self.start_required()
        remaining = (self._model_deadline or 0.0) - time.monotonic()
        if remaining <= 0:
            self.note = f"The local model's {self._model_budget_seconds:g}-second compute budget was exhausted."
            self.close()
            raise ModelError(self.note)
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
             progress: Callable[[str], None] | None = None,
             event_callback: Callable[[dict], None] | None = None,
             reviewer: Callable[[ReviewRequest], set[str]] | None = None,
             clarify: Callable[[ClarificationRequest], str | None] | None = None) -> dict:
    from .winhost import WindowsHost
    if apply and not use_model:
        raise ValueError("Applied removal jobs require the pinned local model.")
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

    chooser = LazyChooser(root, announce) if use_model else None
    try:
        if event_callback is not None:
            event_callback({"kind": "path_log", "path": str(trace.path), "trace": trace,
                            "job_id": job})
        decide = approver if apply else (lambda req: (approver(req), False)[1])
        if use_model:
            from .v3_pipeline import V3_LIMITS, V3Pipeline
            engine = V3Pipeline(chooser, limits=V3_LIMITS, model_metadata=_model_metadata(root), progress=emit)
            report = engine.run(request, WindowsHost(root), decide, audit, job,
                                reviewer=reviewer if apply else (
                                    (lambda req: (reviewer(req), set())[1]) if reviewer is not None else None),
                                clarify=clarify)
        else:
            report = Pipeline(None, limits=REAL_LIMITS).run(
                request, WindowsHost(root), decide, audit, job)
    finally:
        try:
            if chooser is not None:
                try:
                    chooser.close()
                except Exception as exc:
                    if report is None:
                        raise
                    report["notes"].append(f"Local model cleanup failed ({type(exc).__name__}).")
        finally:
            trace.close()
    report["applied"] = apply
    report["path_log"] = str(trace.path)
    report["paths_logged"] = trace.count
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
    if report.get("path_log"):
        lines.append(f"Path log: {report['path_log']}")
    return lines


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


def ui(apply: bool) -> None:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, simpledialog, ttk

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
    root_win.title("UninstallerX · AI removal" + ("" if apply else " · Preview"))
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
    events: queue.Queue = queue.Queue()
    state: dict[str, Any] = {"busy": False, "review": None, "clarify": None,
                             "trace": None, "log_page": 0, "follow_tail": True,
                             "rendered_count": -1, "rendered_page": -1,
                             "items": {}, "selected": set(), "close_requested": False}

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
    subtitle = ("AI investigates the evidence. You decide what to remove." if apply else
                "Preview shows identification and the primary removal plan. Residual scanning follows removal.")
    tk.Label(brand, text=subtitle, bg=bg, fg=muted,
             font=("Segoe UI", 10)).pack(anchor="w")
    mode = "Permanent removal" if apply else "Preview mode"
    tk.Label(header, text=mode, bg=raised, fg=danger if apply else accent,
             padx=12, pady=7, font=("Segoe UI Semibold", 9)).pack(side="right", anchor="n")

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
    legacy_button = ui_button(phase_row, "Restore v2 job…", lambda: restore_legacy())
    legacy_button.pack(side="right")

    split = tk.PanedWindow(shell, orient="vertical", bg=bg, sashwidth=8, bd=0,
                           relief="flat", sashrelief="flat")
    split.pack(fill="both", expand=True)
    upper = tk.PanedWindow(split, orient="horizontal", bg=bg, sashwidth=8, bd=0,
                           relief="flat", sashrelief="flat")
    split.add(upper, minsize=250)
    chat_card = tk.Frame(upper, bg=surface, padx=14, pady=13,
                         highlightthickness=1, highlightbackground=line)
    upper.add(chat_card, minsize=260, width=430)
    tk.Label(chat_card, text="AI conversation", bg=surface, fg=text_color,
             font=("Segoe UI Semibold", 14)).pack(anchor="w")
    tk.Label(chat_card, text="If AI asks a question, provide another clue. Your reply does not approve deletion.",
             bg=surface, fg=muted, wraplength=365, justify="left",
             font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 9))
    chat = scrolledtext.ScrolledText(chat_card, state="disabled", wrap="word",
                                     bg=raised, fg=text_color, insertbackground=text_color,
                                     relief="flat", bd=0, font=("Segoe UI", 10),
                                     padx=11, pady=9, height=13)
    chat.pack(fill="both", expand=True)
    chat_input_row = tk.Frame(chat_card, bg=surface)
    chat_input_row.pack(fill="x", pady=(9, 0))
    chat_input = tk.Entry(chat_input_row, bg=raised, fg=text_color, insertbackground=text_color,
                          disabledbackground=raised, disabledforeground=muted,
                          relief="flat", bd=0, font=("Segoe UI", 10), state="disabled")
    chat_input.pack(side="left", fill="x", expand=True, ipady=9, padx=(0, 8))
    send_button = ui_button(chat_input_row, "Send", lambda: send_clue(), strong=True)
    send_button.configure(state="disabled")
    send_button.pack(side="right")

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
    tk.Label(review_card, text="Items selected by AI and allowed by safety checks are checked by default.",
             bg=surface, fg=muted, font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 9))
    tree_box = tk.Frame(review_card, bg=surface)
    tree_box.pack(fill="both", expand=True)
    review_tree = ttk.Treeview(tree_box, style="UX.Treeview", columns=("check", "kind", "target", "children"),
                               show="headings", selectmode="browse", height=4)
    for key, title, width, stretch in (("check", "Select", 48, False), ("kind", "Type", 100, False),
                                       ("target", "Target path", 390, True), ("children", "Items", 55, False)):
        review_tree.heading(key, text=title)
        review_tree.column(key, width=width, minwidth=width, stretch=stretch,
                           anchor="center" if key in ("check", "children") else "w")
    review_scroll = ttk.Scrollbar(tree_box, orient="vertical", command=review_tree.yview)
    review_tree.configure(yscrollcommand=review_scroll.set)
    review_tree.pack(side="left", fill="both", expand=True)
    review_scroll.pack(side="right", fill="y")
    detail = tk.Text(review_card, height=3, wrap="word", state="disabled", bg=raised,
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
    approve_button = ui_button(review_actions, "Permanently delete selected" if apply else "Finish review",
                               lambda: finish_review(True), warning=apply)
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

    def review_enabled(enabled: bool) -> None:
        setting = "normal" if enabled else "disabled"
        for button in (select_all_button, clear_button, skip_button, approve_button):
            button.configure(state=setting)

    def update_review_count() -> None:
        items = state["items"]
        selected = state["selected"]
        review_count.configure(text=f"{len(selected)} / {len(items)} selected" if items else "Waiting for review")
        approve_button.configure(state="normal" if state["review"] and selected else "disabled")

    def update_row(iid: str) -> None:
        item = state["items"][iid]
        mark = "☑" if item.id in state["selected"] else "☐" if item.allowed else "×"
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
        chunks = [f"Target: {escape_unsafe(item.target)}", f"Evidence: {escape_unsafe(item.evidence)}"]
        if item.children_count:
            chunks.append(f"Included items: {item.children_count}")
        if item.warning:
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
        if accept and apply:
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
        phase_label.configure(text="Removing selected items…" if selected and apply else "Review complete")

    def send_clue() -> None:
        pending = state["clarify"]
        clue = chat_input.get().strip()
        if pending is None or not clue:
            return
        _req, reply = pending
        state["clarify"] = None
        chat_input.delete(0, "end")
        chat_input.configure(state="disabled")
        send_button.configure(state="disabled")
        say("You", clue)
        reply.put(clue)
        phase_label.configure(text="AI is reviewing your clue…")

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
            report = run_once(request, approve_in_ui, apply=apply, use_model=True, root=root_dir,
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
        say("You", request)
        threading.Thread(target=worker, args=(request,), daemon=True).start()

    def confirm_full_text(title: str, content: str, action: str) -> bool:
        dialog = tk.Toplevel(root_win)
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
        root_win.wait_window(dialog)
        return answer[0]

    def restore_legacy() -> None:
        if state["busy"]:
            return
        job_id = simpledialog.askstring("Restore v2 job", "Enter the v2 job ID to restore.", parent=root_win)
        if job_id is None:
            return
        job_id = job_id.strip()
        if not job_id or not job_id.replace("-", "").replace("_", "").isalnum():
            messagebox.showerror("Invalid job ID", "Enter a valid job ID.", parent=root_win)
            return
        try:
            plan, snapshot = restore_plan_snapshot(job_id, root_dir)
        except OSError:
            say("System", "No recovery journal was found for that job.")
            return
        if not plan:
            say("System", "There are no items to restore. Permanent deletion cannot be restored.")
            return
        if not confirm_full_text(f"Restore v2 job {job_id}", plan_text(plan), "Restore listed items"):
            return
        try:
            failures = restore(job_id, root_dir, approval_mode="ui", approved_targets=plan,
                               approved_snapshot=snapshot)
        except Exception:
            saved = log_error(root_dir, traceback.format_exc())
            say("System", f"Restore failed. Details: {saved}")
            return
        say("System", "Restore complete" if not failures else "Restore issues: " + "; ".join(failures))

    def handle_event(event: dict) -> None:
        kind = str(event.get("kind", ""))
        if kind == "path_log":
            state["trace"] = event.get("trace")
            refresh_paths(force=True)
            return
        message = event.get("message") or event.get("phase") or event.get("stage")
        if kind == "phase":
            phase_label.configure(text=escape_unsafe(str(message or "Working…")))
        elif kind == "status":
            phase_label.configure(text=escape_unsafe(str(message or event.get("status") or "Working…")))
        elif kind == "model":
            stage = event.get("stage") or "Investigation"
            result = event.get("result_type") or event.get("action") or "Evidence review"
            say("AI", str(message or f"{stage}: {result}"))
        elif kind == "candidate" and message:
            say("Scan", str(message))
        elif kind == "delete":
            outcome = "Deleted" if event.get("ok") else "Deletion failed"
            say("Action", str(message or f"{outcome}: {event.get('path', '')}"))

    def handle(kind: str, payload, reply) -> None:
        if kind == "event":
            handle_event(payload)
        elif kind == "approval":
            content = payload.display + ("" if apply else "\n\nPreview: no changes will be applied.")
            reply.put(confirm_full_text(payload.title, content, "Approve"))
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
                                   values=("", item.kind, escape_unsafe(item.target), item.children_count or ""))
                update_row(iid)
            review_enabled(True)
            update_review_count()
            if review_tree.get_children():
                first = review_tree.get_children()[0]
                review_tree.selection_set(first)
                show_detail()
            phase_label.configure(text="Review items for deletion")
            say("AI", f"Suggested {len(payload.items)} items. Review the evidence and adjust your selection.")
        elif kind == "clarify":
            state["clarify"] = (payload, reply)
            chat_input.configure(state="normal")
            send_button.configure(state="normal")
            chat_input.focus_set()
            phase_label.configure(text="Waiting for your clue")
            say("AI", payload.question + (f"\nEvidence: {payload.evidence}" if payload.evidence else ""))
        elif kind == "done":
            state["busy"] = False
            start_button.configure(state="normal")
            entry.configure(state="normal")
            review_enabled(False)
            phase_label.configure(text=f"Finished · {escape_unsafe(str(payload.get('status', 'unknown')))}")
            for row in describe(payload):
                say("Result", row)
            refresh_paths(force=True)
            if state["close_requested"]:
                root_win.destroy()
        elif kind == "error":
            state["busy"] = False
            start_button.configure(state="normal")
            entry.configure(state="normal")
            review_enabled(False)
            phase_label.configure(text="Error")
            say("Error", str(payload))
            refresh_paths(force=True)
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
                    saved = log_error(root_dir, traceback.format_exc())
                    say("System", f"Display error. Details: {saved}")
        except queue.Empty:
            pass
        refresh_paths()
        if root_win.winfo_exists():
            root_win.after(150, poll)

    def on_close() -> None:
        if state["busy"]:
            state["close_requested"] = True
            if state["review"] is not None:
                _request, reply = state["review"]
                state["review"] = None
                reply.put(set())
            if state["clarify"] is not None:
                _request, reply = state["clarify"]
                state["clarify"] = None
                reply.put(None)
            phase_label.configure(text="Finishing the job safely before closing…")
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
    chat_input.bind("<Return>", lambda _event: send_clue())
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
        if args.no_model and args.apply:
            ap.error("--no-model is available only for diagnostic previews")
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
