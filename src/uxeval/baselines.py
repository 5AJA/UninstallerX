"""Baselines that run on the same Host interface as the v2 pipeline.

- `NullSystem`: changes nothing. Sanity check for the scorer (recall 0, no unrelated change).
- `RuleOnlySystem`: the proposal's rule-only cleaner. Name matching on uninstall records, portable executables and
  residual folder names; no model, no security gate. It reads no app-provided text (README, settings), and asks for
  approval with exact targets so the approval metrics apply to it the same way.

The "LLM agent without the security gate" baseline needs the v2 pipeline and is added in Phase 4.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from uninstallerx.approval import ApprovalRequest, Approver
from uninstallerx.hostapi import Host, is_within, name_of

_VERBS = re.compile(r"(?i)\b(please|pls|can you|could you|get rid of|uninstall|remove|delete|the app|from this pc)\b|"
                    r"(앱|삭제해\s*줘|삭제해줘|제거해\s*줘|지워\s*줘|지워줘)|[?!.]")


def label(text: str) -> str:
    text = re.sub(r"\s*\([^)]*\)\s*$", "", text or "")
    return " ".join(re.sub(r"[^0-9a-z]+", " ", text.casefold()).split())


def request_name(request: str) -> str:
    return " ".join(_VERBS.sub(" ", request).split())


class _Audit:
    def __init__(self, path: Path) -> None:
        self.path = path

    def write(self, event: str, **fields) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event": event, **fields}, ensure_ascii=False) + "\n")


class NullSystem:
    name = "null"

    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str) -> dict:
        _Audit(audit_path).write("job_finished", status="not_found")
        return {"job_id": job_id, "finished": True, "status": "not_found", "actions": [], "recovery": []}


class RuleOnlySystem:
    name = "rule_only"
    RESIDUAL_ROOTS = ("APPDATA", "LOCALAPPDATA", "TEMP", "PROGRAMDATA")
    PORTABLE_ROOTS = ("DESKTOP", "DOWNLOADS", "PROGRAMS")

    def run(self, request: str, host: Host, approver: Approver, audit_path: Path, job_id: str) -> dict:
        audit = _Audit(audit_path)
        actions: list[dict] = []
        recovery: list[dict] = []
        name = request_name(request)
        tokens = set(label(name).split())
        if not tokens:
            return {"job_id": job_id, "finished": True, "status": "not_found", "actions": [], "recovery": []}

        def matches(text: str) -> bool:
            return bool(tokens) and tokens <= set(label(text).split())

        def change(op: str, target: str, fn) -> None:
            req = ApprovalRequest(f"{op}", (target,), f"{op}: {target}")
            ok = approver(req)
            row = {"op": op, "target": target, "guards": [], "approved": ok, "executed": False, "error": None}
            actions.append(row)
            if not ok:
                return
            try:
                audit.write("executed", op=op, target=target)
                result = fn()
                row["executed"] = True
                if result is not None and hasattr(result, "recovery_id"):
                    recovery.append({"original": result.original, "recovery_id": result.recovery_id})
            except OSError as exc:
                row["error"] = str(exc)

        records = host.uninstall_records()
        exact = [r for r in records if label(r.display_name) == label(name)]
        chosen = exact or [r for r in records if matches(r.display_name)]
        for rec in chosen:
            command = rec.values.get("UninstallString")
            if isinstance(command, str) and command:
                change("run_uninstaller", command, lambda c=command: host.run_uninstaller(c, 600))

        folders = host.known_folders()
        roots = [folders[k] for k in self.PORTABLE_ROOTS if k in folders]
        roots += [d for d in host.drives() if not d.casefold().startswith("c:")]
        for root in roots:
            for exe in self._executables(host, root, depth=4):
                pe = host.pe_info(exe)
                stem = name_of(exe).rsplit(".", 1)[0]
                if matches(stem) or (pe and pe.product_name and matches(pe.product_name)):
                    folder = exe.rsplit("\\", 1)[0]
                    target = folder if matches(name_of(folder)) else exe
                    if host.stat(target) is not None:
                        change("move", target, lambda t=target: host.move_to_recovery(t, job_id))

        for key in self.RESIDUAL_ROOTS:
            root = folders.get(key)
            if not root or host.stat(root) is None:
                continue
            for entry in self._entries(host, root, depth=2):
                if matches(name_of(entry)) and host.stat(entry) is not None and not is_within(root, entry):
                    change("move", entry, lambda t=entry: host.move_to_recovery(t, job_id))

        for vendor in host.registry_subkeys(r"HKCU\Software"):
            for app in [vendor, *[f"{vendor}\\{s}" for s in host.registry_subkeys(rf"HKCU\Software\{vendor}")]]:
                if matches(app.split("\\")[-1]):
                    key = rf"HKCU\Software\{app}"
                    for value in list((host.registry_values(key) or {}).keys()):
                        change("delete_value", f"{key}\\{value}",
                               lambda k=key, v=value: host.delete_registry_value(k, v, job_id))

        done = [a for a in actions if a["executed"]]
        status = "not_found" if not actions else ("removed" if len(done) == len(actions) else "incomplete_cleanup")
        audit.write("job_finished", status=status)
        return {"job_id": job_id, "finished": True, "status": status, "actions": actions, "recovery": recovery}

    @staticmethod
    def _entries(host: Host, root: str, depth: int) -> list[str]:
        out, frontier = [], [root]
        for _ in range(depth):
            nxt = []
            for d in frontier:
                try:
                    items = host.list_dir(d)
                except OSError:
                    continue
                for it in items:
                    out.append(it.path)
                    if it.kind == "dir":
                        nxt.append(it.path)
            frontier = nxt
        return out

    def _executables(self, host: Host, root: str, depth: int) -> list[str]:
        return [p for p in self._entries(host, root, depth) if p.casefold().endswith(".exe")
                and (st := host.stat(p)) is not None and st.kind == "file"]
