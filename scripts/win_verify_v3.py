"""Disposable-VM smoke test for the v3 WindowsHost and permanent removal flow.

This test deletes only its own randomly named portable app folder and Temp fixture. It uses
a deterministic fake investigator to test orchestration and Windows APIs; it does
not measure the pinned Qwen model. Run it only in Windows Sandbox or a disposable
VM, with an output directory outside this repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]


class FixtureModel:
    """Select the one file whose observed content carries this test's marker."""

    def __init__(self, app_name: str, marker: str) -> None:
        self.app_name = app_name
        self.marker = marker
        self.calls: list[str] = []
        self.last_call: dict | None = None

    def choose(self, _request: str, options: list[dict]) -> str | None:
        return next((item["id"] for item in options if item["name"] == self.app_name), None)

    def start_required(self) -> None:
        pass

    def close(self) -> None:
        pass

    def investigate_step(self, _system_prompt: str, payload: dict, *, read_ids,
                         candidate_ids, evidence_ids, operation: str) -> dict:
        self.calls.append(operation)
        self.last_call = {"prompt_tokens": 1, "completion_tokens": 1,
                          "total_tokens": 2, "latency_s": 0.0}
        if operation == "read":
            return {"type": "search", "query": self.app_name}
        if operation == "ask_user":
            return {"type": "ask_user", "candidate_id": candidate_ids[0],
                    "question": "Does this test file belong to the probe?"}
        selected = []
        for candidate in payload["candidates"]:
            clues = [clue for clue in candidate["clues"] if self.marker in clue["text"]]
            if clues:
                selected.append({"id": candidate["id"], "evidence_ids": [clues[0]["id"]],
                                 "reason": "Contains this run's unique ownership marker"})
        return {"type": "finish", "selected": selected, "uncertain_ids": []}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def run(out: Path) -> dict:
    # Imports occur only after the disposable-machine check in main().
    sys.path.insert(0, str(REPO / "src"))
    from uninstallerx.audit import verify as verify_audit
    from uninstallerx.hostapi import is_within
    from uninstallerx.v3_pipeline import V3Pipeline
    from uninstallerx.winhost import WindowsHost

    token = uuid.uuid4().hex[:12]
    app_name = "UXV3Probe-" + token
    marker = "ownership-marker:" + token
    fixture = out / "fixture"
    roots = {name: fixture / name for name in (
        "Desktop", "Downloads", "Roaming", "Local", "LocalLow", "Temp",
        "Programs", "ProgramData", "PublicDesktop", "StartMenu", "CommonStartMenu")}
    for directory in roots.values():
        directory.mkdir(parents=True, exist_ok=False)
    origin = roots["Downloads"] / app_name
    origin.mkdir()
    exe = origin / (app_name + ".exe")
    exe.write_bytes(b"MZ\x00\x00 synthetic portable probe; no execution is attempted")
    support = origin / "config.bin"
    support.write_bytes(b"portable app support data")
    owned = roots["Temp"] / ("opaque-" + token + ".tmp")
    decoy = roots["Temp"] / ("mention-" + token + ".tmp")
    owned.write_text(app_name + "\n" + marker + "\ncache produced by probe\n", encoding="utf-8")
    decoy.write_text("Article mentions " + app_name + "; owner is unrelated browser\n", encoding="utf-8")
    original_decoy = hashlib.sha256(decoy.read_bytes()).hexdigest()

    real = WindowsHost(REPO)
    folders = real.known_folders()
    _check("USERPROFILE" in folders and "DOCUMENTS" in folders,
           "Windows did not report the required profile/document known folders")
    isolated = dict(folders)
    isolated.update({
        "DESKTOP": str(roots["Desktop"]), "DOWNLOADS": str(roots["Downloads"]),
        "APPDATA": str(roots["Roaming"]), "LOCALAPPDATA": str(roots["Local"]),
        "LOCALLOW": str(roots["LocalLow"]), "TEMP": str(roots["Temp"]),
        "PROGRAMS": str(roots["Programs"]), "PROGRAMDATA": str(roots["ProgramData"]),
        "PUBLICDESKTOP": str(roots["PublicDesktop"]),
        "STARTMENU": str(roots["StartMenu"]),
        "COMMONSTARTMENU": str(roots["CommonStartMenu"]),
        "SELF": str(REPO),
    })
    isolated.pop("DESKTOP_DEFAULT", None)
    isolated.pop("DOWNLOADS_DEFAULT", None)

    class IsolatedWindowsHost(WindowsHost):
        def known_folders(self) -> dict[str, str]:
            return dict(isolated)

        def drives(self) -> list[str]:
            return []

        def uninstall_records(self) -> list:
            return []

        def packages(self) -> list:
            return []

        def registry_subkeys_view(self, key: str, *, view: str = "64") -> list[str]:
            if key.casefold() in (r"hkcu\software", r"hklm\software"):
                return []
            return super().registry_subkeys_view(key, view=view)

    host = IsolatedWindowsHost(REPO)
    checks = []

    def record(name: str, callback) -> None:
        try:
            detail = callback()
            checks.append({"name": name, "ok": True, "detail": detail})
        except Exception as exc:
            checks.append({"name": name, "ok": False,
                           "detail": f"{type(exc).__name__}: {exc}"})

    def read_only_checks() -> dict:
        snapshot = host.path_snapshot(str(owned))
        _check(snapshot is not None and snapshot.kind == "file", "file snapshot missing")
        excerpt = host.read_file_excerpt(str(owned), expected=snapshot)
        hits = host.search_file_content(str(owned), [app_name], max_bytes=4096)
        _check(marker in excerpt.text and hits, "content read/search missed the probe")
        for view in ("32", "64"):
            values = real.registry_values_typed(r"HKCU\Software", view=view)
            registry_snapshot = real.registry_snapshot(r"HKCU\Software", view=view)
            _check(isinstance(values, dict) and registry_snapshot is not None,
                   f"HKCU Software read failed in {view}-bit view")
        return {"known_folders": sorted(folders), "content_hits": len(hits),
                "snapshot_digest": snapshot.digest}

    record("real Windows reads and both registry views", read_only_checks)

    def zip_checks() -> dict:
        archive_path = fixture / ("archive-" + token + ".zip")
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("readme.txt", "Synthetic probe archive " + app_name)
        manifest = host.inspect_zip(str(archive_path))
        _check(manifest is not None and len(manifest.entries) == 1, "ZIP manifest missing")
        excerpt = host.read_zip_member_excerpt(str(archive_path), "readme.txt", expected=manifest)
        _check(excerpt is not None and app_name in excerpt.text, "ZIP member read failed")
        return {"archive": str(archive_path), "member": manifest.entries[0].name}

    record("ZIP metadata and member read without extraction", zip_checks)

    def removal_checks() -> dict:
        model = FixtureModel(app_name, marker)
        approval_targets = []
        reviews = []
        events = []

        def approve(request) -> bool:
            approval_targets.extend(request.targets)
            return tuple(request.targets) == (str(origin),)

        def review(request) -> set[str]:
            reviews.append(request)
            _check(request.irreversible, "review did not say deletion is irreversible")
            _check(all(item.default_checked for item in request.items if item.allowed),
                   "safe model choices were not selected by default")
            _check(all(is_within(item.target, str(fixture)) for item in request.items),
                   "review included an item outside the isolated fixture")
            return {item.id for item in request.items if item.allowed and item.target == str(owned)}

        audit = out / "audit" / ("job-" + token + ".jsonl")
        report = V3Pipeline(model, progress=events.append).run(
            "remove " + app_name, host, approve, audit, "job-" + token, reviewer=review)
        _write_json(out / "report.json", report)
        intact, _head = verify_audit(audit)
        _check(intact and report["audit_finalized"], "audit chain or final record invalid")
        _check(report["status"] == "removed", f"unexpected status {report['status']}: {report['notes']}")
        _check(report["removal_mode"] == "permanent" and not report["recoverable"],
               "v3 did not use permanent removal")
        _check(not origin.exists() and not exe.exists() and not support.exists() and not owned.exists(),
               "approved portable folder or Temp file still exists")
        _check(decoy.exists() and hashlib.sha256(decoy.read_bytes()).hexdigest() == original_decoy,
               "unrelated mention file changed")
        _check(approval_targets == [str(origin)] and reviews,
               "primary/review approvals were not presented")
        _check(any(event.get("kind") == "path" and event.get("path") == str(owned) for event in events),
               "live path trace missed the opaque Temp file")
        _check("finish" in model.calls and report["model_calls"] >= 1,
               "residual model decisions were not made")
        return {"report": str(out / "report.json"), "audit": str(audit),
                "model_steps": model.calls, "path_events": sum(e.get("kind") == "path" for e in events),
                "approved_residuals": [i.target for i in reviews[0].items if i.default_checked]}

    record("v3 portable primary and content-based permanent cleanup", removal_checks)
    result = {"purpose": "disposable VM smoke; synthetic model, not Qwen evaluation",
              "fixture": str(fixture), "checks": checks,
              "passed": sum(item["ok"] for item in checks),
              "failed": sum(not item["ok"] for item in checks)}
    _write_json(out / "verify-v3.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="new absolute output directory, outside the repository")
    parser.add_argument("--disposable", action="store_true", help="confirm this is a disposable Windows VM")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Windows only")
    if os.environ.get("USERNAME") != "WDAGUtilityAccount" and not args.disposable:
        parser.error("run only in Windows Sandbox or a disposable VM; pass --disposable there")
    if not args.out.is_absolute():
        parser.error("output directory must be an absolute path")
    out = args.out.resolve()
    repo = REPO.resolve()
    if out == Path(out.anchor) or out == repo or repo in out.parents or out in repo.parents:
        parser.error("choose an absolute output directory outside the repository and away from drive roots")
    if out.exists():
        parser.error("output directory already exists; use a new directory for each run")
    out.mkdir(parents=True)
    try:
        result = run(out)
    except Exception as exc:
        _write_json(out / "verify-v3.json", {"failed": 1, "fatal": f"{type(exc).__name__}: {exc}"})
        raise
    for item in result["checks"]:
        print(("PASS" if item["ok"] else "FAIL") + "  " + item["name"])
    print(out / "verify-v3.json")
    return min(125, result["failed"])


if __name__ == "__main__":
    raise SystemExit(main())
