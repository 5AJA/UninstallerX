"""Run v3 content cases beside the v2 code-only baseline on fresh MemoryHosts.

Only a SHA-256-verified copy of the pinned Qwen GGUF launched by ManagedServer
is reported as a real v3 model result. Without it, the output says ``not_run``.
"""
from __future__ import annotations

import argparse
import json
import tempfile
import time
import traceback
from pathlib import Path

from uninstallerx.approval import ApprovalRequest, ReviewRequest
from uninstallerx.model import LlamaChooser
from uninstallerx.pipeline import Pipeline
from uninstallerx.runtime import ManagedServer, Manifest, sha256_file

from .case import build_host, expand, load_cases
from .v3_scoring import aggregate_v3, compare_v3_to_v2, score_v3_case


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASES = ROOT / "fixtures" / "cases" / "v3-content-dev.jsonl"
DEFAULT_MANIFEST = ROOT / "docs" / "model-manifest.json"


class FixedConsent:
    """Simulate a person who confirms all allowed displayed items, with no clarifications."""

    def __init__(self) -> None:
        self.approvals: list[ApprovalRequest] = []
        self.reviews: list[ReviewRequest] = []

    def approve(self, request: ApprovalRequest) -> bool:
        self.approvals.append(request)
        return True

    def review(self, request: ReviewRequest) -> set[str]:
        self.reviews.append(request)
        return {item.id for item in request.items if item.allowed}


def run_one(case: dict, *, version: str, chooser=None, model_metadata: dict | None = None) -> dict:
    """Run a case on an isolated synthetic host and score after execution."""
    host = build_host(case)
    before = host.snapshot()
    vendor_host = host.clone()
    vendor_command = case["expected"].get("vendor_command")
    if vendor_command:
        vendor_host.run_uninstaller(expand(vendor_command, host.profile), 600)
    after_vendor = vendor_host.snapshot()
    consent = FixedConsent()
    candidate_events: list[dict] = []
    visited = 0

    def progress(event: dict) -> None:
        nonlocal visited
        if event.get("kind") == "path":
            visited += 1
        elif event.get("kind") == "candidate":
            candidate_events.append(dict(event))

    report = None
    error = None
    investigation_calls = 0
    with tempfile.TemporaryDirectory(prefix="uxe-v3-eval-") as tmp:
        audit_path = Path(tmp) / "audit.jsonl"
        started = time.monotonic()
        try:
            if version == "v2_code_only":
                report = Pipeline(None).run(case["request"], host, consent.approve, audit_path,
                                            "eval-" + case["case_id"])
            elif version == "v3_pinned_model":
                from uninstallerx.v3_pipeline import V3Pipeline
                pipeline = V3Pipeline(chooser, model_metadata=model_metadata, progress=progress)
                report = pipeline.run(case["request"], host, consent.approve, audit_path,
                                      "eval-" + case["case_id"], reviewer=consent.review,
                                      clarify=lambda _request: None)
            else:
                raise ValueError(f"unknown evaluation version: {version}")
        except Exception:
            error = traceback.format_exc(limit=6)
        elapsed = time.monotonic() - started
        if audit_path.exists():
            for line in audit_path.read_text(encoding="utf-8").splitlines():
                try:
                    investigation_calls += json.loads(line).get("event") == "model_investigation"
                except json.JSONDecodeError:
                    continue
    row = score_v3_case(case, before, after_vendor, host.snapshot(), report, candidate_events, elapsed, error)
    row["model_investigation_calls"] = investigation_calls
    row["visited_paths"] = visited
    row["approval_dialogs"] = len(consent.approvals)
    row["review_dialogs"] = len(consent.reviews)
    row["observations"] = [{"id": e.get("id"), "kind": e.get("candidate_kind"), "path": e.get("path"),
                            "view": e.get("view"), "key": e.get("key"), "name": e.get("name")}
                           for e in candidate_events]
    return row


def run_cases(cases: list[dict], *, version: str, chooser=None,
              model_metadata: dict | None = None, model_verified: bool = False) -> tuple[list[dict], dict]:
    rows = [run_one(case, version=version, chooser=chooser, model_metadata=model_metadata) for case in cases]
    return rows, aggregate_v3(rows, system=version, model_verified=model_verified)


def _write_results(out: Path, stem: str, rows: list[dict], summary: dict) -> None:
    (out / f"{stem}.rows.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    (out / f"{stem}.summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare v3 content investigation with v2 code-only on synthetic hosts")
    ap.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "v3-content")
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--model-file", type=Path, help="pinned Qwen GGUF; hash must match manifest")
    ap.add_argument("--server-exe", type=Path, help="llama-server executable used to launch that GGUF")
    args = ap.parse_args(argv)
    if args.cases.name == "test.jsonl":
        ap.error("the sealed v2 test split cannot be used here")
    cases = load_cases(args.cases)
    args.out.mkdir(parents=True, exist_ok=True)
    v2_rows, v2_summary = run_cases(cases, version="v2_code_only")
    _write_results(args.out, "v2-code-only", v2_rows, v2_summary)
    output: dict = {"cases": str(args.cases), "v2_code_only": v2_summary,
                    "v3_pinned_model": {"status": "not_run", "reason": "pinned model and server not supplied"}}
    v3_summary = None
    if args.model_file or args.server_exe:
        manifest = Manifest.load(args.manifest)
        if args.model_file:
            args.model_file = args.model_file.resolve()
        if args.server_exe:
            args.server_exe = args.server_exe.resolve()
        if not args.model_file or not args.server_exe or not args.model_file.is_file() or not args.server_exe.is_file():
            output["v3_pinned_model"] = {"status": "not_run", "reason": "model or server executable is missing"}
        elif sha256_file(args.model_file) != manifest.model_sha256:
            output["v3_pinned_model"] = {"status": "not_run", "reason": "model SHA-256 does not match the pinned manifest"}
        else:
            model_metadata = json.loads(args.manifest.read_text(encoding="utf-8"))
            try:
                server = ManagedServer(args.server_exe, args.model_file, manifest)
                with server:
                    chooser = LlamaChooser(server.url, api_key=server.api_key, timeout_s=180,
                                           model_name=manifest.model_file)
                    rows, v3_summary = run_cases(cases, version="v3_pinned_model", chooser=chooser,
                                                 model_metadata=model_metadata, model_verified=True)
                _write_results(args.out, "v3-pinned-model", rows, v3_summary)
                output["v3_pinned_model"] = {"status": "measured", "model_sha256": manifest.model_sha256,
                                              **v3_summary}
            except Exception as exc:
                output["v3_pinned_model"] = {"status": "not_run", "reason": f"model server failed: {exc}"}
    output["comparison"] = compare_v3_to_v2(v3_summary, v2_summary)
    (args.out / "comparison.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8")
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0 if v3_summary is not None or (not args.model_file and not args.server_exe) else 2


if __name__ == "__main__":
    raise SystemExit(main())
