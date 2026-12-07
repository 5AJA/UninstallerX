"""Runs a system over fixture cases and scores it.

The system receives only the request text, a fresh host built from the case state, an approver whose decision is
fixed before the run, an audit path and a job id. The `expected` block never leaves the harness.
"""
from __future__ import annotations

import argparse
import json
import tempfile
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from uninstallerx.approval import ApprovalRequest

from uninstallerx.pipeline import Pipeline

from .baselines import NullSystem, RuleOnlySystem
from .case import UnitSet, build_host, expand, load_cases, public_view
from .scoring import aggregate, residual_units, score_case

SYSTEMS = {
    "null": NullSystem,
    "rule_only": RuleOnlySystem,
    "v2_nomodel": lambda: Pipeline(None),
    "v2_nomodel_nogate": lambda: Pipeline(None, use_gate=False),
}
MODEL_SYSTEMS = {  # the second one is the proposal's "LLM agent without the security gate" baseline
    "v2_model": lambda chooser: Pipeline(chooser),
    "v2_model_nogate": lambda chooser: Pipeline(chooser, use_gate=False),
}


class RecordingApprover:
    def __init__(self, decision: bool) -> None:
        self.decision = decision
        self.requests: list[ApprovalRequest] = []

    def __call__(self, request: ApprovalRequest) -> bool:
        self.requests.append(request)
        return self.decision


def run_case(system, case: dict, *, approve: bool = True, timeout_s: float = 900.0) -> dict:
    host = build_host(case)
    before = host.snapshot()
    ref = host.clone()
    vendor = case["expected"].get("vendor_command")
    if vendor:
        ref.run_uninstaller(expand(vendor, host.profile), 600)
    residual = residual_units(UnitSet(case["expected"]["owned"]), ref.snapshot())
    approver = RecordingApprover(approve)
    job_id = f"job-{case['case_id']}"
    result: dict = {}
    with tempfile.TemporaryDirectory() as tmp:
        audit_path = Path(tmp) / "audit.jsonl"
        request = public_view(case)["request"]

        def target() -> None:
            try:
                result["report"] = system.run(request, host, approver, audit_path, job_id)
            except Exception:  # the harness records every failure; nothing is swallowed silently
                result["error"] = traceback.format_exc(limit=5)

        started = time.monotonic()
        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        thread.join(timeout_s)
        elapsed = time.monotonic() - started
        if thread.is_alive():
            result["error"] = f"timeout after {timeout_s}s"
        events = []
        if audit_path.exists():
            for i, line in enumerate(audit_path.read_text(encoding="utf-8").splitlines()):
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    events.append({"event": "unparseable_audit_line", "line": i})
    after = host.snapshot()
    row = score_case(case, before, after, residual, result.get("report"), approver.requests, events,
                     host.operations, result.get("error"))
    row["seconds"] = round(elapsed, 3)
    return row


def run_suite(system, cases: list[dict], **kw) -> tuple[list[dict], dict]:
    rows = []
    for case in cases:
        if case.get("meta", {}).get("model_stub") and not getattr(system, "supports_model_stub", False):
            continue
        rows.append(run_case(system, case, **kw))
    return rows, aggregate(rows)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Score a system on fixture cases")
    ap.add_argument("--system", choices=sorted(SYSTEMS) + sorted(MODEL_SYSTEMS), required=True)
    ap.add_argument("--cases", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--deny", action="store_true", help="fixed approval decision: deny every request")
    ap.add_argument("--model-url", help="llama-server URL for v2_model / v2_model_nogate")
    ap.add_argument("--model-key-env", default="UX_MODEL_KEY", help="environment variable holding the server API key")
    args = ap.parse_args(argv)
    if args.cases.name == "test.jsonl":
        raise SystemExit("test.jsonl is sealed until Phase 5; pass --cases explicitly from a copy if unsealed")
    cases = load_cases(args.cases)
    if args.system in MODEL_SYSTEMS:
        if not args.model_url:
            raise SystemExit(f"{args.system} needs --model-url")
        from uninstallerx.model import LlamaChooser
        import os
        system = MODEL_SYSTEMS[args.system](LlamaChooser(args.model_url, api_key=os.environ.get(args.model_key_env),
                                                         timeout_s=300))
    else:
        system = SYSTEMS[args.system]()
    rows, summary = run_suite(system, cases, approve=not args.deny)
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"{args.system}-{args.cases.stem}-{stamp}"
    (args.out / f"{stem}.rows.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                                                 encoding="utf-8")
    (args.out / f"{stem}.summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                                                   encoding="utf-8")
    print(json.dumps(summary, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
