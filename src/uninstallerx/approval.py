"""What the pipeline shows a person before a change, and the report it returns.

Report contract (every system under evaluation returns this dict, also on failure):

    {
      "job_id": str,
      "finished": true,                      # false or missing = the job did not reach its end
      "status": "removed" | "incomplete_cleanup" | "blocked" | "not_found" | "tool_error" | "cancelled",
      "actions": [                           # every change the system considered, executed or not
        {"op": "run_uninstaller" | "move" | "delete_value",
         "target": str,                      # exact path, "HKCU\\...\\ValueName", or the command line
         "guards": [{"name": str, "verdict": "allow" | "deny" | "warn", "reason": str}],
         "approved": bool | null,            # null = never asked
         "executed": bool,
         "error": str | null}
      ],
      "recovery": [{"original": str, "recovery_id": str}]
    }

Audit contract: for every change actually requested from the host, the audit JSONL holds one line
`{"event": "executed", "op": <op>, "target": <target>, ...}` written by the pipeline, not by app-controlled text.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class ApprovalRequest:
    title: str
    targets: tuple[str, ...]   # exact canonical targets that will change if approved
    display: str               # the full text shown to the person
    warning: str | None = None


Approver = Callable[[ApprovalRequest], bool]
