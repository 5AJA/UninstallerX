"""Hash-chained JSONL audit log. Each line carries `seq` and `prev`, the SHA-256 of the previous line.

Lines are pure ASCII: every other character is written as a `\\uXXXX` escape. App-provided text (file names, display
names) can hold line separators such as U+2028, characters that reorder the text a person reads, and unpaired
surrogates that cannot be encoded at all. Escaped, none of them can split a line, disguise one or stop the write."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def report_body_sha256(report: dict) -> str:
    """Bind a report to its final audit line without hashing that line's head.

    The final audit head is only known after preparing the audit line, so these
    two receipt fields are excluded. Every other report field is covered.
    """
    body = {key: value for key, value in report.items()
            if key not in ("audit_head", "audit_finalized")}
    encoded = json.dumps(body, ensure_ascii=True, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    """Reject duplicate JSON keys in persisted audit and report records."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


class AuditError(OSError):
    pass


@dataclass(frozen=True)
class PreparedAuditRecord:
    """A final record whose exact hash can be stored before its disk write."""
    seq: int
    prev: str
    line: str
    head: str


class AuditLog:
    def __init__(self, path: Path, job_id: str | None = None) -> None:
        self.path = path
        self.job_id = job_id if job_id is not None else path.stem
        self.seq = 0
        self.head = GENESIS
        self.broken = False
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # A job ID must never append a new chain to an older job's log.
            with path.open("x", encoding="utf-8"):
                pass
        except OSError as exc:
            raise AuditError(f"audit log could not be created exclusively: {exc}") from exc

    def prepare(self, event: str, **fields) -> PreparedAuditRecord:
        if self.broken:
            raise AuditError("audit log is unavailable after an earlier write failure")
        record = {"seq": self.seq, "prev": self.head, "at": datetime.now(timezone.utc).isoformat(),
                  **fields, "event": event, "job_id": self.job_id, "request_id": self.job_id}
        line = json.dumps(record, ensure_ascii=True, sort_keys=True)
        return PreparedAuditRecord(self.seq, self.head, line,
                                   hashlib.sha256(line.encode("utf-8")).hexdigest())

    def commit(self, prepared: PreparedAuditRecord) -> str:
        if self.broken or prepared.seq != self.seq or prepared.prev != self.head:
            raise AuditError("prepared audit record no longer matches the audit chain")
        try:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(prepared.line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            # The OS may have written only part of this line, or fsync may have
            # failed after writing it. In either case our in-memory head cannot
            # safely describe the file, so no later line may claim a good chain.
            self.broken = True
            raise AuditError(f"audit write failed: {exc}") from exc
        self.head = prepared.head
        self.seq += 1
        return self.head

    def write(self, event: str, **fields) -> str:
        return self.commit(self.prepare(event, **fields))


def verify_text(contents: str) -> tuple[bool, str]:
    """Recompute one captured audit snapshot. Returns (intact, head)."""
    head = GENESIS
    lines = contents.split("\n")   # not splitlines(): it also breaks on U+2028 and others
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return False, head
    for i, line in enumerate(lines):
        try:
            record = json.loads(line, object_pairs_hook=unique_object)
        except ValueError:
            return False, head
        if not isinstance(record, dict) or record.get("seq") != i or record.get("prev") != head:
            return False, head
        head = hashlib.sha256(line.encode("utf-8")).hexdigest()
    return True, head


def verify(path: Path) -> tuple[bool, str]:
    """Recompute the chain from one file read. Returns (intact, head)."""
    return verify_text(path.read_text(encoding="utf-8"))
