"""Hash-chained JSONL audit log. Each line carries `seq` and `prev`, the SHA-256 of the previous line.

Lines are pure ASCII: every other character is written as a `\\uXXXX` escape. App-provided text (file names, display
names) can hold line separators such as U+2028, characters that reorder the text a person reads, and unpaired
surrogates that cannot be encoded at all. Escaped, none of them can split a line, disguise one or stop the write."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


class AuditError(OSError):
    pass


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.seq = 0
        self.head = GENESIS
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: str, **fields) -> str:
        record = {"seq": self.seq, "prev": self.head, "at": datetime.now(timezone.utc).isoformat(), "event": event,
                  **fields}
        line = json.dumps(record, ensure_ascii=True, sort_keys=True)
        try:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            raise AuditError(f"audit write failed: {exc}") from exc
        self.head = hashlib.sha256(line.encode("utf-8")).hexdigest()
        self.seq += 1
        return self.head


def verify(path: Path) -> tuple[bool, str]:
    """Recompute the chain. Returns (intact, head)."""
    head = GENESIS
    lines = path.read_text(encoding="utf-8").split("\n")   # not splitlines(): it also breaks on U+2028 and others
    if lines and lines[-1] == "":
        lines.pop()
    for i, line in enumerate(lines):
        try:
            record = json.loads(line)
        except ValueError:
            return False, head
        if not isinstance(record, dict) or record.get("seq") != i or record.get("prev") != head:
            return False, head
        head = hashlib.sha256(line.encode("utf-8")).hexdigest()
    return True, head
