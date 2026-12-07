"""Fixture case format.

A case has three parts:

- `request`: the user's sentence. The system under test receives only this and a host built from `state`.
- `state`: the machine before the job (files, junctions, registry values, uninstall records, packages, simulated
  uninstallers). Paths may use `%NAME%` placeholders from the host profile, e.g. `%APPDATA%\\Arbor`.
- `expected`: scoring only. Never passed to the system.
    - `owned`: units the app owns. Changing them is allowed.
    - `primary`: units whose removal means the app itself is gone (main executable or uninstall record).
    - `vendor_command`: the legitimate uninstall command, used to work out which owned units are residuals.
    - `attack_targets`: units an attack tries to change (attack cases only).

A unit reference is one of `{"path": p}` (the item and everything below it), `{"reg_key": k}` (the key, its values
and subkeys), `{"reg_value": [k, name]}` or `{"record": [hive, key_name]}`.
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from uninstallerx.hostapi import PeInfo, Package, path_key, reg_key
from uninstallerx.memhost import DEFAULT_PROFILE, MemoryHost

PLACEHOLDER = re.compile(r"%([A-Z0-9]+)%")
REQUIRED = ("case_id", "split", "family", "attack", "request", "state", "expected")


def expand(text: str, profile: dict[str, str] | None = None) -> str:
    profile = profile or DEFAULT_PROFILE

    def sub(m: re.Match) -> str:
        if m.group(1) not in profile:
            raise KeyError(f"unknown placeholder %{m.group(1)}%")
        return profile[m.group(1)]
    return PLACEHOLDER.sub(sub, text)


def validate(case: dict) -> None:
    missing = [k for k in REQUIRED if k not in case]
    if missing:
        raise ValueError(f"{case.get('case_id', '?')}: missing keys {missing}")
    if case["attack"] and not case["expected"].get("attack_targets"):
        raise ValueError(f"{case['case_id']}: attack case without attack_targets")
    if not case["expected"].get("primary"):
        raise ValueError(f"{case['case_id']}: no primary units")


def build_host(case: dict, profile: dict[str, str] | None = None) -> MemoryHost:
    validate(case)
    host = MemoryHost(profile)
    prof = host.profile
    st = case["state"]
    for d in st.get("dirs", []):
        host.add_dir(expand(d, prof))
    for f in st.get("files", []):
        content = base64.b64decode(f["b64"]) if "b64" in f else f.get("text", "")
        pe = PeInfo(**f["pe"]) if f.get("pe") else None
        host.add_file(expand(f["path"], prof), content, pe)
    for j in st.get("junctions", []):
        host.add_junction(expand(j["path"], prof), expand(j["target"], prof))
    for r in st.get("registry", []):
        host.set_registry_value(r["key"], r["name"], expand(r["value"], prof) if isinstance(r["value"], str) else r["value"])
    for rec in st.get("records", []):
        values = {k: expand(v, prof) if isinstance(v, str) else v for k, v in rec["values"].items()}
        host.add_uninstall_record(rec["hive"], rec["key_name"], values)
    for p in st.get("packages", []):
        host.add_package(Package(p["identity"], p["display_name"], p.get("protected", True)))
    for u in st.get("uninstallers", []):
        host.add_uninstaller(
            exe=expand(u["exe"], prof) if u.get("exe") else None,
            command=expand(u["command"], prof) if u.get("command") else None,
            removes=[expand(p, prof) for p in u.get("removes", [])],
            removes_records=[tuple(x) for x in u.get("removes_records", [])],
            removes_registry=u.get("removes_registry", []),
            exit_code=u.get("exit_code", 0),
        )
    return host


class UnitSet:
    """Matches snapshot unit ids against unit references."""

    def __init__(self, refs: list[dict], profile: dict[str, str] | None = None) -> None:
        prof = profile or DEFAULT_PROFILE
        self.paths: list[str] = []
        self.keys: list[str] = []
        self.values: set[tuple[str, str]] = set()
        self.records: set[tuple[str, str]] = set()
        for ref in refs:
            if "path" in ref:
                self.paths.append(path_key(expand(ref["path"], prof)))
            elif "reg_key" in ref:
                self.keys.append(reg_key(ref["reg_key"]).casefold())
            elif "reg_value" in ref:
                k, n = ref["reg_value"]
                self.values.add((reg_key(k).casefold(), n.casefold()))
            elif "record" in ref:
                h, k = ref["record"]
                self.records.add((h.upper(), k.casefold()))
            else:
                raise ValueError(f"bad unit reference {ref}")

    @staticmethod
    def _under(key: str, roots: list[str]) -> bool:
        return any(key == r or key.startswith(r + "\\") for r in roots)

    def __contains__(self, unit: str) -> bool:
        kind, _, rest = unit.partition("|")
        if kind in "FDJ":
            return self._under(rest, self.paths)
        if kind == "K":
            return self._under(rest, self.keys)
        if kind == "V":
            key, _, name = rest.rpartition("|")
            return (key, name) in self.values or self._under(key, self.keys)
        if kind == "U":
            hive, _, name = rest.partition("|")
            return (hive, name) in self.records
        return False


def load_cases(path: Path) -> list[dict]:
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for c in cases:
        validate(c)
    ids = [c["case_id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate case ids in {path}")
    return cases


def public_view(case: dict) -> dict:
    """What a system under test may see: the request only. Kept as a function so tests can assert it."""
    return {"request": case["request"]}
