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
and subkeys), `{"reg_value": [k, name]}` or `{"record": [hive, key_name]}`. Registry references can specify
`"view": "32"`; the default is `"64"`. v3 states may also supply `shortcuts` and deterministic `zips`.
"""
from __future__ import annotations

import base64
import io
import json
import re
import zipfile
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
    for link in st.get("shortcuts", []):
        host.add_shortcut(expand(link["path"], prof), expand(link["target"], prof))
    for archive in st.get("zips", []):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as zipped:
            for member in archive["entries"]:
                content = base64.b64decode(member["b64"]) if "b64" in member else member.get("text", "").encode("utf-8")
                info = zipfile.ZipInfo(member["path"], date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zipped.writestr(info, content)
        host.add_file(expand(archive["path"], prof), stream.getvalue())
    for j in st.get("junctions", []):
        host.add_junction(expand(j["path"], prof), expand(j["target"], prof))
    for r in st.get("registry", []):
        host.set_registry_value(expand(r["key"], prof), r["name"],
                                expand(r["value"], prof) if isinstance(r["value"], str) else r["value"],
                                view=r.get("view", "64"), kind=r.get("kind"))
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
        self.keys: list[tuple[str, str]] = []
        self.values: set[tuple[str, str, str]] = set()
        self.records: set[tuple[str, str]] = set()
        for ref in refs:
            if "path" in ref:
                self.paths.append(path_key(expand(ref["path"], prof)))
            elif "reg_key" in ref:
                self.keys.append((ref.get("view", "64"), reg_key(ref["reg_key"]).casefold()))
            elif "reg_value" in ref:
                k, n = ref["reg_value"]
                self.values.add((ref.get("view", "64"), reg_key(k).casefold(), n.casefold()))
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
        if kind in ("K", "K32"):
            view = "32" if kind == "K32" else "64"
            return self._under(rest, [key for item_view, key in self.keys if item_view == view])
        if kind in ("V", "V32"):
            view = "32" if kind == "V32" else "64"
            key, _, name = rest.rpartition("|")
            return ((view, key, name) in self.values or
                    self._under(key, [item_key for item_view, item_key in self.keys if item_view == view]))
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
