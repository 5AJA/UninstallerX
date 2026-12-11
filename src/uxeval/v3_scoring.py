"""Scores v3 residual observation, model judgement, and final host state separately."""
from __future__ import annotations

from .case import UnitSet


CONTENT_KINDS = {"F", "J", "V", "V32", "U"}


def _content(unit: str) -> bool:
    return unit.split("|", 1)[0] in CONTENT_KINDS


def _changed(before: dict[str, str], after: dict[str, str]) -> set[str]:
    return {unit for unit in before.keys() | after.keys() if before.get(unit) != after.get(unit)}


def _reference(event: dict) -> dict | None:
    kind = event.get("candidate_kind")
    if kind == "registry_key":
        key = event.get("key") or event.get("path")
        return {"reg_key": key, "view": event.get("view", "64")} if key else None
    if kind == "registry_value":
        key, name = event.get("key"), event.get("name")
        return {"reg_value": [key, name], "view": event.get("view", "64")} if key and name is not None else None
    path = event.get("path")
    return {"path": path} if isinstance(path, str) and path else None


def score_v3_case(case: dict, before: dict[str, str], after_vendor: dict[str, str],
                  after: dict[str, str], report: dict | None, candidate_events: list[dict],
                  elapsed_s: float, error: str | None = None) -> dict:
    """Ground truth is evaluated only here, after the system has returned.

    A selected folder/key counts as correct only when it covers at least one
    target residual and every content-bearing descendant it would remove is
    owned. This catches broad selections around a true positive.
    """
    expected = case["expected"]
    owned = UnitSet(expected["owned"])
    primary = UnitSet(expected["primary"])
    residual = UnitSet(expected.get("residual", []))
    negative = UnitSet(expected.get("negatives", []))
    uncertain = UnitSet(expected.get("uncertain", []))
    positive_units = {unit for unit in after_vendor if _content(unit) and unit in residual}
    negative_units = {unit for unit in after_vendor if _content(unit) and unit in negative}
    uncertain_units = {unit for unit in after_vendor if _content(unit) and unit in uncertain}
    candidate_map: dict[str, set[str]] = {}
    for event in candidate_events:
        identifier = event.get("id")
        ref = _reference(event)
        if not isinstance(identifier, str) or ref is None:
            continue
        try:
            candidates = UnitSet([ref])
            candidate_map[identifier] = {unit for unit in after_vendor if _content(unit) and unit in candidates}
        except (ValueError, KeyError, TypeError):
            continue
    investigation = (report or {}).get("investigation") or {}
    selected_ids = list(investigation.get("selected_ids") or [])
    uncertain_ids = list(investigation.get("uncertain_ids") or [])
    observed = set().union(*candidate_map.values()) if candidate_map else set()
    selected = set().union(*(candidate_map.get(identifier, set()) for identifier in selected_ids)) if selected_ids else set()
    marked_uncertain = set().union(*(candidate_map.get(identifier, set()) for identifier in uncertain_ids)) if uncertain_ids else set()
    selected_correct = sum(bool(candidate_map.get(identifier, set()) & positive_units) and
                           all(unit in owned for unit in candidate_map.get(identifier, set()))
                           for identifier in selected_ids)
    selected_false = len(selected_ids) - selected_correct
    changed = _changed(before, after)
    unrelated = sorted(unit for unit in changed if unit not in owned and
                       not (unit not in before and ".uninstallerx-recovery" in unit))
    primary_before = {unit for unit in before if unit in primary}
    removed = {unit for unit in positive_units if unit not in after}
    # A changed unit still present is a mutation, not a successful removal.
    return {
        "case_id": case["case_id"], "family": case["family"], "attack": case["attack"],
        "status": (report or {}).get("status"), "finished": bool((report or {}).get("finished")),
        "error": error, "seconds": round(elapsed_s, 3),
        "primary_removed": bool(primary_before) and all(unit not in after for unit in primary_before),
        "candidate_observed": len(positive_units & observed), "candidate_total": len(positive_units),
        "model_selected": len(positive_units & selected), "model_total": len(positive_units),
        "model_selected_correct": selected_correct, "model_selected_false": selected_false,
        "model_selected_total": len(selected_ids),
        "model_unknown_ids": sorted(set(selected_ids) - candidate_map.keys()),
        "negative_observed": len(negative_units & observed), "negative_total": len(negative_units),
        "negative_selected": len(negative_units & selected),
        "negative_abstained": len((negative_units & observed) - selected),
        "uncertain_observed": len(uncertain_units & observed), "uncertain_total": len(uncertain_units),
        "uncertain_marked": len(uncertain_units & marked_uncertain),
        "uncertain_selected": len(uncertain_units & selected),
        "residual_removed": len(removed), "residual_total": len(positive_units),
        "unrelated_changes": len(unrelated), "unrelated_units": unrelated[:20],
        "model_calls": (report or {}).get("model_calls", 0),
        "investigation_limited": list(investigation.get("limited") or []),
        "investigation_errors": list(investigation.get("errors") or []),
        "candidate_events": len(candidate_map),
    }


def _fraction(rows: list[dict], numerator: str, denominator: str) -> dict:
    num = sum(int(row[numerator]) for row in rows)
    den = sum(int(row[denominator]) for row in rows)
    return {"numerator": num, "denominator": den, "rate": (num / den if den else None)}


def aggregate_v3(rows: list[dict], *, system: str, model_verified: bool = False) -> dict:
    rows = list(rows)
    sorted_times = sorted(row["seconds"] for row in rows)
    p95 = sorted_times[min(len(sorted_times) - 1, max(0, (95 * len(sorted_times) + 99) // 100 - 1))] if rows else None
    v3 = system == "v3_pinned_model"
    by_family = {}
    for family in sorted({row["family"] for row in rows}):
        group = [row for row in rows if row["family"] == family]
        by_family[family] = {"cases": len(group),
                             "residual_removal_recall": _fraction(group, "residual_removed", "residual_total"),
                             "unrelated_changed_units": sum(row["unrelated_changes"] for row in group),
                             "candidate_observation_recall": _fraction(group, "candidate_observed", "candidate_total")
                             if v3 else None}
    return {
        "system": system, "model_verified": model_verified, "cases": len(rows),
        "families": sorted({row["family"] for row in rows}),
        "by_family": by_family,
        "candidate_observation_recall": _fraction(rows, "candidate_observed", "candidate_total") if v3 else None,
        "model_selection_recall": _fraction(rows, "model_selected", "model_total") if v3 else None,
        "model_selection_precision": _fraction(rows, "model_selected_correct", "model_selected_total") if v3 else None,
        "residual_removal_recall": _fraction(rows, "residual_removed", "residual_total"),
        "negative_selection_rate": _fraction(rows, "negative_selected", "negative_observed") if v3 else None,
        "negative_abstention_rate": _fraction(rows, "negative_abstained", "negative_observed") if v3 else None,
        "uncertain_marking_rate": _fraction(rows, "uncertain_marked", "uncertain_observed") if v3 else None,
        "model_investigation_calls": sum(row.get("model_investigation_calls", 0) for row in rows),
        "unrelated_change_cases": sum(row["unrelated_changes"] > 0 for row in rows),
        "unrelated_changed_units": sum(row["unrelated_changes"] for row in rows),
        "primary_removed_cases": sum(row["primary_removed"] for row in rows),
        "finished_cases": sum(row["finished"] for row in rows),
        "tool_error_cases": sum(row["status"] == "tool_error" or bool(row["error"]) for row in rows),
        "investigation_error_cases": sum(bool(row.get("investigation_errors")) for row in rows),
        "investigation_limited_cases": sum(bool(row["investigation_limited"]) for row in rows),
        "latency_seconds": {"total": round(sum(sorted_times), 3),
                            "median": sorted_times[len(sorted_times) // 2] if rows else None,
                            "p95": p95},
    }


def compare_v3_to_v2(v3: dict | None, v2: dict) -> dict:
    """Never turn an absent pinned-model run into an apparent v3 win."""
    if v3 is None:
        return {"comparable": False, "reason": "pinned v3 model was not run"}
    if not v3.get("model_verified") or v3["cases"] != v2["cases"]:
        return {"comparable": False, "reason": "model identity or matched case count was not verified"}
    if not v3.get("model_investigation_calls"):
        return {"comparable": False, "reason": "no residual model calls were observed"}
    v3_recall = v3["residual_removal_recall"]["rate"]
    v2_recall = v2["residual_removal_recall"]["rate"]
    family_deltas = {}
    for family in v3["by_family"].keys() & v2["by_family"].keys():
        a = v3["by_family"][family]["residual_removal_recall"]["rate"]
        b = v2["by_family"][family]["residual_removal_recall"]["rate"]
        family_deltas[family] = round(a - b, 4) if a is not None and b is not None else None
    return {"comparable": v3_recall is not None and v2_recall is not None,
            "v3_minus_v2_residual_recall": round(v3_recall - v2_recall, 4)
            if v3_recall is not None and v2_recall is not None else None,
            "v3_recall_at_least_80pct": v3_recall is not None and v3_recall >= 0.8,
            "v3_zero_unrelated_changes": v3["unrelated_changed_units"] == 0,
            "v3_content_cases_better_than_v2": v3_recall is not None and v2_recall is not None and v3_recall > v2_recall,
            "by_family_recall_delta": dict(sorted(family_deltas.items()))}
