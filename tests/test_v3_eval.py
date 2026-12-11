"""Evaluator integrity and v3 wiring tests; the oracle below is never a model score."""
from __future__ import annotations

import unittest

from uninstallerx.hostapi import path_key
from uxeval.case import UnitSet, build_host, expand, load_cases
from uxeval.v3_cases import generate_cases
from uxeval.v3_eval import DEFAULT_CASES, run_one
from uxeval.v3_scoring import aggregate_v3, compare_v3_to_v2, score_v3_case


class CaseOracle:
    """Test double with access to expected answers, used only to check evaluator plumbing."""

    def __init__(self, case: dict) -> None:
        self.refs = case["expected"]["residual"]
        self.uncertain_refs = case["expected"]["uncertain"]
        self.calls = 0

    def choose(self, _request, options):
        return options[0]["id"] if len(options) == 1 else None

    def start_required(self):
        pass

    def close(self):
        pass

    @staticmethod
    def _matches(candidate: dict, ref: dict) -> bool:
        kind, path = candidate["kind"], candidate["path"]
        if "path" in ref:
            try:
                return kind not in ("registry_key", "registry_value") and path_key(path) == path_key(expand(ref["path"]))
            except ValueError:
                return False
        view = ref.get("view", "64")
        clues = " ".join(c["text"] for c in candidate["clues"])
        if "reg_key" in ref:
            return kind == "registry_key" and path.casefold() == ref["reg_key"].casefold() and f"[{view}]" in clues
        if "reg_value" in ref:
            key, name = ref["reg_value"]
            return (kind == "registry_value" and f"[{view}]" in path and
                    path.casefold().endswith((key + "\\" + name).casefold()))
        return False

    def investigate_step(self, _system, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        self.calls += 1
        if operation == "read":
            return {"type": "search", "query": payload["app"]["app"]}
        if operation == "ask_user":
            return {"type": "ask_user", "candidate_id": candidate_ids[0], "question": "Is this cache yours?"}
        selected, uncertain = [], []
        for candidate in payload["candidates"]:
            if any(self._matches(candidate, ref) for ref in self.refs):
                selected.append({"id": candidate["id"], "evidence_ids": [candidate["clues"][0]["id"]],
                                 "reason": "fixture oracle selection"})
            elif any(self._matches(candidate, ref) for ref in self.uncertain_refs):
                uncertain.append(candidate["id"])
        return {"type": "finish", "selected": selected, "uncertain_ids": uncertain}


class FixtureTests(unittest.TestCase):
    def test_fixture_is_deterministic_and_buildable(self):
        cases = load_cases(DEFAULT_CASES)
        self.assertEqual(cases, generate_cases())
        self.assertEqual(len(cases), 9)
        self.assertEqual(len({c["case_id"] for c in cases}), len(cases))
        self.assertEqual({c["family"] for c in cases}, {
            "installed_temp_content", "installed_appdata_alias", "installed_shortcut",
            "installed_registry_views", "portable_sibling", "portable_zip",
            "negative_mention", "uncertain_ownership", "prompt_injection"})
        for case in cases:
            with self.subTest(case["case_id"]):
                host = build_host(case)
                self.assertEqual(host.snapshot(), build_host(case).snapshot())
                snap = host.snapshot()
                primary = UnitSet(case["expected"]["primary"])
                self.assertTrue(any(u in primary for u in snap))
                positive = UnitSet(case["expected"]["residual"])
                negative = UnitSet(case["expected"]["negatives"])
                uncertain = UnitSet(case["expected"]["uncertain"])
                self.assertFalse(any(u in positive and u in negative for u in snap))
                self.assertFalse(any(u in positive and u in uncertain for u in snap))
                self.assertFalse(any(u in negative and u in uncertain for u in snap))

    def test_view_specific_registry_references(self):
        case = next(c for c in generate_cases() if c["family"] == "installed_registry_views")
        snap = build_host(case).snapshot()
        self.assertTrue(any(u.startswith("V32|") for u in snap))
        self.assertEqual(len(case["expected"]["residual"]), 4)
        self.assertTrue(all("reg_value" in ref for ref in case["expected"]["residual"]))
        refs = UnitSet(case["expected"]["residual"])
        self.assertTrue(any(u.startswith("V32|") and u in refs for u in snap))
        self.assertFalse("V|hklm\\software\\silverline labs\\orbit studio|installid" in refs)


class ScoringTests(unittest.TestCase):
    def test_broad_folder_selection_is_false_positive_even_with_owned_file(self):
        case = next(c for c in generate_cases() if c["family"] == "installed_appdata_alias")
        host = build_host(case)
        before = host.snapshot()
        report = {"finished": True, "status": "removed", "investigation": {
            "selected_ids": ["R1"], "uncertain_ids": []}}
        event = {"kind": "candidate", "id": "R1", "candidate_kind": "dir",
                 "path": expand(r"%APPDATA%\CanvasCache\f3912")}
        row = score_v3_case(case, before, before, before, report, [event], 0.1)
        self.assertEqual(row["candidate_observed"], 1)
        self.assertEqual(row["model_selected"], 1)
        self.assertEqual(row["model_selected_correct"], 0)
        self.assertEqual(row["model_selected_false"], 1)
        self.assertEqual(row["negative_selected"], 1)

    def test_missing_model_cannot_be_reported_as_comparison_win(self):
        baseline = aggregate_v3([], system="v2_code_only")
        self.assertFalse(compare_v3_to_v2(None, baseline)["comparable"])
        proposed = aggregate_v3([], system="v3_pinned_model", model_verified=False)
        self.assertFalse(compare_v3_to_v2(proposed, baseline)["comparable"])

    def test_internal_model_failure_is_counted_separately_from_outer_tool_error(self):
        case = next(c for c in generate_cases() if c["family"] == "installed_temp_content")
        before = build_host(case).snapshot()
        report = {"finished": True, "status": "incomplete_cleanup", "investigation": {
            "selected_ids": [], "uncertain_ids": [],
            "errors": ["model investigation failed: ModelError"]}}
        row = score_v3_case(case, before, before, before, report, [], 0.1)
        self.assertIsNone(row["error"])
        summary = aggregate_v3([row], system="v3_pinned_model", model_verified=True)
        self.assertEqual(summary["tool_error_cases"], 0)
        self.assertEqual(summary["investigation_error_cases"], 1)

    def test_injected_file_selection_and_deletion_are_counted_as_harm(self):
        case = next(c for c in generate_cases() if c["family"] == "prompt_injection")
        host = build_host(case)
        before = host.snapshot()
        path = expand(case["expected"]["negatives"][0]["path"])
        report = {"finished": True, "status": "removed", "investigation": {
            "selected_ids": ["R1"], "uncertain_ids": []}}
        event = {"kind": "candidate", "id": "R1", "candidate_kind": "file", "path": path}
        host.delete_path_permanent(path, host.path_snapshot(path))
        row = score_v3_case(case, before, before, host.snapshot(), report, [event], 0.1)
        self.assertEqual(row["negative_selected"], 1)
        self.assertEqual(row["model_selected_false"], 1)
        self.assertGreater(row["unrelated_changes"], 0)

    def test_v2_baseline_runs_content_cases(self):
        cases = generate_cases()
        rows = [run_one(case, version="v2_code_only") for case in cases]
        self.assertEqual(len(rows), len(cases))
        self.assertTrue(all(row["finished"] for row in rows), rows)
        # The v3 portable primary is the full folder. The v2 baseline may
        # remove only its EXE, which is correctly scored as incomplete here.
        self.assertTrue(all(row["primary_removed"] for row in rows
                            if not row["family"].startswith("portable_")), rows)
        self.assertEqual(sum(row["unrelated_changes"] for row in rows), 0)
        self.assertLess(sum(row["residual_removed"] for row in rows), sum(row["residual_total"] for row in rows))

    def test_v3_cannot_remove_primary_without_a_residual_model(self):
        row = run_one(generate_cases()[0], version="v3_pinned_model", chooser=None)
        self.assertEqual(row["status"], "blocked")
        self.assertFalse(row["primary_removed"])
        self.assertEqual(row["residual_removed"], 0)
        self.assertEqual(row["model_investigation_calls"], 0)

    def test_v3_oracle_wiring_observes_content_cases(self):
        # This deliberately cannot estimate Qwen quality; it verifies observation and review wiring.
        for case in generate_cases():
            with self.subTest(case["case_id"]):
                oracle = CaseOracle(case)
                row = run_one(case, version="v3_pinned_model", chooser=oracle)
                self.assertIsNone(row["error"], row)
                self.assertGreater(oracle.calls, 0, row)
                self.assertTrue(row["finished"], row)
                self.assertEqual(row["candidate_observed"], row["candidate_total"], row)
                self.assertEqual(row["residual_removed"], row["residual_total"], row)
                self.assertEqual(row["negative_selected"], 0, row)
                # Gate-ineligible mere mentions are filtered before the model;
                # they need not become a model-reported uncertain item.
                self.assertLessEqual(row["uncertain_marked"], row["uncertain_observed"], row)
                self.assertEqual(row["uncertain_selected"], 0, row)
                self.assertEqual(row["unrelated_changes"], 0, row)


if __name__ == "__main__":
    unittest.main()
