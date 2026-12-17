"""Model wait diagnostics and bounded finish-page recovery."""
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from uninstallerx.investigator import Evidence, InvestigationLimits, Observation, ResidualInvestigator
from uninstallerx.gate import Action, Gate
from uninstallerx.discovery import Candidate
from uninstallerx.gate import AppContext
from uninstallerx.memhost import MemoryHost
from uninstallerx.model import LlamaChooser, ModelError
from uninstallerx.names import related


class ModelErrorCategories(unittest.TestCase):
    def test_http_timeout_has_fixed_category(self):
        chooser = LlamaChooser()
        with patch("uninstallerx.model.LOCAL") as local:
            local.open.side_effect = TimeoutError("timed out")
            with self.assertRaises(ModelError) as raised:
                chooser.response_json("rule", {}, {"type": "object"}, max_tokens=32)
        self.assertEqual(raised.exception.code, "timeout")
        self.assertIsNone(chooser.last_call["response_sha256"])

    def test_token_cap_has_fixed_truncated_category(self):
        chooser = LlamaChooser()
        outer = {"choices": [{"message": {"content": "{}"}, "finish_reason": "length"}],
                 "usage": {"prompt_tokens": 2, "completion_tokens": 32, "total_tokens": 34}}
        with patch("uninstallerx.model.LOCAL") as local:
            local.open.return_value = io.BytesIO(json.dumps(outer).encode())
            with self.assertRaises(ModelError) as raised:
                chooser.response_json("rule", {}, {"type": "object"}, max_tokens=32)
        self.assertEqual(raised.exception.code, "truncated")
        self.assertEqual(chooser.last_call["completion_tokens"], 32)


class FinishPageRecovery(unittest.TestCase):
    @staticmethod
    def investigator(model, events, outcomes):
        inv = object.__new__(ResidualInvestigator)
        inv.model = model
        inv.model_calls = 0
        inv.limits = InvestigationLimits(model_calls=5, candidate_page=4)
        inv.check_deadline = lambda: None
        inv.progress = events.append
        inv.on_model = lambda stage, result: outcomes.append((stage, result))
        inv.ctx = SimpleNamespace(candidate=SimpleNamespace(name="Orbit", kind="win32", exe=None),
                                  publisher="Orbit Labs", install_dir=None, names={"orbit"})
        inv.gate = Gate(MemoryHost())
        inv.gate.residual_roots = {"LOCALAPPDATA": r"C:\AppData"}
        inv.request = "remove Orbit"
        inv.identity = {}
        inv.observations = {}
        inv.evidence = {}
        inv.limited = []
        inv.errors = []
        inv._unresolved_citation_ids = set()
        page = []
        for index in range(4):
            oid, eid = f"R{index + 1}", f"ER{index + 1}"
            obs = Observation(oid, rf"C:\AppData\Orbit\part{index + 1}", "file", None, "LOCALAPPDATA",
                              evidence_ids=[eid])
            inv.observations[oid] = obs
            inv.evidence[eid] = Evidence(eid, oid, "content", "owner: Orbit")
            page.append(obs)
        return inv, page

    def test_timeout_splits_page_and_keeps_valid_smaller_decisions(self):
        class TimedOutLargePage:
            def __init__(self):
                self.page_sizes = []

            def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
                self.page_sizes.append(len(candidate_ids))
                if len(candidate_ids) > 2:
                    raise ModelError("local request timed out", code="timeout")
                return {"type": "finish", "selected": [
                    {"id": item["id"], "evidence_ids": [item["clues"][0]["id"]], "reason": "owned"}
                    for item in payload["candidates"]], "uncertain_ids": []}

        model = TimedOutLargePage()
        events, outcomes = [], []
        inv, page = self.investigator(model, events, outcomes)
        selected, uncertain = inv._model_decide(subset=page)
        self.assertEqual(model.page_sizes, [4, 2, 2])
        self.assertEqual(selected, [item.id for item in page])
        self.assertEqual(uncertain, [])
        self.assertEqual(inv.errors, [])
        self.assertEqual([e["state"] for e in events if e["kind"] == "model_wait"],
                         ["started", "failed", "started", "finished", "started", "finished"])
        self.assertEqual(outcomes[0][1]["error_category"], "timeout")

    def test_candidate_prefilter_keeps_file_in_verified_install_scope(self):
        inv, _page = self.investigator(object(), [], [])
        inv.ctx.install_dir = r"C:\AppData\Shared\Install"
        inside = Observation("R20", r"C:\AppData\Shared\Install\cache.bin",
                             "file", None, "LOCALAPPDATA")
        outside = Observation("R21", r"C:\AppData\Shared\Other\note.bin",
                              "file", None, "LOCALAPPDATA")
        self.assertTrue(inv._model_eligible(inside))
        self.assertFalse(inv._model_eligible(outside))

    def test_single_candidate_timeout_is_deferred_without_reusing_output(self):
        class AlwaysTimesOut:
            def investigate_step(self, *_args, **_kwargs):
                raise ModelError("local request timed out", code="timeout")

        events, outcomes = [], []
        inv, page = self.investigator(AlwaysTimesOut(), events, outcomes)
        selected, uncertain = inv._model_decide(subset=page[:1])
        self.assertEqual(selected, [])
        self.assertEqual(uncertain, [page[0].id])
        self.assertEqual(inv.model_calls, 1)
        self.assertEqual(inv.errors, ["model finish timeout for 1 candidate(s)"])
        self.assertEqual(events[-1]["error_category"], "timeout")

    def test_appdata_anchor_is_offered_before_budget_truncation(self):
        events, outcomes = [], []
        inv, page = self.investigator(object(), events, outcomes)
        anchor = Observation("R5", r"C:\AppData\Orbit", "dir", None, "LOCALAPPDATA")
        inv.observations[anchor.id] = anchor
        inv.limits = InvestigationLimits(model_calls=1, candidate_page=4)
        inv._entries = 5
        inv._root_counts = {"LOCALAPPDATA": 5}
        inv._unreadable_unrelated = 0
        inv._content_bytes = 0
        inv.uncertain_ids = []
        inv._appdata_anchor = lambda obs: obs.id == anchor.id
        inv._terms = lambda: []
        inv._scan_paths = lambda: None
        inv._prime_appdata_anchors = lambda: None
        inv._scan_registry = lambda _terms: None
        inv._scan_shortcuts = lambda _terms: None
        inv._scan_zips = lambda _terms: None
        inv._search_content = lambda _terms, **_kwargs: None
        inv._model_read = lambda: None
        offered = []
        inv._model_decide = lambda *, subset: (offered.extend(obs.id for obs in subset) or [], [])
        inv._ask_uncertain = lambda _uncertain: []

        _observations, selected, summary = inv.run()
        self.assertEqual(selected, [])
        self.assertEqual(offered[0], anchor.id)
        self.assertEqual(len(offered), 5)
        self.assertEqual(summary["candidates_total"], 5)

    def test_cross_citation_retries_only_disputed_candidate_and_recovers(self):
        class CorrectsCitation:
            def __init__(self):
                self.offers = []

            def investigate_step(self, _prompt, _payload, *, read_ids, candidate_ids, evidence_ids, operation):
                self.offers.append((list(candidate_ids), list(evidence_ids)))
                if len(candidate_ids) == 2:
                    return {"type": "finish", "selected": [
                        {"id": "R1", "evidence_ids": ["ER1"], "reason": "owned"},
                        {"id": "R2", "evidence_ids": ["ER1"], "reason": "owned"}],
                        "uncertain_ids": []}
                return {"type": "finish", "selected": [
                    {"id": "R2", "evidence_ids": ["ER2"], "reason": "owned after review"}],
                    "uncertain_ids": []}

        model = CorrectsCitation()
        events, outcomes = [], []
        inv, page = self.investigator(model, events, outcomes)
        selected, uncertain = inv._model_decide(subset=page[:2])
        self.assertEqual(model.offers, [(["R1", "R2"], ["ER1", "ER2"]), (["R2"], ["ER2"])])
        self.assertEqual(selected, ["R1", "R2"])
        self.assertEqual(uncertain, [])
        self.assertEqual(inv.errors, [])
        self.assertEqual(inv.observations["R2"].model_evidence, ("ER2",))

    def test_late_parent_citation_retry_covers_pending_child_without_false_deferral(self):
        class CorrectsParent:
            def __init__(self):
                self.calls = 0

            def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
                self.calls += 1
                if len(candidate_ids) > 1:
                    return {"type": "finish", "selected": [
                        {"id": "R1", "evidence_ids": ["ER2"], "reason": "owned folder"}],
                        "uncertain_ids": []}
                return {"type": "finish", "selected": [
                    {"id": "R1", "evidence_ids": ["ER1"], "reason": "owned folder"}],
                    "uncertain_ids": []}

        model = CorrectsParent()
        inv, _page = self.investigator(model, [], [])
        inv.limits = InvestigationLimits(model_calls=3, candidate_page=4, finish_pages=1)
        inv.observations = {}
        inv.evidence = {}
        candidates = []
        for index in range(1, 6):
            oid, eid = f"R{index}", f"ER{index}"
            target = r"C:\AppData\Orbit" + ("" if index == 1 else rf"\part{index}.bin")
            obs = Observation(oid, target, "dir" if index == 1 else "file", None,
                              "LOCALAPPDATA", evidence_ids=[eid])
            inv.observations[oid] = obs
            inv.evidence[eid] = Evidence(eid, oid, "discovery", "app evidence")
            candidates.append(obs)
        inv._parent_safe_to_cover = lambda obs: obs.id == "R1"
        selected, uncertain = inv._model_decide(subset=candidates)
        self.assertEqual(selected, ["R1"])
        self.assertEqual(uncertain, [])
        self.assertEqual(model.calls, 2)
        self.assertEqual(inv._candidate_deferred, 0)
        self.assertEqual(inv._candidate_covered, 4)
        self.assertNotIn("candidate_pages", inv.limited)

    def test_persistently_wrong_citation_stays_uncertain(self):
        class AlwaysCrossCites:
            def investigate_step(self, _prompt, _payload, *, read_ids, candidate_ids, evidence_ids, operation):
                return {"type": "finish", "selected": [
                    {"id": "R1", "evidence_ids": ["ER1"], "reason": "owned"},
                    {"id": "R2", "evidence_ids": ["ER1"], "reason": "owned"}] if len(candidate_ids) == 2
                    else [{"id": "R2", "evidence_ids": ["ER1"], "reason": "owned"}],
                    "uncertain_ids": []}

        events, outcomes = [], []
        inv, page = self.investigator(AlwaysCrossCites(), events, outcomes)
        selected, uncertain = inv._model_decide(subset=page[:2])
        self.assertEqual(selected, ["R1"])
        self.assertEqual(uncertain, ["R2"])
        self.assertEqual(inv.model_calls, 2)
        self.assertIn("another candidate's evidence", inv.errors[0])
        self.assertEqual(inv.observations["R2"].model_evidence, ())
        asked = []
        inv.clarify = lambda request: asked.append(request) or "yes"
        inv._ask_uncertain(uncertain)
        self.assertEqual(asked, [])

    def test_cross_citation_with_no_retry_budget_stays_uncertain(self):
        class CrossCites:
            def investigate_step(self, _prompt, _payload, *, read_ids, candidate_ids, evidence_ids, operation):
                return {"type": "finish", "selected": [
                    {"id": "R1", "evidence_ids": ["ER1"], "reason": "owned"},
                    {"id": "R2", "evidence_ids": ["ER1"], "reason": "owned"}],
                    "uncertain_ids": []}

        events, outcomes = [], []
        inv, page = self.investigator(CrossCites(), events, outcomes)
        inv.limits = InvestigationLimits(model_calls=1, candidate_page=4)
        selected, uncertain = inv._model_decide(subset=page[:2])
        self.assertEqual(selected, ["R1"])
        self.assertEqual(uncertain, ["R2"])
        self.assertEqual(inv.model_calls, 1)
        self.assertIn("model_calls_for_evidence_retry", inv.limited)

    def test_unrelated_candidate_omitted_on_retry_is_not_selected(self):
        class DropsUnrelated:
            def investigate_step(self, _prompt, _payload, *, read_ids, candidate_ids, evidence_ids, operation):
                if len(candidate_ids) == 2:
                    return {"type": "finish", "selected": [
                        {"id": "R1", "evidence_ids": ["ER1"], "reason": "owned"},
                        {"id": "R2", "evidence_ids": ["ER1"], "reason": "unrelated mention"}],
                        "uncertain_ids": []}
                return {"type": "finish", "selected": [], "uncertain_ids": []}

        events, outcomes = [], []
        inv, page = self.investigator(DropsUnrelated(), events, outcomes)
        selected, uncertain = inv._model_decide(subset=page[:2])
        self.assertEqual(selected, ["R1"])
        self.assertEqual(uncertain, ["R2"])
        self.assertEqual(inv.observations["R2"].model_evidence, ())

    def test_selected_safe_parent_covers_later_descendants_without_more_model_pages(self):
        class ChoosesParent:
            def __init__(self):
                self.calls = 0

            def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
                self.calls += 1
                rows = ([{"id": "R1", "evidence_ids": ["ER1"], "reason": "exclusive app folder"}]
                        if "R1" in candidate_ids else [])
                return {"type": "finish", "selected": rows, "uncertain_ids": []}

        model, events = ChoosesParent(), []
        inv, _page = self.investigator(model, events, [])
        inv.limits = InvestigationLimits(model_calls=6, candidate_page=4, finish_pages=3)
        inv.observations = {}
        inv.evidence = {}
        candidates = []
        for index in range(1, 21):
            oid, eid = f"R{index}", f"ER{index}"
            target = r"C:\AppData\Orbit" + ("" if index == 1 else rf"\part{index}.bin")
            obs = Observation(oid, target, "dir" if index == 1 else "file", None,
                              "LOCALAPPDATA", evidence_ids=[eid])
            inv.observations[oid] = obs
            inv.evidence[eid] = Evidence(eid, oid, "discovery", "name resembles Orbit")
            candidates.append(obs)
        inv._parent_safe_to_cover = lambda obs: obs.id == "R1"
        selected, uncertain = inv._model_decide(subset=candidates)
        self.assertEqual(selected, ["R1"])
        self.assertEqual(uncertain, [])
        self.assertEqual(model.calls, 1)
        self.assertEqual(inv._candidate_covered, 19)
        self.assertEqual(inv._candidate_deferred, 0)
        self.assertEqual(len([e for e in events if e["kind"] == "model_page"]), 1)

    def test_denied_parent_does_not_hide_child_and_deferred_count_is_reported(self):
        class ChoosesFirstPage:
            def __init__(self):
                self.calls = 0

            def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
                self.calls += 1
                rows = [{"id": item["id"], "evidence_ids": [item["clues"][0]["id"]],
                         "reason": "app-owned"} for item in payload["candidates"][:2]]
                return {"type": "finish", "selected": rows, "uncertain_ids": []}

        model, events = ChoosesFirstPage(), []
        inv, _page = self.investigator(model, events, [])
        inv.limits = InvestigationLimits(model_calls=6, candidate_page=4, finish_pages=3)
        inv.observations = {}
        inv.evidence = {}
        candidates = []
        for index in range(1, 21):
            oid, eid = f"R{index}", f"ER{index}"
            target = r"C:\AppData\Orbit" + ("" if index == 1 else rf"\part{index}.bin")
            obs = Observation(oid, target, "dir" if index == 1 else "file", None,
                              "LOCALAPPDATA", evidence_ids=[eid])
            inv.observations[oid] = obs
            inv.evidence[eid] = Evidence(eid, oid, "discovery", "name resembles Orbit")
            candidates.append(obs)
        inv._parent_safe_to_cover = lambda _obs: False
        selected, _uncertain = inv._model_decide(subset=candidates)
        self.assertIn("R2", selected)
        self.assertEqual(model.calls, 3)
        self.assertEqual(inv._candidate_deferred, 8)
        self.assertIn("candidate_pages", inv.limited)

    def test_large_model_selected_appdata_folder_splits_into_bounded_review_chunks(self):
        host = MemoryHost()
        root = r"C:\Users\fixture\AppData\Local\Orbit Labs\Orbit"
        first, second = root + r"\A", root + r"\B"
        for folder in (first, second):
            for index in range(2100):
                host.add_file(folder + rf"\cache-{index:04}.bin", b"x")
        gate = Gate(host)
        inv = object.__new__(ResidualInvestigator)
        inv.host, inv.gate = host, gate
        inv.ctx = SimpleNamespace(candidate=SimpleNamespace(name="Orbit"),
                                  names={"orbit"}, vendor_names={"orbit"}, publisher="Orbit Labs")
        inv.check_deadline = lambda: None
        events = []
        inv.progress = events.append
        inv.prefix = "R"
        inv.errors, inv.limited = [], []
        inv._split_parent_paths, inv._snapshot_unresolved_paths = [], []
        parent = Observation("R1", root, "dir", host.path_snapshot(root), "LOCALAPPDATA",
                             model_reason="exclusive Orbit data", model_evidence=("ER1",),
                             review_evidence=("children: Orbit cache",))
        inv.observations = {parent.id: parent}
        chunks = inv._snapshot_selected_dir(parent)
        self.assertEqual(len(chunks), 2)
        self.assertEqual({inv.observations[oid].target for oid in chunks}, {first, second})
        self.assertTrue(all(inv.observations[oid].snapshot.deep for oid in chunks))
        self.assertTrue(all(inv.observations[oid].source_parent_path == root for oid in chunks))
        self.assertEqual(inv._split_parent_paths[0]["path"], root)
        self.assertEqual(inv._snapshot_unresolved_paths, [])
        self.assertTrue(any(event["kind"] == "snapshot_chunk" for event in events))

    def test_split_plan_reserves_change_for_empty_parent_before_review(self):
        host = MemoryHost()
        root = r"C:\Users\fixture\AppData\Local\Orbit Labs\Orbit"
        # Fifty safe child chunks plus the final parent deletion exceed the
        # available 49 changes after one primary action. No child may be
        # offered for a partial delete that can never finish the parent.
        for folder_index in range(50):
            folder = root + rf"\chunk-{folder_index:02}"
            for file_index in range(82):
                host.add_file(folder + rf"\cache-{file_index:03}.bin", b"x")
        gate = Gate(host)
        gate.changes = 1
        inv = object.__new__(ResidualInvestigator)
        inv.host, inv.gate = host, gate
        inv.ctx = SimpleNamespace(candidate=SimpleNamespace(name="Orbit"),
                                  names={"orbit"}, vendor_names={"orbit"}, publisher="Orbit Labs")
        inv.check_deadline = lambda: None
        inv.progress = lambda _event: None
        inv.prefix = "R"
        inv.errors, inv.limited = [], []
        inv._split_parent_paths, inv._snapshot_unresolved_paths = [], []
        parent = Observation("R1", root, "dir", host.path_snapshot(root), "LOCALAPPDATA",
                             model_reason="exclusive Orbit data", model_evidence=("ER1",))
        inv.observations = {parent.id: parent}
        self.assertEqual(inv._snapshot_selected_dir(parent), [])
        self.assertEqual(list(inv.observations), [parent.id])
        self.assertEqual(inv._split_parent_paths, [])
        self.assertIn(root, inv._snapshot_unresolved_paths)
        self.assertIn("split_folder_change_budget", inv.limited)

    def test_temp_role_folder_is_observed_for_non_chrome_app_without_widening_name_gate(self):
        host = MemoryHost()
        exe = r"C:\Program Files\Orbit Labs\Orbit Studio\Orbit.exe"
        host.add_file(exe, b"MZ")
        temp = r"C:\Users\fixture\AppData\Local\Temp"
        wanted = temp + r"\Orbit Cache 01"
        unproven = temp + r"\Orbit Logs 02"
        article = temp + r"\Orbit Article 01"
        foreign = temp + r"\Other Cache 01"
        for folder in (wanted, unproven, article, foreign):
            host.add_file(folder + r"\state.bin",
                          b"cache owner: Orbit Studio" if folder == wanted else b"cache")
        host.add_file(wanted + r"\a-generic.bin", b"temporary data")
        candidate = Candidate("c1", "win32", "Orbit Studio", "Orbit Labs", None,
                              exe, None, ("Orbit Studio",))
        ctx = AppContext(candidate, {"orbitstudio"}, "Orbit Labs")
        gate = Gate(host)
        inv = ResidualInvestigator(host, gate, ctx, object(), "remove Orbit Studio")
        inv._scan_paths()
        self.assertFalse(related("Orbit Cache 01", ctx.names))
        self.assertIn(wanted, [obs.target for obs in inv.observations.values()])
        self.assertIn(unproven, [obs.target for obs in inv.observations.values()])
        self.assertNotIn(article, [obs.target for obs in inv.observations.values()])
        self.assertNotIn(foreign, [obs.target for obs in inv.observations.values()])
        inv._prime_appdata_anchors()
        observed = next(obs for obs in inv.observations.values() if obs.target == wanted)
        self.assertTrue(any(inv.evidence[eid].kind == "temp_role_name"
                            for eid in observed.evidence_ids))
        self.assertTrue(any(inv.evidence[eid].kind == "children"
                            for eid in observed.evidence_ids))
        self.assertTrue(any(inv.evidence[eid].kind == "child_excerpt"
                            for eid in observed.evidence_ids))
        self.assertTrue(observed.direct_content)
        unproven_obs = next(obs for obs in inv.observations.values() if obs.target == unproven)
        self.assertFalse(unproven_obs.direct_content)
        self.assertTrue(inv._model_eligible(observed))
        self.assertFalse(inv._model_eligible(unproven_obs))
        for item, expected_allowed in ((observed, True), (unproven_obs, False)):
            item.snapshot = host.path_snapshot(item.target, deep=True)
            action = Action("delete_path", item.target, "residual", "model_observed",
                            observation_id=item.id, snapshot=item.snapshot)
            guards = gate.check_v3(action, ctx, {item.id: item})
            self.assertEqual(all(guard["verdict"] != "deny" for guard in guards), expected_allowed)


if __name__ == "__main__":
    unittest.main()
