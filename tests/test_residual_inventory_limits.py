"""Real failure modes at residual inventory and model-selection budgets."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from uninstallerx.discovery import Candidate
from uninstallerx.gate import AppContext, Gate
from uninstallerx.hostapi import PeInfo, path_key
from uninstallerx.investigator import InvestigationLimits, ResidualInvestigator
from uninstallerx.memhost import MemoryHost


APP = "Orbit Studio"
PUBLISHER = "Silverline Labs"
DESKTOP = r"C:\Users\fixture\Desktop"
DOWNLOADS = r"C:\Users\fixture\Downloads"
LOCALAPPDATA = r"C:\Users\fixture\AppData\Local"


class SelectPathModel:
    def __init__(self, path: str) -> None:
        self.path = path_key(path)

    def investigate_step(self, _prompt, payload, *, read_ids, candidate_ids, evidence_ids, operation):
        if operation == "read":
            return {"type": "search", "query": APP}
        rows = [item for item in payload["candidates"] if path_key(item["path"]) == self.path]
        return {"type": "finish", "selected": [
            {"id": item["id"], "evidence_ids": [item["clues"][0]["id"]],
             "reason": "Product-specific owner marker"} for item in rows], "uncertain_ids": []}


def investigator(host: MemoryHost, *, limits: InvestigationLimits, model=None) -> ResidualInvestigator:
    candidate = Candidate("c1", "win32", APP, PUBLISHER, None, None, None, (APP,), "exact")
    context = AppContext(candidate, {"orbitstudio"}, PUBLISHER, raw_names=(APP,), wanted=APP)
    gate = Gate(host)
    gate.chosen([candidate])
    return ResidualInvestigator(host, gate, context, model, f"Remove {APP}", limits=limits)


class ResidualInventoryLimitTests(unittest.TestCase):
    def test_user_inventory_processes_collected_file_when_entry_limit_arrives(self):
        host = MemoryHost()
        owned = DESKTOP + r"\Orbit Studio Setup.exe"
        host.add_file(owned, b"MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
        host.add_file(DESKTOP + r"\z later unrelated.txt", b"notes")
        scan = investigator(host, limits=InvestigationLimits(user_entries=1))

        scan._scan_user_files()

        self.assertIn("user_file_entries", scan.limited)
        self.assertTrue(any(obs.target == owned for obs in scan.observations.values()))
        self.assertEqual(scan.partial_summary()["user_files_scanned_entries"], 2)

    def test_core_scan_limit_does_not_suppress_desktop_inventory(self):
        host = MemoryHost()
        host.add_file(LOCALAPPDATA + r"\other\filler.dat", b"other")
        owned = DESKTOP + r"\Orbit Studio Setup.exe"
        host.add_file(owned, b"MZ", PeInfo(APP, PUBLISHER, PUBLISHER))
        scan = investigator(host, limits=InvestigationLimits(entries=1, user_entries=10))

        scan._scan_paths()
        scan._scan_user_files()

        self.assertIn("entries", scan.limited)
        self.assertTrue(any(obs.target == owned for obs in scan.observations.values()))

    def test_appdata_file_hash_is_deferred_until_model_selection(self):
        host = MemoryHost()
        owned = LOCALAPPDATA + r"\OrbitStudio-cache"
        host.add_file(owned, "cache owner: Orbit Studio; vendor: Silverline Labs")
        original = host.path_snapshot

        def fail_owned_snapshot(path: str, *, deep: bool = False):
            if path_key(path) == path_key(owned):
                raise OSError("large file snapshot unavailable")
            return original(path, deep=deep)

        with patch.object(host, "path_snapshot", side_effect=fail_owned_snapshot) as snapshot:
            scan = investigator(host, limits=InvestigationLimits())
            scan._scan_paths()
            scan._search_content([APP])
            self.assertTrue(any(obs.target == owned for obs in scan.observations.values()))
            self.assertFalse(any(call.args and path_key(call.args[0]) == path_key(owned)
                                 for call in snapshot.call_args_list))

        with patch.object(host, "path_snapshot", side_effect=fail_owned_snapshot):
            scan = investigator(host, limits=InvestigationLimits(), model=SelectPathModel(owned))
            _observations, selected, summary = scan.run()
        self.assertEqual(selected, [])
        self.assertIn(owned, summary["snapshot_unresolved_paths"])
        self.assertIn("candidate_snapshot", summary["limited"])

    def test_msi_inspection_budget_limits_native_parser_calls(self):
        host = MemoryHost()
        paths = [DOWNLOADS + rf"\Orbit Studio {version}.msi" for version in ("1.0", "2.0", "3.0")]
        for path in paths:
            host.add_file(path, b"malformed installer")
        scan = investigator(host, limits=InvestigationLimits(msi_checks=1, msi_seconds=20.0))

        with patch.object(host, "inspect_msi", wraps=host.inspect_msi) as inspect:
            scan._scan_user_files()

        self.assertEqual(inspect.call_count, 1)
        self.assertIn("msi_inspection_budget", scan.limited)
        self.assertTrue(set(paths[1:]).issubset(set(scan.partial_summary()["unassessed_paths"])))


if __name__ == "__main__":
    unittest.main()
