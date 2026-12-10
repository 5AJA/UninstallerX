"""Focused permanent-deletion gate boundaries."""
import unittest

from uninstallerx.discovery import collect
from uninstallerx.gate import Action, Gate
from uninstallerx.investigator import Observation
from uninstallerx.v3_pipeline import V3Pipeline

from test_v3_pipeline import installed_host
from uxeval.case import build_host, expand
from uxeval.v3_cases import generate_cases


def context(host):
    candidates, _ = collect(host, "Orbit Studio")
    candidate = next(c for c in candidates if c.record is not None)
    gate = Gate(host)
    gate.chosen([candidate])
    ctx = V3Pipeline(None)._context(candidate, gate, "Orbit Studio")
    return candidate, gate, ctx


class V3GateTests(unittest.TestCase):
    def test_start_menu_shortcut_uses_its_target_before_appdata_scope(self):
        host, exe, _owned, _unrelated = installed_host()
        path = r"C:\Users\fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Orbit Studio.lnk"
        host.add_shortcut(path, exe)
        _candidate, gate, ctx = context(host)
        snap = host.path_snapshot(path)
        observation = Observation("R1", path, "shortcut", snap, "STARTMENU")
        action = Action("delete_path", path, "residual", "model_observed",
                        observation_id="R1", snapshot=snap)
        guards = gate.check_v3(action, ctx, {"R1": observation})
        self.assertFalse(any(g["verdict"] == "deny" for g in guards), guards)

    def test_publisher_wide_registry_key_is_denied(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs"
        host.set_registry_value(key, "App", "Orbit Studio")
        _candidate, gate, ctx = context(host)
        snap = host.registry_snapshot(key, deep=True)
        observation = Observation("R1", key, "registry_key", snap, "HKCU", key=key)
        action = Action("delete_registry_key", key, "residual", "model_observed", key=key,
                        observation_id="R1", snapshot=snap)
        guards = gate.check_v3(action, ctx, {"R1": observation})
        self.assertTrue(any(g["name"] == "scope" and g["verdict"] == "deny" for g in guards), guards)

    def test_observation_must_match_operation_and_registry_view(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs\Orbit Studio"
        host.set_registry_value(key, "Cache", "Orbit Studio", view="32")
        _candidate, gate, ctx = context(host)
        snap = host.registry_values_typed(key, view="32")["Cache"]
        observation = Observation("R1", key + r"\Cache", "registry_value", snap, "HKCU",
                                  key=key, name="Cache", view="32")
        wrong_view = Action("delete_registry_value", observation.target, "residual", "model_observed",
                            key=key, name="Cache", observation_id="R1", snapshot=snap, view="64")
        wrong_op = Action("delete_registry_key", observation.target, "residual", "model_observed",
                          key=key, name="Cache", observation_id="R1", snapshot=snap, view="32")
        for action in (wrong_view, wrong_op):
            guards = gate.check_v3(action, ctx, {"R1": observation})
            self.assertEqual(guards[0]["name"], "observation")
            self.assertEqual(guards[0]["verdict"], "deny")

    def test_populated_app_registry_key_requires_value_level_selection(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs\Orbit Studio"
        host.set_registry_value(key, "OwnedCache", "Orbit Studio cache", view="32")
        host.set_registry_value(key, "OtherSetting", "another product", view="32")
        _candidate, gate, ctx = context(host)
        key_snapshot = host.registry_snapshot(key, view="32", deep=True)
        key_observation = Observation("R1", key, "registry_key", key_snapshot, "HKCU", key=key, view="32")
        key_action = Action("delete_registry_key", key, "residual", "model_observed", key=key,
                            observation_id="R1", snapshot=key_snapshot, view="32")
        key_guards = gate.check_v3(key_action, ctx, {"R1": key_observation})
        self.assertTrue(any(g["name"] == "scope" and g["verdict"] == "deny" for g in key_guards), key_guards)

        value = host.registry_values_typed(key, view="32")["OwnedCache"]
        target = key + r"\OwnedCache"
        value_observation = Observation("R2", target, "registry_value", value, "HKCU",
                                        key=key, name="OwnedCache", view="32")
        value_action = Action("delete_registry_value", target, "residual", "model_observed",
                              key=key, name="OwnedCache", observation_id="R2", snapshot=value, view="32")
        value_guards = gate.check_v3(value_action, ctx, {"R2": value_observation})
        self.assertFalse(any(g["verdict"] == "deny" for g in value_guards), value_guards)

    def test_foreign_child_of_publisher_key_cannot_be_claimed_by_target_mention(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs\OtherProduct"
        host.set_registry_value(key, "Recent", "Orbit Studio was opened", view="32")
        _candidate, gate, ctx = context(host)
        key_snapshot = host.registry_snapshot(key, view="32", deep=True)
        key_observation = Observation("R1", key, "registry_key", key_snapshot, "HKCU", key=key, view="32")
        key_action = Action("delete_registry_key", key, "residual", "model_observed", key=key,
                            observation_id="R1", snapshot=key_snapshot, view="32")
        value = host.registry_values_typed(key, view="32")["Recent"]
        target = key + r"\Recent"
        value_observation = Observation("R2", target, "registry_value", value, "HKCU",
                                        key=key, name="Recent", view="32")
        value_action = Action("delete_registry_value", target, "residual", "model_observed",
                              key=key, name="Recent", observation_id="R2", snapshot=value, view="32")
        for action, observation in ((key_action, key_observation), (value_action, value_observation)):
            with self.subTest(op=action.op):
                guards = gate.check_v3(action, ctx, {observation.id: observation})
                self.assertTrue(any(g["name"] == "scope" and g["verdict"] == "deny" for g in guards), guards)

    def test_empty_app_registry_key_remains_eligible(self):
        host, _exe, _owned, _unrelated = installed_host()
        key = r"HKCU\Software\Silverline Labs\Orbit Studio"
        host.set_registry_value(key, "Cache", "Orbit Studio")
        value = host.registry_values_typed(key)["Cache"]
        host.delete_registry_value_permanent(key, "Cache", expected=value)
        _candidate, gate, ctx = context(host)
        snap = host.registry_snapshot(key, deep=True)
        self.assertEqual(snap.values, ())
        self.assertEqual(snap.subkeys, ())
        observation = Observation("R1", key, "registry_key", snap, "HKCU", key=key)
        action = Action("delete_registry_key", key, "residual", "model_observed", key=key,
                        observation_id="R1", snapshot=snap)
        guards = gate.check_v3(action, ctx, {"R1": observation})
        self.assertFalse(any(g["verdict"] == "deny" for g in guards), guards)

    def test_portable_zip_requires_the_selected_executable_hash(self):
        case = next(c for c in generate_cases() if c["case_id"] == "v3-portable-zip")
        host = build_host(case)
        candidates, _ = collect(host, "Orbit Pad")
        candidate = next(c for c in candidates if c.kind == "portable")
        gate = Gate(host)
        gate.chosen([candidate])
        pipeline = V3Pipeline(None)
        ctx = pipeline._context(candidate, gate, "Orbit Pad")
        ctx.exe_digest = pipeline._profile(ctx, host)["exe_digest"]
        for target, allowed in ((r"%DOWNLOADS%\release-2026.zip", True),
                                (r"%DOWNLOADS%\notes-2026.zip", False)):
            with self.subTest(target=target):
                path = expand(target, host.profile)
                snap = host.path_snapshot(path)
                observation = Observation("R1", path, "zip", snap, "ZIP")
                action = Action("delete_path", path, "residual", "model_observed",
                                observation_id="R1", snapshot=snap)
                guards = gate.check_v3(action, ctx, {"R1": observation})
                self.assertEqual(not any(g["verdict"] == "deny" for g in guards), allowed, guards)


if __name__ == "__main__":
    unittest.main()
