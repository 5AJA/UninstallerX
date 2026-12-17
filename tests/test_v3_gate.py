"""Focused permanent-deletion gate boundaries."""
import unittest
from types import SimpleNamespace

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
    def test_appdata_scope_requires_own_evidence_even_for_a_selected_item(self):
        host, *_ = installed_host()
        _, gate, ctx = context(host)
        root = host.known_folders()["APPDATA"]
        for suffix in (r"\OrbitStudio-Research", r"\OrbitStudio.Other", r"\OrbitStudio (Notes)",
                       r"\OtherProduct\OrbitStudio", r"\OtherProduct\memo.txt"):
            path = root + suffix
            with self.subTest(suffix=suffix):
                kind = "file" if path.endswith(".txt") else "dir"
                host.add_file(path if kind == "file" else path + r"\state.dat", "Orbit Studio")
                snapshot = host.path_snapshot(path, deep=True)
                obs = Observation("R1", path, kind, snapshot, "APPDATA", direct_content=True,
                                  model_evidence=("ER1",))
                action = Action("delete_path", path, "residual", "model_observed",
                                observation_id=obs.id, snapshot=snapshot)
                guards = gate.check_v3(action, ctx, {obs.id: obs})
                self.assertTrue(any(g["name"] == "scope" and g["verdict"] == "deny" for g in guards))

    def test_opaque_appdata_cache_requires_one_complete_unambiguous_record(self):
        host, *_ = installed_host()
        _, gate, ctx = context(host)
        path = host.known_folders()["APPDATA"] + r"\SharedStore\data.json"
        record = '{"application":"Orbit Studio","publisher":"Silverline Labs","kind":"cache"}'
        for value, accepted in ((record, True), (record + " " * 5000, False),
                                (record[:-1] + ',"owner":"Other"}', False),
                                (record[:-1] + ',"kind":"cache"}', False),
                                (record.replace("Silverline Labs", "Other"), False)):
            with self.subTest(length=len(value), accepted=accepted):
                host.add_file(path, value)
                self.assertEqual(gate.appdata_cache(path, ["SharedStore"], host.file_stamp(path), ctx), accepted)

    def test_uninstaller_paths_and_switches_are_checked_as_individual_arguments(self):
        host, *_ = installed_host()
        candidate, gate, ctx = context(host)
        command = candidate.record.values["UninstallString"]
        for argument in (r"\Shared\data", r'/D="\Shared\data"', r'--output:\Shared\data',
                         r"/Shared/data", r"C:relative", r"/unknown.file"):
            with self.subTest(argument=argument):
                action = Action("run_uninstaller", command + " " + argument, "uninstall")
                self.assertEqual(gate.check(action, ctx)[-1]["verdict"], "deny")
                self.assertIsNone(action.program)
        filename = ctx.install_dir + r"\setup.dat"
        host.add_file(filename, "setup")
        action = Action("run_uninstaller", command + f' /S --uninstall --system-level "{filename}"', "uninstall")
        self.assertNotEqual(gate.check(action, ctx)[-1]["verdict"], "deny")
        self.assertEqual(action.program.argv[1:], ("/S", "--uninstall", "--system-level", filename))

    def test_opaque_temp_role_folder_needs_independent_owner_marker(self):
        host, _exe, _owned, _unrelated = installed_host()
        path = r"C:\Users\fixture\AppData\Local\Temp\Orbit Cache 01"
        host.add_file(path + r"\state.bin", b"cache owner: Orbit Studio")
        _candidate, gate, ctx = context(host)
        snapshot = host.path_snapshot(path, deep=True)
        observation = Observation("R1", path, "dir", snapshot, "TEMP")
        action = Action("delete_path", path, "residual", "model_observed",
                        observation_id="R1", snapshot=snapshot)

        denied = gate.check_v3(action, ctx, {"R1": observation})
        self.assertTrue(any(item["name"] == "scope" and item["verdict"] == "deny" for item in denied), denied)
        observation.direct_content = True  # set only after the investigator reads an owner marker
        allowed = gate.check_v3(action, ctx, {"R1": observation})
        self.assertFalse(any(item["verdict"] == "deny" for item in allowed), allowed)

    def test_deep_chunk_only_inherits_scope_from_exact_selected_appdata_folder(self):
        host, _exe, _owned, _unrelated = installed_host()
        parent = r"C:\Users\fixture\AppData\Local\Silverline Labs\Orbit Studio"
        child = parent + r"\User Data\Default\Cache\part.bin"
        host.add_file(child, b"app cache")
        _candidate, gate, ctx = context(host)
        snap = host.path_snapshot(child)

        def scope_for(source_parent_id, source_parent_path, *, include_parent=True,
                      parent_kind="dir", parent_evidence=("ER1",), target=child):
            observed = SimpleNamespace(id="R2", target=target, kind="file", snapshot=snap,
                                       key=None, name=None, view="64", direct_content=False,
                                       source_parent_id=source_parent_id,
                                       source_parent_path=source_parent_path)
            action = Action("delete_path", target, "residual", "model_observed",
                            observation_id="R2", snapshot=snap)
            observations = {"R2": observed}
            if include_parent and source_parent_id and source_parent_path:
                observations[source_parent_id] = SimpleNamespace(
                    id=source_parent_id, target=source_parent_path, kind=parent_kind,
                    model_evidence=parent_evidence)
            guards = gate.check_v3(action, ctx, observations)
            return next(item for item in guards if item["name"] == "scope")

        self.assertEqual(scope_for("R1", parent)["verdict"], "allow")
        self.assertEqual(scope_for("R1", parent, include_parent=False)["verdict"], "deny")
        self.assertEqual(scope_for("R1", parent, parent_kind="file")["verdict"], "deny")
        self.assertEqual(scope_for("R1", parent, parent_evidence=())["verdict"], "deny")
        self.assertEqual(scope_for(None, parent)["verdict"], "deny")
        self.assertEqual(scope_for("R1", None)["verdict"], "deny")
        self.assertEqual(scope_for("R1", r"C:\Users\fixture\AppData\Local\Silverline Labs")["verdict"],
                         "deny")
        self.assertEqual(scope_for("R1", r"C:\Users\fixture\AppData\Local\Silverline Labs\OtherProduct")
                         ["verdict"], "deny")

    def test_deep_chunk_cannot_use_temp_or_sibling_as_selected_parent(self):
        host, _exe, _owned, _unrelated = installed_host()
        _candidate, gate, ctx = context(host)
        parent = r"C:\Users\fixture\AppData\Local\Temp\Orbit Studio"
        target = parent + r"\cache\nested\deep\part.bin"
        host.add_file(target, b"temp cache")
        snap = host.path_snapshot(target)
        observed = SimpleNamespace(id="R2", target=target, kind="file", snapshot=snap,
                                   key=None, name=None, view="64", direct_content=False,
                                   source_parent_id="R1", source_parent_path=parent)
        parent_observed = SimpleNamespace(id="R1", target=parent, kind="dir", model_evidence=("ER1",))
        action = Action("delete_path", target, "residual", "model_observed",
                        observation_id="R2", snapshot=snap)
        guards = gate.check_v3(action, ctx, {"R1": parent_observed, "R2": observed})
        self.assertEqual(next(item for item in guards if item["name"] == "scope")["verdict"], "deny")

        observed.source_parent_path = r"C:\Users\fixture\AppData\Local\Orbit Studio"
        guards = gate.check_v3(action, ctx, {"R1": parent_observed, "R2": observed})
        self.assertEqual(next(item for item in guards if item["name"] == "scope")["verdict"], "deny")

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
