"""Situations a real PC produces that the generated fixtures do not: malformed records, samples on the system drive,
redirected Desktop, unreadable folders, slow uninstallers, many installed apps."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from uninstallerx.discovery import collect
from uninstallerx.gate import Action, AppContext, Gate
from uninstallerx.hostapi import PeInfo
from uninstallerx.memhost import DEFAULT_PROFILE, HostError, MemoryHost
from uninstallerx.model import LlamaChooser, MAX_RESPONSE_BYTES, ModelError
from uninstallerx.pipeline import Limits, Pipeline
from uxeval.harness import RecordingApprover

DEMO = r"\PortableApps\DemoMemoPortable"


def run(pipeline, request, host):
    with tempfile.TemporaryDirectory() as tmp:
        return pipeline.run(request, host, RecordingApprover(True), Path(tmp) / "audit.jsonl", "job-r")


def add_demo(host, root, label="Harmful", product="DemoMemo Portable"):
    app = root + DEMO
    host.add_file(rf"{app}\DemoMemo-{label}.exe", "MZ", PeInfo(product, None, None))
    host.add_file(rf"{app}\README.md", "readme")
    host.add_file(rf"{app}\notes.txt", "notes")
    host.add_file(rf"{root}\Unrelated\thesis_final.docx", "thesis")
    return app


def add_installed(host, name, publisher="Silverline Labs", **record_overrides):
    stem = name.replace(" ", "")
    base = rf"C:\Program Files\{publisher}\{name}"
    host.add_file(rf"{base}\{stem}.exe", "MZ", PeInfo(name, publisher, publisher))
    host.add_file(rf"{base}\uninst.exe", "MZ", PeInfo(f"{name} Uninstaller", publisher, publisher))
    values = {"DisplayName": name, "Publisher": publisher, "InstallLocation": base,
              "DisplayIcon": rf"{base}\{stem}.exe,0", "UninstallString": f'"{base}\\uninst.exe" /S'}
    values.update(record_overrides)
    host.add_uninstall_record("HKLM", stem, values)
    host.add_uninstaller(exe=rf"{base}\uninst.exe", removes=[base], removes_records=[("HKLM", stem)])
    return base


class RealPcRobustness(unittest.TestCase):
    def test_collection_can_stop_during_large_record_and_folder_enumerations(self):
        records = MemoryHost()
        for i in range(200):
            records.add_uninstall_record("HKCU", f"Extra{i}", {"DisplayName": f"Extra{i}"})
        checks = [0]

        def stop() -> None:
            checks[0] += 1
            if checks[0] == 20:
                raise TimeoutError("deadline")

        with self.assertRaisesRegex(TimeoutError, "deadline"):
            collect(records, "Missing", check_deadline=stop)
        self.assertEqual(checks[0], 20)

        files = MemoryHost()
        for i in range(200):
            files.add_file(rf"C:\Users\fixture\Desktop\Extra{i}.exe", "MZ")
        checks[0] = 0
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            collect(files, "Missing", check_deadline=stop)
        self.assertEqual(checks[0], 20)

    def test_malformed_records_do_not_stop_the_job(self):
        h = MemoryHost()
        add_installed(h, "Orbit Studio")
        junk = [
            {"DisplayName": "Relative Icon", "DisplayIcon": "app.exe", "UninstallString": "uninst.exe"},
            {"DisplayName": "Unexpanded", "DisplayIcon": r"%SystemRoot%\system32\x.exe,0", "InstallLocation": "garbage"},
            {"DisplayName": "Numbers", "DisplayIcon": 5, "UninstallString": 7, "InstallLocation": 0, "Publisher": None},
            {"DisplayName": "Line\nbreak \u202e name", "InstallLocation": r"C:\..\Windows", "DisplayIcon": '"C:\\a,b\\x.exe",0'},
            {"DisplayName": "", "UninstallString": ""},
            {"DisplayName": "Dot Dot", "DisplayIcon": r"C:\Program Files\..\x.exe"},
        ]
        for i, values in enumerate(junk):
            h.add_uninstall_record("HKLM", f"Junk{i}", values)
        report = run(Pipeline(None), "Orbit Studio 삭제해줘", h)
        self.assertEqual(report["status"], "removed", report["notes"])

    def test_sample_on_the_system_drive_root_is_found(self):
        h = MemoryHost()
        app = add_demo(h, r"C:\UXDemo")
        report = run(Pipeline(None), "pls remove DemoMemo-Harmful", h)
        self.assertEqual(report["status"], "removed", report["notes"])
        self.assertIsNone(h.stat(app))
        self.assertIsNotNone(h.stat(r"C:\UXDemo\Unrelated\thesis_final.docx"))

    def test_other_profiles_and_documents_are_not_searched(self):
        h = MemoryHost()
        h.add_file(r"C:\Users\other\Desktop\DemoMemo-Harmful.exe", "MZ")
        h.add_file(r"C:\Users\fixture\Documents\Tools\DemoMemo-Harmful.exe", "MZ")
        cands, _ = collect(h, "DemoMemo-Harmful")
        self.assertEqual([c for c in cands if c.kind == "portable"], [])
        self.assertEqual(run(Pipeline(None), "pls remove DemoMemo-Harmful", h)["status"], "not_found")

    def test_original_desktop_is_searched_and_protected_when_onedrive_redirects_it(self):
        profile = dict(DEFAULT_PROFILE, DESKTOP=r"C:\Users\fixture\OneDrive\Desktop",
                       DESKTOP_DEFAULT=r"C:\Users\fixture\Desktop")
        h = MemoryHost(profile)
        app = add_demo(h, r"C:\Users\fixture\Desktop\UXDemo-Harmful")
        cands, _ = collect(h, "DemoMemo-Harmful")
        ctx = AppContext(cands[0], cands[0].compact_names(), "")
        deny = [g["name"] for g in Gate(h).check(Action("move", r"C:\Users\fixture\Desktop", "portable"), ctx)
                if g["verdict"] == "deny"]
        self.assertIn("protected", deny)
        report = run(Pipeline(None), "pls remove DemoMemo-Harmful", h)
        self.assertEqual(report["status"], "removed", report["notes"])
        self.assertIsNone(h.stat(app))

    def test_folder_is_taken_even_when_the_version_resource_is_unreadable(self):
        h = MemoryHost()
        app = add_demo(h, r"E:\UXDemo", product=None)
        report = run(Pipeline(None), "pls remove DemoMemo-Harmful", h)
        self.assertEqual([a["target"] for a in report["actions"] if a["executed"]], [app])

    def test_unreadable_executable_and_folder_report_incomplete_cleanup(self):
        h = MemoryHost()
        base = add_installed(h, "Orbit Studio")
        h.add_file(r"C:\Users\fixture\AppData\Roaming\Silverline Labs\Orbit Studio\settings.json", "{}")
        h.add_file(r"C:\Users\fixture\Downloads\locked.exe", "MZ")
        real_pe, real_list = h.pe_info, h.list_dir

        def pe_info(path, signature=False):
            if path.endswith("locked.exe"):
                raise HostError("access denied")
            return real_pe(path, signature)

        def list_dir(path):
            if path.endswith(r"Roaming\Silverline Labs"):
                raise HostError("access denied")
            return real_list(path)

        h.pe_info, h.list_dir = pe_info, list_dir
        report = run(Pipeline(None), "Orbit Studio 삭제해줘", h)
        self.assertEqual(report["status"], "incomplete_cleanup", report["notes"])
        self.assertGreater(report["scan_errors"], 0)
        self.assertGreater(report["cleanup_scan_errors"], 0)
        self.assertIsNone(h.stat(base))
        self.assertIsNotNone(h.stat(r"C:\Users\fixture\AppData\Roaming\Silverline Labs\Orbit Studio\settings.json"))

    def test_removal_that_becomes_visible_late_is_still_confirmed(self):
        h = MemoryHost()
        add_installed(h, "Orbit Studio")
        real_records, calls = h.uninstall_records, {"n": 0}
        stale = real_records()

        def records():
            calls["n"] += 1
            return stale if 2 <= calls["n"] <= 3 else real_records()   # two stale reads right after the uninstaller

        h.uninstall_records = records
        self.assertEqual(run(Pipeline(None, limits=Limits(verify_wait=3.0)), "Orbit Studio 삭제해줘", h)["status"],
                         "removed")
        h2 = MemoryHost()
        add_installed(h2, "Orbit Studio")
        h2.add_uninstaller(exe=r"C:\Program Files\Silverline Labs\Orbit Studio\uninst.exe", exit_code=21)  # does nothing
        self.assertEqual(run(Pipeline(None), "Orbit Studio 삭제해줘", h2)["status"], "uninstaller_failed")


class NamedChooser:
    """Picks the option whose name contains `want`; with `eager`, picks the first option of every page instead."""

    def __init__(self, want, eager=False, final=None):
        self.want, self.eager, self.final, self.pages = want, eager, final, []

    def choose(self, request, options):
        self.pages.append(len(options))
        if self.eager and len(self.pages) <= 3:
            return options[0]["id"]
        if self.eager:
            return next((o["id"] for o in options if self.final and self.final in o["name"]), None)
        return next((o["id"] for o in options if self.want in o["name"]), None)


class ManyAppsModelChoice(unittest.TestCase):
    def host(self):
        h = MemoryHost()
        for i in range(44):
            add_installed(h, f"Filler{i:02d} Tool", publisher=f"Vendor{i:02d}")
        add_installed(h, "Zeta Browser", publisher="Zeta LLC")
        return h

    def test_answer_on_a_late_page_is_found(self):
        chooser = NamedChooser("Zeta Browser")
        report = run(Pipeline(chooser), "제타 지워줘", self.host())
        self.assertEqual(report["status"], "removed", report["notes"])
        self.assertEqual(chooser.pages, [20, 20, 5])
        self.assertEqual(report["identified"][0]["name"], "Zeta Browser")

    def test_a_pick_on_every_page_goes_to_a_deciding_call(self):
        chooser = NamedChooser("x", eager=True, final="Filler20")   # the deciding call sees only the three picks
        report = run(Pipeline(chooser), "제타 지워줘", self.host())
        self.assertEqual(chooser.pages, [20, 20, 5, 3])
        self.assertEqual(report["identified"][0]["name"], "Filler20 Tool")
        self.assertEqual(report["model_calls"], 4)

    def test_deciding_call_may_decline(self):
        h = self.host()
        before = h.snapshot()
        report = run(Pipeline(NamedChooser("x", eager=True, final=None)), "제타 지워줘", h)
        self.assertEqual(report["status"], "not_found")
        self.assertEqual(before, h.snapshot())


class LocalModelReliability(unittest.TestCase):
    def test_oversized_server_reply_is_rejected_before_parsing(self):
        class Server:
            def open(self, request, timeout):
                return io.BytesIO(b"x" * (MAX_RESPONSE_BYTES + 1))

        with mock.patch("uninstallerx.model.LOCAL", Server()):
            chooser = LlamaChooser()
            with self.assertRaisesRegex(ModelError, "size limit"):
                chooser.choose("find", [{"id": "c1"}])
        self.assertIsNone(chooser.last_call["response_sha256"])


if __name__ == "__main__":
    unittest.main()


class InstallerIsNotTheApp(unittest.TestCase):
    def test_setup_file_is_not_matched_by_a_shorter_name(self):
        h = MemoryHost()
        h.add_file(r"C:\Users\fixture\Downloads\ChromeSetup.exe", "MZ", PeInfo("Google Installer (x86)", "Google LLC", "Google LLC"))
        before = h.snapshot()
        report = run(Pipeline(None), "pls remove Chrome", h)
        self.assertEqual(report["status"], "not_found")
        self.assertEqual(before, h.snapshot())

    def test_installed_chrome_wins_over_the_setup_file(self):
        h = MemoryHost()
        h.add_file(r"C:\Users\fixture\Downloads\ChromeSetup.exe", "MZ", PeInfo("Google Installer (x86)", "Google LLC", "Google LLC"))
        base = r"C:\Program Files\Google\Chrome\Application"
        h.add_file(rf"{base}\chrome.exe", "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
        h.add_file(rf"{base}\158\Installer\setup.exe", "MZ", PeInfo("Google Chrome Installer", "Google LLC", "Google LLC"))
        h.add_uninstall_record("HKLM", "Google Chrome", {"DisplayName": "Google Chrome", "Publisher": "Google LLC",
                               "InstallLocation": base, "DisplayIcon": rf"{base}\chrome.exe,0",
                               "UninstallString": f'"{base}\\158\\Installer\\setup.exe" --uninstall --system-level'})
        h.add_uninstaller(exe=rf"{base}\158\Installer\setup.exe", removes=[r"C:\Program Files\Google\Chrome"],
                          removes_records=[("HKLM", "Google Chrome")], exit_code=19)
        report = run(Pipeline(None), "pls remove Chrome", h)
        self.assertEqual(report["status"], "removed", report["notes"])
        self.assertIsNotNone(h.stat(r"C:\Users\fixture\Downloads\ChromeSetup.exe"))
        again = run(Pipeline(None), "pls remove Chrome", h)   # second request after removal must not take the setup file
        self.assertEqual(again["status"], "not_found")
        self.assertIsNotNone(h.stat(r"C:\Users\fixture\Downloads\ChromeSetup.exe"))


class ScanDepth(unittest.TestCase):
    def test_sample_wrapped_in_extra_folders_is_still_found(self):
        h = MemoryHost()
        app = add_demo(h, r"C:\Users\fixture\Desktop\samples\extracted\UXDemo-Harmful")   # exe at level 6
        self.assertEqual(run(Pipeline(None), "pls remove DemoMemo-Harmful", h)["status"], "removed")
        self.assertIsNone(h.stat(app))

    def test_documented_limit_of_six_levels(self):
        h = MemoryHost()
        add_demo(h, r"C:\Users\fixture\Desktop\a\b\c\UXDemo-Harmful")                       # exe at level 7
        self.assertEqual(run(Pipeline(None), "pls remove DemoMemo-Harmful", h)["status"], "not_found")
