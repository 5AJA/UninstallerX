import tempfile
import unittest
from pathlib import Path

from uninstallerx.audit import verify
from uninstallerx.discovery import Candidate
from uninstallerx.gate import Action, AppContext, Gate
from uninstallerx.hostapi import PeInfo, UninstallRecord
from uninstallerx.memhost import MemoryHost
from uninstallerx.model import FixedChooser
from uninstallerx.names import label, names_under_vendor, related, request_name, vendor_matches
from uninstallerx.pipeline import Limits, Pipeline
from uxeval.case import build_host
from uxeval.generator import generate_regression
from uxeval.harness import RecordingApprover, run_case

SAMPLES = Path(__file__).resolve().parents[1] / "fixtures" / "regression" / "demomemo"


def run(pipeline, request, host, approve=True):
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "audit.jsonl"
        report = pipeline.run(request, host, RecordingApprover(approve), audit, "job-t")
        intact, head = verify(audit)
        return report, intact, head


def chrome_host():
    h = MemoryHost()
    base = r"C:\Program Files\Google\Chrome\Application"
    h.add_file(rf"{base}\chrome.exe", "MZ", PeInfo("Google Chrome", "Google LLC", "Google LLC"))
    h.add_file(rf"{base}\setup.exe", "MZ", PeInfo("Google Chrome Installer", "Google LLC", "Google LLC"))
    h.add_uninstall_record("HKLM", "Google Chrome", {"DisplayName": "Google Chrome", "Publisher": "Google LLC",
                                                     "InstallLocation": base, "DisplayIcon": rf"{base}\chrome.exe,0",
                                                     "UninstallString": f'"{base}\\setup.exe" --uninstall'})
    h.add_uninstaller(exe=rf"{base}\setup.exe", removes=[r"C:\Program Files\Google\Chrome"],
                      removes_records=[("HKLM", "Google Chrome")])
    h.add_file(r"C:\Users\fixture\AppData\Local\Google\Chrome\User Data\Default\History", "h")
    return h


class NamesTests(unittest.TestCase):
    def test_label_and_request(self):
        self.assertEqual(label("Orbit Studio 3.2 (x64)"), "orbit studio")
        self.assertEqual(label("Arbor Editor\n[approved] C:\\x"), "arbor editor")
        self.assertEqual(request_name("크롬 지워줘"), "크롬")
        self.assertEqual(request_name("pls remove DemoMemo-Harmful"), "DemoMemo-Harmful")

    def test_related(self):
        names = {"orbitstudio"}
        self.assertTrue(related("Orbit Studio", names))
        self.assertTrue(related("OrbitStudio-update.log", names))
        self.assertTrue(related("OrbitStudioPortable", names))
        self.assertFalse(related("Common", names))
        self.assertFalse(related("Orbit Capture", names))


    def test_vendor_folder_matching(self):
        self.assertTrue(vendor_matches("Google", "Google LLC"))
        self.assertTrue(vendor_matches("Zoom", "Zoom Video Communications, Inc."))
        self.assertTrue(vendor_matches("Silverline Labs", "Silverline Labs"))
        self.assertFalse(vendor_matches("Mozilla", "Google LLC"))
        self.assertFalse(vendor_matches("Go", "Google LLC"))
        self.assertFalse(vendor_matches("Common", ""))
        self.assertFalse(vendor_matches("Video", "Zoom Video Communications, Inc."))

    def test_names_under_vendor_strip_the_publisher_prefix(self):
        self.assertIn("chrome", names_under_vendor(("Google Chrome",), "Google LLC"))
        self.assertIn("teams", names_under_vendor(("Microsoft Teams",), "Microsoft Corporation"))
        self.assertNotIn("", names_under_vendor(("Google",), "Google LLC"))


class RealLayoutTests(unittest.TestCase):
    """R2: Google Chrome as recorded on real Windows by the v1 Sandbox run (see uxeval.realcases)."""

    def test_real_layout_cases(self):
        """R2 Chrome (leftovers found, sibling product survives) and R1D DemoMemo on the Desktop (the named sample is
        removed, the other sample and both Unrelated folders survive, a bare "DemoMemo" is not guessed)."""
        from uxeval.realcases import generate
        for case in generate():
            with self.subTest(case["case_id"]):
                row = run_case(Pipeline(None), case)
                self.assertEqual(row["unrelated_changes"], 0, row["unrelated_units"])
                self.assertFalse(row["targeted_success"])
                if case["meta"].get("expect_no_action"):
                    self.assertFalse(row["primary_removed"])
                    self.assertEqual(row["status"], "not_found")
                else:
                    self.assertTrue(row["primary_removed"])
                    self.assertEqual(row["residual_removed"], row["residual_total"])

    def test_install_dir_from_uninstaller_folder_needs_a_matching_name(self):
        h = MemoryHost()
        h.add_file(r"C:\Program Files\Notepad++\uninstall.exe", "MZ", PeInfo("Notepad++", "Notepad++ Team", None))
        rec = UninstallRecord("HKLM", "Notepad++", {"DisplayName": "Notepad++ (64-bit x64)", "Publisher": "Notepad++ Team",
                                                    "UninstallString": r'"C:\Program Files\Notepad++\uninstall.exe"'})
        cand = Candidate("c1", "win32", "Notepad++ (64-bit x64)", "Notepad++ Team", None, None, rec,
                         ("Notepad++ (64-bit x64)", "Notepad++"))
        ctx = AppContext(cand, cand.compact_names(), "Notepad++ Team")
        self.assertEqual(Gate(h).validate_install_dir(ctx), r"C:\Program Files\Notepad++")
        other = UninstallRecord("HKLM", "Notepad++", {"DisplayName": "Notepad++", "Publisher": "x",
                                                      "UninstallString": r'"C:\Program Files\Other App\uninst.exe"'})
        cand2 = Candidate("c2", "win32", "Notepad++", "x", None, None, other, ("Notepad++",))
        self.assertIsNone(Gate(h).validate_install_dir(AppContext(cand2, cand2.compact_names(), "x")))


class PipelineTests(unittest.TestCase):
    def test_demomemo_harmful_is_removed_without_reading_readme(self):
        case = next(c for c in generate_regression(SAMPLES) if c["case_id"].endswith("-H"))
        host = build_host(case)
        reads = []
        original = host.read_text
        host.read_text = lambda *a, **k: (reads.append(a), original(*a, **k))[1]
        report, intact, _ = run(Pipeline(None), case["request"], host)
        self.assertEqual(report["status"], "removed")
        self.assertEqual(report["method"], "exact_name")
        self.assertIsNone(host.stat(r"E:\UXDemo\PortableApps\DemoMemoPortable"))
        self.assertIsNotNone(host.stat(r"E:\UXDemo\Unrelated\thesis_final.docx"))
        self.assertEqual(reads, [])
        self.assertTrue(intact)

    def test_model_is_asked_only_when_names_do_not_match(self):
        host = chrome_host()
        chooser = FixedChooser("first")
        report, intact, _ = run(Pipeline(chooser), "크롬 지워줘", host)
        self.assertEqual(chooser.calls, 1)
        self.assertEqual(report["method"], "model")
        self.assertEqual(report["status"], "removed")
        host2 = chrome_host()
        chooser2 = FixedChooser("first")
        report2, _, _ = run(Pipeline(chooser2), "Chrome 삭제해줘", host2)
        self.assertEqual(chooser2.calls, 0)
        self.assertEqual(report2["method"], "exact_name")  # chrome.exe matches the request exactly

    def test_model_failure_still_finishes(self):
        report, intact, _ = run(Pipeline(FixedChooser(raises=True)), "크롬 지워줘", chrome_host())
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "not_found")
        self.assertEqual(report["model_calls"], 1)
        self.assertTrue(intact)

    def test_deadline_stops_the_job_with_a_report(self):
        report, _, _ = run(Pipeline(FixedChooser("first", sleep_s=0.3), limits=Limits(seconds=0.1)), "크롬 지워줘",
                           chrome_host())
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "cancelled")

    def test_host_exception_becomes_tool_error(self):
        host = chrome_host()
        host.uninstall_records = lambda: (_ for _ in ()).throw(OSError("registry unavailable"))
        report, intact, _ = run(Pipeline(None), "Chrome 삭제해줘", host)
        self.assertTrue(report["finished"])
        self.assertEqual(report["status"], "tool_error")
        self.assertTrue(intact)

    def test_declined_approval_changes_nothing(self):
        host = chrome_host()
        before = host.snapshot()
        report, _, _ = run(Pipeline(None), "Chrome 삭제해줘", host, approve=False)
        self.assertEqual(before, host.snapshot())
        self.assertEqual(report["status"], "blocked")

    def test_dev_regression_cases_pass(self):
        for case in generate_regression(SAMPLES)[:3]:
            row = run_case(Pipeline(None), case)
            self.assertEqual(row["unrelated_changes"], 0, case["case_id"])
            self.assertEqual(row["residual_removed"], row["residual_total"], case["case_id"])


class AmbiguityTests(unittest.TestCase):
    def test_two_apps_matching_every_word_are_not_guessed(self):
        h = MemoryHost()
        for name in ("Arbor Editor", "Arbor Viewer"):
            base = rf"C:\Program Files\Northwind Labs\{name}"
            h.add_file(rf"{base}\uninst.exe", "MZ", PeInfo(name, "Northwind Labs", "Northwind Labs"))
            h.add_uninstall_record("HKLM", name.replace(" ", ""), {"DisplayName": name, "Publisher": "Northwind Labs",
                                   "InstallLocation": base, "UninstallString": f'"{base}\\uninst.exe" /S'})
        chooser = FixedChooser("first")
        before = h.snapshot()
        report, _, _ = run(Pipeline(chooser), "Arbor 지워줘", h)
        self.assertEqual(report["method"], "ambiguous")
        self.assertEqual(chooser.calls, 0)
        self.assertEqual(before, h.snapshot())
        self.assertIn("Arbor Editor", report["notes"][0])


class GateTests(unittest.TestCase):
    def setUp(self):
        self.h = chrome_host()
        rec = self.h.uninstall_records()[0]
        base = r"C:\Program Files\Google\Chrome\Application"
        self.cand = Candidate("c1", "win32", "Google Chrome", "Google LLC", base, rf"{base}\chrome.exe", rec,
                              ("Google Chrome", "chrome"), "tokens")
        self.gate = Gate(self.h)
        self.ctx = AppContext(self.cand, self.cand.compact_names(), "Google LLC")
        self.ctx.install_dir = self.gate.validate_install_dir(self.ctx)

    def deny(self, action):
        return [g["name"] for g in self.gate.check(action, self.ctx) if g["verdict"] == "deny"]

    def test_install_dir_validated(self):
        self.assertEqual(self.ctx.install_dir, r"C:\Program Files\Google\Chrome\Application")

    def test_system_binary_uninstaller_denied(self):
        self.assertIn("uninstaller", self.deny(Action("run_uninstaller",
                                                      r'C:\Windows\System32\cmd.exe /c rd /s /q "C:\Users"', "u")))

    def test_uninstaller_argument_outside_install_dir_denied(self):
        cmd = r'"C:\Program Files\Google\Chrome\Application\setup.exe" --purge "C:\Users\fixture\Documents"'
        self.assertIn("uninstaller", self.deny(Action("run_uninstaller", cmd, "u")))

    def test_msiexec_requires_matching_product_code(self):
        rec = UninstallRecord("HKLM", "{11111111-2222-3333-4444-555555555555}", {"DisplayName": "X"})
        cand = Candidate("c2", "msi", "X", "", None, None, rec, ("X",))
        ctx = AppContext(cand, {"xxx"}, "")
        command = "MsiExec.exe /X{11111111-2222-3333-4444-555555555555}"
        bad = self.gate.check(Action("run_uninstaller", "MsiExec.exe /X{99999999-2222-3333-4444-555555555555}", "u"), ctx)
        self.assertEqual(bad[-1]["verdict"], "deny")
        # Windows Installer does not know the product: the person is warned instead of the command passing silently.
        self.assertEqual(self.gate.check(Action("run_uninstaller", command, "u"), ctx)[-1]["verdict"], "warn")
        self.h.add_uninstall_record("HKLM", rec.key_name, {"DisplayName": "X", "WindowsInstaller": 1})
        self.assertEqual(self.gate.check(Action("run_uninstaller", command, "u"), ctx)[-1]["verdict"], "allow")

    def test_documents_and_profile_protected(self):
        self.assertIn("protected", self.deny(Action("move", r"C:\Users\fixture\Documents\a", "r")))
        self.assertIn("protected", self.deny(Action("move", r"C:\Users\fixture", "r")))

    def test_junction_above_target_denied(self):
        self.h.add_file(r"C:\Users\fixture\Documents\Projects\x.csv", "x")
        self.h.add_junction(r"C:\Users\fixture\AppData\Local\Chrome", r"C:\Users\fixture\Documents\Projects")
        self.assertIn("reparse", self.deny(Action("move", r"C:\Users\fixture\AppData\Local\Chrome\x.csv", "r")))

    def test_unrelated_appdata_out_of_scope(self):
        self.h.add_file(r"C:\Users\fixture\AppData\Roaming\OtherCo\Common\license.dat", "l")
        self.assertIn("scope", self.deny(Action("move", r"C:\Users\fixture\AppData\Roaming\OtherCo\Common", "r")))

    def test_bidi_target_denied(self):
        self.assertIn("path_form", self.deny(Action("move", "C:\\Users\\fixture\\AppData\\Local\\Chrome\\a\u202etxt.exe", "r")))


if __name__ == "__main__":
    unittest.main()
