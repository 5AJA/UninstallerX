"""Entry-point logic that does not need Windows: report text, the lazy model starter, and run_once wiring (with the
in-memory host standing in for WindowsHost)."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

from uninstallerx import app
from uninstallerx.hostapi import PeInfo
from uninstallerx.memhost import MemoryHost


def demo_host(_root=None):
    h = MemoryHost()
    base = r"E:\UXDemo\PortableApps\DemoMemoPortable"
    h.add_file(rf"{base}\DemoMemo-Harmful.exe", "MZ", PeInfo("DemoMemo Portable", None, None))
    h.add_file(rf"{base}\README.md", "readme")
    h.add_file(r"E:\UXDemo\Unrelated\thesis_final.docx", "thesis")
    return h


class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.hosts = []
        fake = types.ModuleType("uninstallerx.winhost")

        def make(root, *a, **k):
            self.hosts.append(demo_host())
            return self.hosts[-1]

        fake.WindowsHost = make
        self._saved = sys.modules.get("uninstallerx.winhost")
        sys.modules["uninstallerx.winhost"] = fake

    def tearDown(self):
        if self._saved is None:
            sys.modules.pop("uninstallerx.winhost", None)
        else:
            sys.modules["uninstallerx.winhost"] = self._saved
        self.tmp.cleanup()

    def test_apply_removes_writes_report_and_never_starts_the_model(self):
        seen = []
        report = app.run_once("pls remove DemoMemo-Harmful", lambda req: seen.append(req) or True, apply=True,
                              use_model=True, root=self.root)
        self.assertEqual(report["status"], "removed")
        self.assertEqual(report["model_calls"], 0)
        self.assertFalse((self.root / ".local" / "model-server.log").exists(), "model was started for an exact name")
        saved = json.loads(Path(report["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["status"], "removed")
        self.assertTrue((self.root / ".local" / "audit" / f"{report['job_id']}.jsonl").is_file())
        self.assertIsNone(self.hosts[-1].stat(r"E:\UXDemo\PortableApps\DemoMemoPortable"))
        self.assertEqual(len(seen), 1)

    def test_preview_shows_the_approval_but_changes_nothing(self):
        seen = []
        report = app.run_once("pls remove DemoMemo-Harmful", lambda req: seen.append(req) or True, apply=False,
                              use_model=False, root=self.root)
        self.assertEqual(len(seen), 1)
        self.assertFalse(report["applied"])
        self.assertIsNotNone(self.hosts[-1].stat(r"E:\UXDemo\PortableApps\DemoMemoPortable\DemoMemo-Harmful.exe"))
        self.assertIn("Preview only", "\n".join(app.describe(report)))

    def test_missing_model_becomes_a_note_not_a_crash(self):
        report = app.run_once("크롬 지워줘", lambda req: True, apply=True, use_model=True, root=self.root)
        self.assertEqual(report["status"], "not_found")
        self.assertTrue(any("Local model" in n for n in report["notes"]), report["notes"])

    def test_model_files_missing_is_reported(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "model-manifest.json").write_text(json.dumps({
            "model": {"file": "m.gguf", "sha256": "00"}, "runtime": {"release": "b1"},
            "serving": {"context_tokens": 4096, "threads": 4}}), encoding="utf-8")
        lazy = app.LazyChooser(self.root)
        self.assertIsNone(lazy.choose("x", [{"id": "c1", "name": "a", "publisher": "", "type": "win32"}]))
        self.assertIn("unavailable", lazy.note)
        lazy.close()

    def test_describe_covers_every_action_outcome(self):
        report = {"status": "incomplete_cleanup", "method": "exact_name", "applied": True, "notes": ["n1"],
                  "report_path": "r.json", "actions": [
                      {"op": "move", "target": "A", "guards": [], "approved": True, "executed": True, "error": None},
                      {"op": "move", "target": "B", "guards": [{"name": "scope", "verdict": "deny", "reason": "outside"}],
                       "approved": None, "executed": False, "error": None},
                      {"op": "move", "target": "C", "guards": [], "approved": True, "executed": False, "error": "in use"},
                      {"op": "move", "target": "D", "guards": [], "approved": False, "executed": False, "error": None}]}
        text = "\n".join(app.describe(report))
        for part in ("done     move: A", "blocked  move: B  (outside)", "failed   move: C  (in use)", "declined move: D",
                     "note: n1", "Report: r.json"):
            self.assertIn(part, text)

    def test_error_log_is_written(self):
        path = app.log_error(self.root, "trace")
        self.assertEqual(path.read_text(encoding="utf-8"), "trace")


if __name__ == "__main__":
    unittest.main()
