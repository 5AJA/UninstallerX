"""Non-destructive checks for the desktop job's persistent path log and model lifecycle."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx import app
from uninstallerx.app import LazyChooser, PathTrace
from uninstallerx import v3_pipeline


class PathTraceTests(unittest.TestCase):
    def test_ui_source_has_no_replacement_characters(self):
        source = Path(app.__file__).read_text(encoding="utf-8")
        self.assertNotIn("\ufffd", source)
        self.assertNotRegex(source, "[가-힣]", "program labels and messages must be in English")
        self.assertIn("Review items", source)
        self.assertIn("Restore v2 job…", source)

    def test_every_path_is_saved_and_pages_stay_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan" / "job-1.jsonl"
            trace = PathTrace(path)
            for index in range(481):
                trace.add({"kind": "path", "path": f"C:\\테스트\\item-{index}\nname", "stage": "residual"})
            first, pages, count = trace.page(0)
            middle, _, _ = trace.page(1)
            last, _, _ = trace.page(2)
            trace.close()

            saved = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual((pages, count), (3, 481))
            self.assertEqual(len(saved), 481)
            self.assertEqual(saved[-1]["path"], "C:\\테스트\\item-480\nname")
            self.assertEqual((len(first), len(middle), len(last)), (240, 240, 1))
            self.assertIn("item-0", first[0])
            self.assertIn("item-480", last[0])
            self.assertNotIn("\n", first[0], "a path must not add a fake display row")

    def test_run_once_persists_every_pipeline_path_event(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events = []
            fake_host = types.ModuleType("uninstallerx.winhost")
            fake_host.WindowsHost = lambda _root: object()

            class FakePipeline:
                def __init__(self, _chooser, *, progress, **_kwargs):
                    self.progress = progress

                def run(self, _request, _host, _approver, _audit, job_id, **_kwargs):
                    for index in range(500):
                        self.progress({"kind": "path", "path": f"C:\\scan\\{index}", "stage": "residual"})
                    return {"job_id": job_id, "finished": True, "status": "blocked",
                            "method": "test", "actions": [], "notes": []}

            with patch.dict(sys.modules, {"uninstallerx.winhost": fake_host}), patch.object(
                    v3_pipeline, "V3Pipeline", FakePipeline):
                report = app.run_once("test", lambda _req: False, apply=False, use_model=True,
                                      root=root, event_callback=events.append)
            saved = [json.loads(line) for line in Path(report["path_log"]).read_text(
                encoding="utf-8").splitlines()]
            self.assertEqual(report["paths_logged"], 500)
            self.assertEqual(len(saved), 500)
            self.assertEqual(saved[-1]["path"], "C:\\scan\\499")
            self.assertEqual(sum(event["kind"] == "path" for event in events), 500)

    def test_applied_job_refuses_diagnostic_no_model_mode(self):
        with self.assertRaisesRegex(ValueError, "require the pinned local model"):
            app.run_once("test", lambda _req: True, apply=True, use_model=False)


class WindowBrandingTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "requires the Windows taskbar window API")
    def test_v1_icon_is_set_on_tk_outer_window(self):
        import ctypes
        from ctypes import wintypes
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        try:
            root.update()
            self.assertTrue(app._set_windows_taskbar_icon(root, app.app_root() / "img" / "logo.ico"))
            user32 = ctypes.windll.user32
            user32.GetParent.argtypes = [wintypes.HWND]
            user32.GetParent.restype = wintypes.HWND
            user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.SendMessageW.restype = wintypes.LPARAM
            outer = user32.GetParent(root.winfo_id())
            self.assertNotEqual(user32.SendMessageW(outer, 0x7F, 0, 0), 0)  # WM_GETICON / ICON_SMALL
            self.assertNotEqual(user32.SendMessageW(outer, 0x7F, 1, 0), 0)  # WM_GETICON / ICON_BIG
        finally:
            root.destroy()


class ModelLifecycleTests(unittest.TestCase):
    def test_required_model_can_restart_without_resetting_active_time(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "docs").mkdir()
            (root / "docs" / "model-manifest.json").write_text(json.dumps({
                "model": {"file": "m.gguf", "sha256": "00"},
                "runtime": {"release": "b1"},
                "serving": {"context_tokens": 4096, "threads": 4,
                            "max_tokens": 64, "max_model_seconds": 600},
            }), encoding="utf-8")
            starts, stops = [], []

            class FakeServer:
                def __init__(self, *args):
                    self.url, self.api_key = "http://127.0.0.1:1", "key"

                def start(self, **kwargs):
                    starts.append(kwargs)

                def stop(self):
                    stops.append(True)

            class FakeChooser:
                def __init__(self, *args, **kwargs):
                    self.last_call = None

            with patch("uninstallerx.runtime.ManagedServer", FakeServer), patch(
                    "uninstallerx.model.LlamaChooser", FakeChooser):
                chooser = LazyChooser(root)
                chooser.start_required()
                chooser.close()
                first_elapsed = chooser.model_active_seconds
                chooser.start_required()
                chooser.close()

            self.assertEqual((len(starts), len(stops)), (2, 2))
            self.assertGreaterEqual(chooser.model_active_seconds, first_elapsed)


if __name__ == "__main__":
    unittest.main()
