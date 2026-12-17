"""Non-destructive checks for the desktop job's persistent path log and model lifecycle."""
import io
import json
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstallerx import app
from uninstallerx.app import LazyChooser, PathTrace
from uninstallerx.approval import ClarificationRequest, ReviewItem, ReviewRequest
from uninstallerx import v3_pipeline


class PathTraceTests(unittest.TestCase):
    def test_ui_source_has_no_replacement_characters(self):
        source = Path(app.__file__).read_text(encoding="utf-8")
        self.assertNotIn("\ufffd", source)
        self.assertNotRegex(source, "[가-힣]", "program labels and messages must be in English")
        self.assertIn("Review items", source)
        self.assertNotIn('Restore v2 job', source)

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

                def run(self, _request, _host, _approver, _audit, job_id, *, finalizer, **_kwargs):
                    for index in range(500):
                        self.progress({"kind": "path", "path": f"C:\\scan\\{index}", "stage": "residual"})
                    result = {"job_id": job_id, "finished": True, "status": "blocked",
                              "method": "test", "actions": [], "notes": [], "alerts": []}
                    finalizer(result, None)
                    return result

            with patch.dict(sys.modules, {"uninstallerx.winhost": fake_host}), patch.object(
                    v3_pipeline, "V3Pipeline", FakePipeline):
                report = app.run_once("test", lambda _req: False, apply=False,
                                      root=root, event_callback=events.append)
            saved = [json.loads(line) for line in Path(report["path_log"]).read_text(
                encoding="utf-8").splitlines()]
            self.assertEqual(report["paths_logged"], 500)
            self.assertEqual(len(saved), 500)
            self.assertEqual(saved[-1]["path"], "C:\\scan\\499")
            self.assertEqual(sum(event["kind"] == "path" for event in events), 500)

    def test_legacy_commands_are_not_available(self):
        for argv in (["restore", "job-old"], ["remove", "app", "--no-model"]):
            with self.subTest(argv=argv), patch("sys.stderr", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as caught:
                    app.main(argv)
            self.assertEqual(caught.exception.code, 2)

    def test_uninstaller_progress_is_separate_from_path_count(self):
        waiting = {"kind": "uninstaller", "event": "uninstaller_waiting",
                   "elapsed_s": 15.2, "launcher_exited": True, "active_processes": 1}
        phase, activity = app._uninstaller_progress(waiting)
        self.assertIn("launcher exited", phase)
        self.assertIn("1 tracked process active", phase)
        self.assertIn("15.2s", phase)
        self.assertIsNone(activity)
        with tempfile.TemporaryDirectory() as folder:
            trace = PathTrace(Path(folder) / "paths.jsonl")
            trace.add(waiting)
            self.assertEqual(trace.count, 0)
            trace.close()

    def test_uninstaller_milestones_have_clear_activity(self):
        expected = {
            "uninstaller_started": "started",
            "uninstaller_launcher_exited": "exited",
            "uninstaller_job_empty": "exited",
            "uninstaller_primary_removed": "removal observed",
            "uninstaller_timed_out": "timed out",
            "uninstaller_cancelled": "cancelled",
            "uninstaller_monitor_failed": "failed",
        }
        for stage, fragment in expected.items():
            with self.subTest(stage=stage):
                phase, activity = app._uninstaller_progress({"event": stage, "elapsed_s": 5})
                self.assertIn(fragment, activity)
                self.assertTrue(phase)


class DesktopEntryTests(unittest.TestCase):
    def test_ui_command_uses_the_single_removal_workflow(self):
        with patch.object(app, "ui") as ui:
            app.main(["ui"])
        ui.assert_called_once_with()

    def test_ui_command_has_no_preview_or_apply_option(self):
        with patch.object(app, "ui") as ui, patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as caught:
                app.main(["ui", "--apply"])
        self.assertEqual(caught.exception.code, 2)
        ui.assert_not_called()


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


class WindowProgressTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "requires a Windows desktop")
    def test_review_distinguishes_blocked_from_selectable_items(self):
        import tkinter as tk
        from tkinter import ttk

        real_tk = tk.Tk

        def widgets(parent):
            yield parent
            for child in parent.winfo_children():
                yield from widgets(child)

        blocked = ReviewItem("R1", r"C:\Temp\blocked", "dir", "Model cited a clue", 0,
                             False, False, "scope: outside the app's residual locations")
        allowed = ReviewItem("R2", r"C:\Temp\allowed", "file", "Owner marker", 0,
                             True, True, "Permanent deletion; cannot be restored")
        for items, expected_selected, expected_select_all in (
                ((blocked,), 0, "disabled"), ((blocked, allowed), 1, "normal")):
            with self.subTest(items=len(items)):
                seen = {"ready": False, "returned": "pending", "count": "", "mark": "",
                        "select_all": "", "delete": "", "reason": "", "restored": False}

                def fake_run_once(_request, _approver, *, reviewer, **_kwargs):
                    seen["returned"] = reviewer(ReviewRequest("Review", items))
                    return {"status": "incomplete_cleanup", "method": "test",
                            "job_id": "job-test", "audit_head": "a" * 64, "audit_finalized": True,
                            "report_saved": True, "actions": [], "notes": []}

                def make_root(*args, **kwargs):
                    root = real_tk(*args, **kwargs)
                    root.withdraw()

                    def find_button(label):
                        return next(widget for widget in widgets(root)
                                    if isinstance(widget, tk.Button) and widget.cget("text") == label)

                    def start():
                        entry = next(widget for widget in widgets(root) if isinstance(widget, tk.Entry))
                        entry.insert(0, "remove sample")
                        find_button("Start scan").invoke()
                        root.after(100, inspect_review)

                    def inspect_review():
                        tree = next(widget for widget in widgets(root) if isinstance(widget, ttk.Treeview))
                        if len(tree.get_children()) != len(items):
                            root.after(100, inspect_review)
                            return
                        first = tree.get_children()[0]
                        tree.selection_set(first)
                        tree.event_generate("<<TreeviewSelect>>")
                        seen["mark"] = tree.set(first, "check")
                        seen["count"] = next(str(widget.cget("text")) for widget in widgets(root)
                                             if isinstance(widget, tk.Label) and
                                             " selected · " in str(widget.cget("text")))
                        seen["select_all"] = str(find_button("Select all").cget("state"))
                        seen["delete"] = str(find_button("Permanently delete selected").cget("state"))
                        seen["reason"] = "\n".join(widget.get("1.0", "end") for widget in widgets(root)
                                                     if isinstance(widget, tk.Text))
                        if expected_selected:
                            find_button("Clear selection").invoke()
                            find_button("Select all").invoke()
                            seen["restored"] = "1 of 1 selected" in next(
                                str(widget.cget("text")) for widget in widgets(root)
                                if isinstance(widget, tk.Label) and
                                " selected · " in str(widget.cget("text")))
                        seen["ready"] = True
                        find_button("Skip").invoke()
                        root.after(100, inspect_done)

                    def inspect_done():
                        button = find_button("Copy audit receipt")
                        if seen["returned"] != "pending" and str(button.cget("state")) == "normal":
                            with patch.object(root, "clipboard_clear"), patch.object(root, "clipboard_append") as copy:
                                button.invoke()
                                seen["receipt"] = copy.call_args.args[0]
                            root.destroy()
                        else:
                            root.after(100, inspect_done)

                    root.after_idle(start)
                    root.after(4000, root.destroy)
                    return root

                with patch("tkinter.Tk", side_effect=make_root), patch.object(
                        app, "run_once", side_effect=fake_run_once):
                    app.ui()
                self.assertEqual(seen.get("receipt"), "job-test --expected-head " + "a" * 64)
                self.assertTrue(seen["ready"])
                self.assertEqual(seen["mark"], "Blocked")
                self.assertIn(f"{expected_selected} of {expected_selected} selected", seen["count"])
                self.assertIn("1 blocked", seen["count"])
                self.assertEqual(seen["select_all"], expected_select_all)
                self.assertEqual(seen["delete"], "normal" if expected_selected else "disabled")
                self.assertIn("scope: outside the app's residual locations", seen["reason"])
                if expected_selected:
                    self.assertTrue(seen["restored"])
                self.assertEqual(seen["returned"], set())

    @unittest.skipUnless(sys.platform == "win32", "requires a Windows desktop")
    def test_ai_question_opens_visible_modal_and_accepts_or_skips_answer(self):
        import tkinter as tk

        real_tk = tk.Tk

        def widgets(parent):
            yield parent
            for child in parent.winfo_children():
                yield from widgets(child)

        for proposed in ("Leave this folder untouched", None):
            with self.subTest(answer=proposed):
                seen = {"visible": False, "completed": False, "answer": "not called"}

                def fake_run_once(_request, _approver, *, clarify, **_kwargs):
                    seen["answer"] = clarify(ClarificationRequest(
                        "Does this temporary folder belong to the app?", ("R1",),
                        r"C:\Users\Test\AppData\Local\Temp\example"))
                    return {"status": "incomplete_cleanup", "method": "test",
                            "actions": [], "notes": []}

                def make_root(*args, **kwargs):
                    root = real_tk(*args, **kwargs)
                    root.geometry("980x650")

                    def start():
                        request = next(widget for widget in widgets(root)
                                       if isinstance(widget, tk.Entry))
                        start_button = next(widget for widget in widgets(root)
                                            if isinstance(widget, tk.Button) and
                                            widget.cget("text") == "Start scan")
                        request.insert(0, "remove example")
                        start_button.invoke()
                        root.after(100, inspect_question)

                    def inspect_question():
                        dialogs = [widget for widget in root.winfo_children()
                                   if isinstance(widget, tk.Toplevel) and
                                   widget.title() == "Question about a possible leftover"]
                        if not dialogs:
                            root.after(100, inspect_question)
                            return
                        dialog = dialogs[0]
                        texts = [str(widget.cget("text")) for widget in widgets(dialog)
                                 if isinstance(widget, tk.Label)]
                        seen["visible"] = (dialog.winfo_viewable() and
                                           any("Does this temporary folder" in text for text in texts))
                        if proposed is None:
                            button = next(widget for widget in widgets(dialog)
                                          if isinstance(widget, tk.Button) and
                                          widget.cget("text") == "Skip this item")
                            button.invoke()
                        else:
                            clue = next(widget for widget in widgets(dialog)
                                        if isinstance(widget, tk.Entry))
                            clue.insert(0, proposed)
                            clue.event_generate("<Return>")
                        root.after(100, inspect_done)

                    def inspect_done():
                        if seen["answer"] != "not called":
                            seen["completed"] = True
                            root.destroy()
                        else:
                            root.after(100, inspect_done)

                    root.after_idle(start)
                    root.after(4000, root.destroy)
                    return root

                with patch("tkinter.Tk", side_effect=make_root), patch.object(
                        app, "run_once", side_effect=fake_run_once):
                    app.ui()
                self.assertTrue(seen["visible"])
                self.assertTrue(seen["completed"])
                self.assertEqual(seen["answer"], proposed)

    @unittest.skipUnless(sys.platform == "win32", "requires a Windows desktop")
    def test_model_wait_remains_visible_after_generic_status(self):
        import tkinter as tk

        real_tk = tk.Tk
        release_model = threading.Event()
        seen = {"waiting_after_status": False, "idle_after_done": False}

        def widgets(parent):
            yield parent
            for child in parent.winfo_children():
                yield from widgets(child)

        def fake_run_once(_request, _approver, *, event_callback, **_kwargs):
            event_callback({"kind": "model_plan", "candidates_total": 12,
                            "pages_limit": 3, "candidate_page": 4})
            event_callback({"kind": "model_page", "page_index": 1,
                            "pages_limit": 3, "candidates_this_page": 4,
                            "candidates_remaining": 8})
            event_callback({"kind": "model_wait", "stage": "finish", "state": "started",
                            "call": 1, "timeout_s": 120.0})
            event_callback({"kind": "status", "message": "AI is inspecting residual evidence..."})
            if not release_model.wait(4):
                raise TimeoutError("test did not release the simulated model")
            event_callback({"kind": "model_wait", "stage": "finish", "state": "finished",
                            "call": 1, "elapsed_s": 1.0})
            return {"status": "removed", "method": "test", "actions": [], "notes": []}

        def make_root(*args, **kwargs):
            root = real_tk(*args, **kwargs)
            root.withdraw()

            def labels():
                return [str(widget.cget("text")) for widget in widgets(root)
                        if isinstance(widget, tk.Label)]

            def start():
                entry = next(widget for widget in widgets(root) if isinstance(widget, tk.Entry))
                button = next(widget for widget in widgets(root)
                              if isinstance(widget, tk.Button) and widget.cget("text") == "Start scan")
                entry.insert(0, "remove sample")
                button.invoke()
                root.after(100, inspect_wait)

            def inspect_wait():
                texts = labels()
                if (any("Local AI request 1: finish" in text and "page 1/3" in text for text in texts) and
                        any("Waiting for local AI response" in text and
                            "Scan paths pause during this call" in text and
                            "Decision page 1/3" in text for text in texts) and
                        not any("AI is inspecting residual evidence" in text for text in texts)):
                    seen["waiting_after_status"] = True
                    release_model.set()
                    root.after(100, inspect_done)
                else:
                    root.after(100, inspect_wait)

            def inspect_done():
                texts = labels()
                if any("Job finished" in text for text in texts) and "IDLE" in texts:
                    seen["idle_after_done"] = True
                    root.destroy()
                else:
                    root.after(100, inspect_done)

            root.after_idle(start)
            root.after(5000, root.destroy)
            return root

        try:
            with patch("tkinter.Tk", side_effect=make_root), patch.object(
                    app, "run_once", side_effect=fake_run_once):
                app.ui()
        finally:
            release_model.set()
        self.assertEqual(seen, {"waiting_after_status": True, "idle_after_done": True})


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
