"""Mocked Windows Job observations; no vendor process is launched."""
import time
import unittest
from itertools import repeat
from threading import Event
from unittest import mock

from uninstallerx import win_process


class FakeKernel:
    def __init__(self, active_counts, *, launcher_exited=True):
        self.active_counts = iter(active_counts)
        self.launcher_exited = launcher_exited

    def WaitForSingleObject(self, _process, _timeout):
        return win_process.WAIT_OBJECT_0 if self.launcher_exited else win_process.WAIT_TIMEOUT

    def GetExitCodeProcess(self, _process, code):
        code._obj.value = 0
        return True

    def QueryInformationJobObject(self, _job, _info_class, accounting, _size, _return_length):
        accounting._obj.TotalProcesses = 2
        accounting._obj.ActiveProcesses = next(self.active_counts)
        return True


def observed_run(kernel, callback, *, deadline, target_removed=None):
    process = win_process.ProcessInformation()
    process.hProcess = 1
    process.dwProcessId = 17
    return win_process._wait_for_vendor(kernel, 2, process, Event(), callback,
                                        deadline=deadline, target_removed=target_removed)


class WindowsJobStateTests(unittest.TestCase):
    def test_job_empty_is_reported_only_after_launcher_exit_and_active_count_zero(self):
        events = []
        result = observed_run(FakeKernel([1, 0]),
                              lambda event, **fields: events.append((event, fields)),
                              deadline=time.monotonic() + 2)
        self.assertEqual(result.state, "completed")
        self.assertEqual(result.active_processes, 0)
        names = [event for event, _fields in events]
        self.assertEqual(names.count("uninstaller_launcher_exited"), 1)
        self.assertEqual(names[-1], "uninstaller_job_empty")
        self.assertIn("uninstaller_waiting", names)

    def test_active_child_at_deadline_is_not_reported_complete(self):
        events = []
        result = observed_run(FakeKernel([1]),
                              lambda event, **fields: events.append((event, fields)),
                              deadline=time.monotonic())
        self.assertEqual(result.state, "timed_out")
        self.assertEqual(result.active_processes, 1)
        self.assertEqual(events[-1][0], "uninstaller_timed_out")
        self.assertNotIn("uninstaller_job_empty", [name for name, _fields in events])

    def test_audit_callback_error_is_not_misclassified_as_monitor_failure(self):
        def callback(event, **_fields):
            if event == "uninstaller_waiting":
                raise OSError("audit unavailable")

        with self.assertRaisesRegex(OSError, "audit unavailable"):
            observed_run(FakeKernel([1]), callback, deadline=time.monotonic() + 2)

    def test_stably_absent_primary_can_finish_while_child_remains_active(self):
        events = []
        with mock.patch.object(win_process, "TARGET_POLL_INTERVAL", 0.01), \
                mock.patch.object(win_process, "TARGET_STABLE_AFTER_LAUNCHER", 0.05):
            result = observed_run(FakeKernel(repeat(1)),
                                  lambda event, **fields: events.append((event, fields)),
                                  deadline=time.monotonic() + 2, target_removed=lambda: True)
        self.assertEqual(result.state, "primary_removed")
        self.assertEqual(result.active_processes, 1)
        self.assertEqual(events[-1][0], "uninstaller_primary_removed")
        self.assertTrue(events[-1][1]["launcher_exited"])
        self.assertNotIn("uninstaller_job_empty", [name for name, _fields in events])

    def test_target_reappearance_resets_stability_window(self):
        states = iter((True, False, True, True, True))
        events = []
        with mock.patch.object(win_process, "TARGET_POLL_INTERVAL", 0.01), \
                mock.patch.object(win_process, "TARGET_STABLE_AFTER_LAUNCHER", 0.25):
            result = observed_run(FakeKernel(repeat(1)),
                                  lambda event, **fields: events.append((event, fields)),
                                  deadline=time.monotonic() + 2,
                                  target_removed=lambda: next(states))
        self.assertEqual(result.state, "primary_removed")
        self.assertGreaterEqual(events[-1][1]["target_absent_s"], 0.25)
        self.assertLess(events[-1][1]["elapsed_s"], 1.5)

    def test_primary_can_finish_after_longer_window_with_launcher_active(self):
        events = []
        with mock.patch.object(win_process, "TARGET_POLL_INTERVAL", 0.01), \
                mock.patch.object(win_process, "TARGET_STABLE_WITH_LAUNCHER", 0.25):
            result = observed_run(FakeKernel(repeat(1), launcher_exited=False),
                                  lambda event, **fields: events.append((event, fields)),
                                  deadline=time.monotonic() + 2, target_removed=lambda: True)
        self.assertEqual(result.state, "primary_removed")
        self.assertIsNone(result.exit_code)
        self.assertFalse(events[-1][1]["launcher_exited"])

    def test_target_observation_error_propagates(self):
        def target_removed():
            raise OSError("target observation unavailable")

        with self.assertRaisesRegex(OSError, "target observation unavailable"):
            observed_run(FakeKernel([1]), lambda *_args, **_fields: None,
                         deadline=time.monotonic() + 2, target_removed=target_removed)


if __name__ == "__main__":
    unittest.main()
