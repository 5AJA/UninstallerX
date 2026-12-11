"""Resource limits and overlapping review footprints in the v3 pipeline."""

import time
import unittest
from types import SimpleNamespace

from uninstallerx.investigator import Observation
from uninstallerx.v3_pipeline import V3Pipeline


class AvailabilityTests(unittest.TestCase):
    def test_overlapping_children_do_not_double_count_physical_limit(self):
        class AllowingGate:
            def check_v3(self, *_args):
                return [{"name": "test", "verdict": "allow", "reason": "fixture"}]

            def count_change(self):
                pass

        class RecordingHost:
            def __init__(self):
                self.deleted = []

            def delete_path_permanent(self, path, _snapshot):
                self.deleted.append(path)

        class RecordingAudit:
            def write(self, *_args, **_kwargs):
                return "head"

        roots = (r"C:\AppData\Orbit\One", r"C:\AppData\Orbit\Two",
                 r"C:\AppData\Orbit\Three")
        sizes = (4000, 4000, 2000)
        entries = []
        gate = AllowingGate()
        context = object()
        for index, (root, size) in enumerate(zip(roots, sizes), 1):
            parent = Observation(f"R{index}P", root, "dir",
                                 SimpleNamespace(entry_count=size), "LOCALAPPDATA")
            child = Observation(f"R{index}C", root + r"\owned.bin", "file",
                                SimpleNamespace(entry_count=1), "LOCALAPPDATA")
            entries.extend(((parent, context, gate), (child, context, gate)))
        reviewed = []

        def review(request):
            reviewed.extend(request.items)
            return {item.id for item in request.items if item.allowed}

        pipeline = V3Pipeline(None)
        pipeline._reviewer = review
        report = {"notes": [], "alerts": [], "actions": [], "investigation": {"limited": []}}
        host = RecordingHost()
        complete = pipeline._review_and_delete(entries, host, lambda _req: True,
                                               RecordingAudit(), "job-overlap", report,
                                               time.monotonic())
        self.assertTrue(complete)
        self.assertEqual(len(reviewed), 6)
        self.assertTrue(all(item.allowed for item in reviewed))
        self.assertEqual(host.deleted, list(roots))
        self.assertNotIn("physical_deletions", report["investigation"]["limited"])


if __name__ == "__main__":
    unittest.main()
