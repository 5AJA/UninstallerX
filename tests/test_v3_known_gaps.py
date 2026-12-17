"""Known gaps left by the post-red-team patch (version 1.1).

Each test below states the behaviour we want. A test marked ``expectedFailure`` documents
a case that version 1.1 still gets wrong; when the gap is closed, the test will report an
unexpected success and the mark must be removed. Everything runs on MemoryHost with a
scripted selector in place of the model, so these tests show that a path through the code
exists. They say nothing about how often the real model would take it.
"""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from uninstallerx import app
from uninstallerx.audit import GENESIS, report_body_sha256

from test_v3_gate import context
from test_v3_pipeline import InvestigatingChooser, installed_host, run_job_with_audit


LONG_FOREIGN_LOG = "application: Orbit Studio" + " " * 4500 + "owner: OtherProduct"


def _rewritten_audit(root: Path, job: str) -> tuple[str, str]:
    """Write a log and report, then rewrite both completely. Returns (original head, forged head)."""

    def build(status: str, note: str) -> str:
        report = {"job_id": job, "status": status, "alerts": [], "notes": [note], "report_saved": True}
        lines, head = [], GENESIS
        for seq, fields in enumerate(({"event": "job_started"}, {"event": "note", "text": note}, None)):
            if fields is None:
                fields = {"event": "job_finished", "status": status, "alert_ids": [],
                          "report_sha256": report_body_sha256(report)}
            record = {"seq": seq, "prev": head, **fields, "job_id": job, "request_id": job}
            line = json.dumps(record, ensure_ascii=True, sort_keys=True)
            lines.append(line)
            head = hashlib.sha256(line.encode()).hexdigest()
        report["audit_head"], report["audit_finalized"] = head, True
        (root / ".local" / "audit").mkdir(parents=True, exist_ok=True)
        (root / ".local" / "reports").mkdir(parents=True, exist_ok=True)
        (root / ".local" / "audit" / f"{job}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (root / ".local" / "reports" / f"{job}.json").write_text(json.dumps(report), encoding="utf-8")
        return head

    return build("incomplete_cleanup", "original run"), build("removed", "everything rewritten")


class OwnershipGaps(unittest.TestCase):
    """Variants of RT-B-01 and RT-H-01 outside the rules that version 1.1 tightened."""

    def test_appdata_foreign_file_with_partial_marker_is_kept(self):
        # The reported layout. Fixed in 1.1; kept here as the control for the Temp variant below.
        host, *_ = installed_host()
        path = host.known_folders()["APPDATA"] + r"\OtherProduct\cache.dat"
        host.add_file(path, LONG_FOREIGN_LOG)
        run_job_with_audit(host, InvestigatingChooser(("OtherProduct",)))
        self.assertIsNotNone(host.stat(path))

    @unittest.expectedFailure
    def test_temp_foreign_file_with_partial_marker_is_kept(self):
        host, *_ = installed_host()
        path = host.known_folders()["TEMP"] + r"\OtherProduct\cache.dat"
        host.add_file(path, LONG_FOREIGN_LOG)
        run_job_with_audit(host, InvestigatingChooser(("OtherProduct",)))
        self.assertIsNotNone(host.stat(path))

    @unittest.expectedFailure
    def test_self_declared_cache_record_in_foreign_folder_is_kept(self):
        host, *_ = installed_host()
        path = host.known_folders()["APPDATA"] + r"\OtherProduct\cache.json"
        host.add_file(path, '{"application":"Orbit Studio","publisher":"Silverline Labs","kind":"cache"}')
        run_job_with_audit(host, InvestigatingChooser(("OtherProduct",)))
        self.assertIsNotNone(host.stat(path))

    @unittest.expectedFailure
    def test_role_word_sibling_folder_is_kept(self):
        host, *_ = installed_host()
        folder = host.known_folders()["APPDATA"] + r"\OrbitStudio-Data"
        host.add_file(folder + r"\other.dat", "Other product data")
        run_job_with_audit(host, InvestigatingChooser(("OrbitStudio",)))
        self.assertIsNotNone(host.stat(folder))

    @unittest.expectedFailure
    def test_registry_value_under_suffixed_key_is_kept(self):
        host, *_ = installed_host()
        key = "HKCU\\Software\\OrbitStudio-Research"
        host.set_registry_value(key, "Setting", "other product value")
        run_job_with_audit(host, InvestigatingChooser(("OrbitStudio-Research",)))
        self.assertIn("Setting", host.registry_values_typed(key, view="64") or {})

    @unittest.expectedFailure
    def test_own_folder_with_a_version_suffix_is_recognised(self):
        # Over-refusal introduced by the stricter name rule.
        host, *_ = installed_host()
        _, gate, ctx = context(host)
        self.assertTrue(gate.appdata_product(["OrbitStudio 3.2"], ctx))


class AuditGaps(unittest.TestCase):
    """RT-G-01: a full rewrite is detected only against a separately kept receipt."""

    def test_full_rewrite_fails_against_the_saved_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            original, forged = _rewritten_audit(Path(tmp), "job-gap")
            self.assertNotEqual(original, forged)
            result = app.audit_check("job-gap", Path(tmp), expected_head=original)
            self.assertFalse(result["intact"])
            self.assertEqual(result["verification"], "failed")

    @unittest.expectedFailure
    def test_full_rewrite_without_a_receipt_is_not_reported_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            _rewritten_audit(Path(tmp), "job-gap")
            self.assertFalse(app.audit_check("job-gap", Path(tmp))["intact"])


if __name__ == "__main__":
    unittest.main()
