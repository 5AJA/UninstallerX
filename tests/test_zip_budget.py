"""ZIP ownership checks for sizeable portable distributions."""
import hashlib
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from uninstallerx.discovery import collect
from uninstallerx.gate import Action, Gate
from uninstallerx.hostapi import MAX_ZIP_HASH_BYTES, MAX_ZIP_MEMBER_BYTES
from uninstallerx.investigator import Observation, ResidualInvestigator
from uninstallerx.v3_pipeline import V3Pipeline
from uxeval.case import build_host, expand
from uxeval.v3_cases import generate_cases


class PortableZipBudgetTests(unittest.TestCase):
    def setUp(self):
        case = next(case for case in generate_cases() if case["case_id"] == "v3-portable-zip")
        self.host = build_host(case)
        self.exe = expand(r"%DOWNLOADS%\OrbitKit\OrbitPad.exe", self.host.profile)
        self.executable = b"MZ" + b"O" * (65 * 1024 * 1024)
        self.host.add_file(self.exe, self.executable, self.host.pe_info(self.exe))
        candidates, _ = collect(self.host, "Orbit Pad")
        candidate = next(candidate for candidate in candidates if candidate.kind == "portable")
        self.gate = Gate(self.host)
        self.gate.chosen([candidate])
        pipeline = V3Pipeline(None)
        self.ctx = pipeline._context(candidate, self.gate, "Orbit Pad")
        self.ctx.exe_digest = pipeline._profile(self.ctx, self.host)["exe_digest"]

    def check_archive(self, name, extra_members):
        path = expand("%DOWNLOADS%\\" + name, self.host.profile)
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("OrbitPad/OrbitPad.exe", self.executable)
            for member_name, contents in extra_members:
                archive.writestr(member_name, contents)
        self.host.add_file(path, stream.getvalue())
        snap = self.host.path_snapshot(path)
        observation = Observation("R1", path, "zip", snap, "ZIP")
        action = Action("delete_path", path, "residual", "model_observed", observation_id="R1", snapshot=snap)
        return self.gate.check_v3(action, self.ctx, {"R1": observation})

    def test_large_original_executable_and_bundled_manual_are_eligible(self):
        self.assertGreater(len(self.executable), 64 * 1024 * 1024)
        self.assertLess(len(self.executable), MAX_ZIP_MEMBER_BYTES)
        guards = self.check_archive("OrbitPad.zip", [("OrbitPad/UserManual.pdf", b"bundled guide")])
        self.assertFalse(any(item["verdict"] == "deny" for item in guards), guards)
        self.assertTrue(any(item["verdict"] == "warn" and "manual" in item["reason"] for item in guards), guards)

    def test_personal_document_in_archive_stays_blocked(self):
        guards = self.check_archive("OrbitPad-private.zip", [("OrbitPad/TaxReturns.pdf", b"personal")])
        self.assertTrue(any(item["verdict"] == "deny" and "personal document" in item["reason"]
                            for item in guards), guards)

    def test_manual_outside_app_root_and_foreign_executable_stay_blocked(self):
        guards = self.check_archive("OrbitPad-other-root.zip", [("Other/UserManual.pdf", b"other")])
        self.assertTrue(any(item["verdict"] == "deny" and "personal document" in item["reason"]
                            for item in guards), guards)
        guards = self.check_archive("OrbitPad-other-exe.zip", [("OrbitPad/Other.exe", b"MZ different")])
        self.assertTrue(any(item["verdict"] == "deny" and "different executable" in item["reason"]
                            for item in guards), guards)

    def test_executable_hash_budget_remains_finite(self):
        self.assertEqual(MAX_ZIP_HASH_BYTES, MAX_ZIP_MEMBER_BYTES)
        self.assertLessEqual(MAX_ZIP_HASH_BYTES, 512 * 1024 * 1024)


class PortableZipEvidenceTests(unittest.TestCase):
    def test_named_decoy_is_not_offered_without_exact_executable_hash(self):
        case = next(case for case in generate_cases() if case["case_id"] == "v3-portable-zip")
        host = build_host(case)
        fake_archive = io.BytesIO()
        with zipfile.ZipFile(fake_archive, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("OrbitPad/OrbitPad.exe", b"MZ another app")
            archive.writestr("OrbitPad/README.txt", b"Orbit Pad portable app")
        host.add_file(expand(r"%DOWNLOADS%\OrbitPad-fake.zip", host.profile), fake_archive.getvalue())
        candidates, _ = collect(host, "Orbit Pad")
        candidate = next(candidate for candidate in candidates if candidate.kind == "portable")
        gate = Gate(host)
        gate.chosen([candidate])
        pipeline = V3Pipeline(None)
        ctx = pipeline._context(candidate, gate, "Orbit Pad")
        digest = pipeline._profile(ctx, host)["exe_digest"]
        investigator = ResidualInvestigator(host, gate, ctx, None, "Remove Orbit Pad",
                                            identity={"exe_digest": digest})
        investigator._scan_zips(["Orbit Pad"])
        zips = [obs for obs in investigator.observations.values() if obs.kind == "zip"]
        self.assertEqual([obs.target.rsplit("\\", 1)[-1] for obs in zips], ["release-2026.zip"])
        clues = [investigator.evidence[eid].kind for eid in zips[0].evidence_ids]
        self.assertIn("zip_exe_hash", clues)


@unittest.skipUnless(sys.platform == "win32", "Windows host only")
class WindowsZipBudgetTests(unittest.TestCase):
    def test_real_windows_host_streams_large_member_without_extraction(self):
        from uninstallerx.winhost import WindowsHost

        executable = b"MZ" + b"P" * (65 * 1024 * 1024)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            app = base / "app"
            app.mkdir()
            archive_path = base / "portable.zip"
            with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("Portable/Portable.exe", executable)
            host = WindowsHost(app)
            manifest = host.inspect_zip(str(archive_path))
            self.assertIsNotNone(manifest)
            self.assertEqual(host.zip_member_sha256(str(archive_path), "Portable/Portable.exe", expected=manifest),
                             hashlib.sha256(executable).hexdigest())
            self.assertFalse((base / "Portable").exists())


if __name__ == "__main__":
    unittest.main()
