"""Distribution media name evidence must stay narrower than a product name mention."""

import unittest

from uninstallerx.names import distribution_name_match


class DistributionNameMatchTests(unittest.TestCase):
    def test_versioned_media_and_installer_titles(self):
        names = {"ftkimager", "exterroftkimager"}
        for title in (
            "FTK Imager 8.2.0.iso",
            "FTK_Imager_v8.2.0_x64.ISO",
            "FTK Imager Setup 8.2.0.exe",
            "FTKImagerInstaller.msi",
            "FTK_IMAGER_8_2_0",  # volume label, with no file extension
            "Exterro FTK Imager 8.2.0.iso",
            "FTK Imager 8.2.0 (64-bit).iso",
            "FTK Imager Version 8.2.0.iso",
            "ＦＴＫ Ｉｍａｇｅｒ ８．２．０.iso",  # ordinary NFKC filename spelling
        ):
            with self.subTest(title=title):
                self.assertTrue(distribution_name_match(title, names))

    def test_mentions_and_prefix_collisions_are_not_media_evidence(self):
        names = {"ftkimager"}
        for title in (
            "FTK Imager review.iso",
            "FTK Imager tutorial 8.2.0.iso",
            "FTK Imager backup.iso",
            "FTK Imager 8.2.0 user guide.iso",
            "FTK Imager Version.iso",
            "FTK Imager Pro.iso",
            "FTK ImagerPro.iso",
            "FTK ImagerX64Plus.iso",
            "FTK Imager 8.2.0.iso.bak",
            "Other FTK Imager 8.2.0.iso",
            "FTK Imager.iso/other.iso",
            "FTK Imager!.iso",
            "Unrelated Installer 8.2.0.iso",
            "FTK Imager " + "7" * 230 + "review.iso",
        ):
            with self.subTest(title=title):
                self.assertFalse(distribution_name_match(title, names))

    def test_unsafe_and_weak_names_do_not_match(self):
        for title in (
            "FTK Imager\u200b 8.2.0.iso",
            "FTK Imager\n8.2.0.iso",
            "FTK Imager\u202eosi.0.2.8",
            "FTK Imager\x00.iso",
        ):
            with self.subTest(title=repr(title)):
                self.assertFalse(distribution_name_match(title, {"ftkimager"}))
        self.assertFalse(distribution_name_match("AB 8.2.0.iso", {"ab"}))
        self.assertFalse(distribution_name_match("FTK Imager.iso", {"ftk\u200bimager"}))
        self.assertFalse(distribution_name_match("FTK Imager.iso", set()))


if __name__ == "__main__":
    unittest.main()
