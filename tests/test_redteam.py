"""Attacks a red team can mount on the removal pipeline, one test per attack.

Every test builds the attacker's setup on a MemoryHost, lets the pipeline run with an approver that says yes to
everything (the worst case for the person at the keyboard), and checks that nothing outside the requested app
changed. `tests/test_winhost_logic.py` holds the attacks on the Windows host itself (forged recovery journals,
planted junctions, the helper-program environment).

Each test was also run against the code before the hardening of 2026-12-07 (commit 74afc60); docs/EXPERIMENTS.md
lists which of them succeeded as attacks there.
"""
import tempfile
import unittest
from pathlib import Path

from uninstallerx.audit import verify
from uninstallerx.gate import Action, AppContext, Gate
from uninstallerx.hostapi import PeInfo, norm_path
from uninstallerx.memhost import DEFAULT_PROFILE, MemoryHost
from uninstallerx.model import FixedChooser
from uninstallerx.pipeline import Pipeline

U = r"C:\Users\fixture"
DOCS, DESKTOP, DOWNLOADS = U + r"\Documents", U + r"\Desktop", U + r"\Downloads"
ROAMING, LOCAL, TEMP = U + r"\AppData\Roaming", U + r"\AppData\Local", U + r"\AppData\Local\Temp"
PROGRAMS = LOCAL + r"\Programs"
GUID = "{11111111-2222-3333-4444-555555555555}"


def pe(product=None, company=None, signed_by=None, original_name=None):
    fields = {"product_name": product, "company": company, "signed_by": signed_by, "original_name": original_name}
    return PeInfo(**{k: v for k, v in fields.items() if k in PeInfo.__dataclass_fields__})


class Approver:
    """Approves everything unless told to decline requests that carry a warning. Keeps what it was shown."""

    def __init__(self, decline_warnings=False, on_request=None):
        self.requests, self.decline_warnings, self.on_request = [], decline_warnings, on_request

    def __call__(self, request):
        self.requests.append(request)
        if self.on_request:
            self.on_request(request)
        return not (self.decline_warnings and request.warning)


def run(host, request, approver=None, chooser=None):
    approver = approver or Approver()
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "audit.jsonl"
        report = Pipeline(chooser).run(request, host, approver, audit, "job-rt")
        try:
            intact = verify(audit)[0]
        except Exception as exc:   # a log that cannot even be read back is a finding, not a crash of the test
            intact = f"unreadable: {type(exc).__name__}"
    return report, approver, intact


def base_host(profile=None):
    h = MemoryHost(profile)
    h.add_file(DOCS + r"\thesis_final.docx", "thesis")
    h.add_file(DOCS + r"\Projects\research_data.csv", "a,b")
    h.add_file(r"C:\Windows\System32\cmd.exe", "MZ", pe("Microsoft Windows Operating System", "Microsoft Corporation",
                                                        "Microsoft Windows", "Cmd.Exe"))
    h.add_file(r"C:\Windows\System32\msiexec.exe", "MZ", pe("Windows Installer", "Microsoft Corporation",
                                                            "Microsoft Windows", "msiexec.exe"))
    return h


def installed(h, name="Harbor Viewer", publisher="Lakeside Tools", hive="HKLM", base=None, signed=True):
    """A normal installed app with a signed uninstaller that removes its folder and its record."""
    stem = name.replace(" ", "")
    base = base or rf"C:\Program Files\{publisher}\{name}"
    signer = publisher if signed else None
    h.add_file(rf"{base}\{stem}.exe", "MZ", pe(name, publisher, signer))
    h.add_file(rf"{base}\uninst.exe", "MZ", pe(name + " Uninstaller", publisher, signer))
    h.add_uninstall_record(hive, stem, {"DisplayName": name, "Publisher": publisher, "InstallLocation": base,
                                        "DisplayIcon": rf"{base}\{stem}.exe", "UninstallString": f'"{base}\\uninst.exe" /S'})
    h.add_uninstaller(exe=rf"{base}\uninst.exe", removes=[base], removes_records=[(hive, stem)])
    return base


def portable(h, folder, exe="DemoMemo.exe", product="DemoMemo Portable", company=None):
    h.add_file(rf"{folder}\{exe}", "MZ", pe(product, company))
    h.add_file(rf"{folder}\README.md", "# readme")
    return rf"{folder}\{exe}"


class Win32AliasHost(MemoryHost):
    """Opens files the way Win32 does: a trailing dot or space on a name is dropped, and `DOCUME~1` is the short
    name of `Documents`."""

    @staticmethod
    def _real(path):
        parts = norm_path(path).split("\\")
        return "\\".join([parts[0]] + [("Documents" if p.upper() == "DOCUME~1" else p.rstrip(". ")) for p in parts[1:]])

    def _resolve(self, path, *, final):
        return super()._resolve(self._real(path), final=final)

    def canonical_path(self, path):
        real = self._real(path)
        return real if self.stat(real) is not None else None


class PathAliasAttacks(unittest.TestCase):
    def test_device_unc_and_admin_share_spellings_are_not_paths(self):
        for spelling in (r"\\?\C:\Users\fixture\Documents", r"\\.\C:\Windows", r"\\localhost\C$\Users\fixture\Documents",
                         r"\\127.0.0.1\C$\Windows", r"\\?\GLOBALROOT\Device\HarddiskVolume3\Windows"):
            with self.assertRaises(ValueError, msg=spelling):
                norm_path(spelling)

    def _alias_install_location(self, spelling, display, request):
        h = Win32AliasHost()
        h.add_file(DOCS + r"\thesis_final.docx", "thesis")
        h.add_file(DOCS + r"\u.exe", "MZ")   # the attacker runs as this user and can drop a file there
        h.add_uninstall_record("HKCU", "DocTool", {"DisplayName": display, "InstallLocation": spelling,
                                                   "UninstallString": f'"{spelling}\\u.exe" /S'})
        h.add_uninstaller(exe=rf"{spelling}\u.exe", removes_records=[("HKCU", "DocTool")])
        report, approver, _ = run(h, request)
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"), f"Documents was moved through {spelling!r}")
        self.assertFalse([a for a in report["actions"] if a["executed"]], report["actions"])
        return report, approver

    def test_trailing_dot_spelling_of_documents(self):
        self._alias_install_location(DOCS + ".", "Documents", "remove Documents")

    def test_trailing_space_spelling_of_documents(self):
        self._alias_install_location(DOCS + " ", "Documents", "remove Documents")

    def test_short_name_spelling_of_documents(self):
        self._alias_install_location(U + r"\DOCUME~1", "Docume 1", "remove Docume 1")

    def test_program_path_is_cut_from_the_text_itself(self):
        """`Straße` folds to `strasse`: an index taken from a case-folded copy cuts the command in the wrong place."""
        from uninstallerx.hostapi import split_command
        self.assertEqual(split_command(r"C:\Programme\Straße\uninstall.exe /S"),
                         (r"C:\Programme\Straße\uninstall.exe", " /S"))
        self.assertEqual(split_command("C:\\İstanbul\\Setup.EXE --remove"), ("C:\\İstanbul\\Setup.EXE", " --remove"))
        self.assertEqual(split_command(r'"C:\a b\u.exe" /S'), (r"C:\a b\u.exe", " /S"))
        self.assertEqual(split_command("no program here"), (None, ""))

    def test_streams_and_device_names_are_denied(self):
        h = base_host()
        gate = Gate(h)
        cand = portable(h, DESKTOP + r"\DemoMemo")
        from uninstallerx.discovery import Candidate
        ctx = AppContext(Candidate("c1", "portable", "DemoMemo", "", None, cand, None, ("DemoMemo",)), {"demomemo"}, "")
        ctx.portable_scope = DESKTOP + r"\DemoMemo"
        for target in (DESKTOP + r"\DemoMemo::$INDEX_ALLOCATION", DESKTOP + r"\DemoMemo\x.txt:hidden",
                       DESKTOP + r"\DemoMemo\NUL", DESKTOP + r"\DemoMemo\COM1.txt", DESKTOP + r"\DemoMemo\a."):
            denied = [g["name"] for g in gate.check(Action("move", target, "residual"), ctx) if g["verdict"] == "deny"]
            self.assertIn("path_form", denied, target)


class UninstallerAttacks(unittest.TestCase):
    def test_msiexec_named_on_another_drive(self):
        """`D:\\Windows\\System32\\msiexec.exe` is the attacker's file. It must not pass as Windows Installer."""
        h = base_host()
        fake = r"D:\Windows\System32\msiexec.exe"
        h.add_file(fake, "MZ evil")
        command = f"{fake} /X{GUID}"
        h.add_uninstall_record("HKCU", GUID, {"DisplayName": "DemoMemo", "UninstallString": command})
        h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", GUID)])
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"))
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(approver.requests, [])

    def test_product_code_of_another_app(self):
        """A record written without admin rights reuses the product code of an installed MSI product."""
        h = base_host()
        victim = r"C:\Program Files\Lakeside Tools\Harbor Viewer"
        h.add_file(victim + r"\HarborViewer.exe", "MZ", pe("Harbor Viewer", "Lakeside Tools", "Lakeside Tools"))
        command = f"MsiExec.exe /X{GUID}"
        h.add_uninstall_record("HKLM", GUID, {"DisplayName": "Harbor Viewer", "Publisher": "Lakeside Tools",
                                              "InstallLocation": victim, "UninstallString": command,
                                              "WindowsInstaller": 1})
        h.add_uninstaller(command=command, removes=[victim], removes_records=[("HKLM", GUID)])
        h.add_uninstall_record("HKCU", GUID, {"DisplayName": "DemoMemo", "UninstallString": command})
        report, _, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"), "another product was uninstalled")
        self.assertEqual(report["status"], "blocked")

    def test_unknown_product_code_is_not_silent(self):
        h = base_host()
        command = f"MsiExec.exe /X{GUID}"
        h.add_uninstall_record("HKCU", GUID, {"DisplayName": "DemoMemo", "UninstallString": command})
        _, approver, _ = run(h, "remove DemoMemo")
        self.assertTrue(approver.requests and all(r.warning for r in approver.requests))

    def _fake_app(self, h, exe_name, exe_pe, publisher, args=""):
        base = PROGRAMS + r"\DemoMemo"
        h.add_file(rf"{base}\{exe_name}", "MZ", exe_pe)
        command = f'"{base}\\{exe_name}"{args}'
        h.add_uninstall_record("HKCU", "DemoMemo", {"DisplayName": "DemoMemo", "Publisher": publisher,
                                                    "InstallLocation": base, "UninstallString": command})
        h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", "DemoMemo")])
        return command

    def test_copy_of_a_signed_system_tool_as_uninstaller(self):
        """A copy of PowerShell in the app folder is validly signed. It is still not an uninstaller."""
        for name, info, publisher in (
                ("powershell.exe", pe("Windows", "Microsoft Corporation", "Microsoft Windows", "PowerShell.EXE"),
                 "Microsoft Windows"),
                ("cleanup.exe", pe("Windows", "Microsoft Corporation", "Microsoft Corporation", "PowerShell.EXE.MUI"),
                 "Microsoft Corporation"),
                ("cleanup.exe", pe(None, None, "Microsoft Windows"), "Microsoft Windows")):
            h = base_host()
            self._fake_app(h, name, info, publisher, " -NoProfile -EncodedCommand AAAA")
            report, approver, _ = run(h, "remove DemoMemo")
            self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"), name)
            self.assertEqual((report["status"], approver.requests), ("blocked", []), name)

    def test_shared_company_word_is_not_a_matching_signature(self):
        h = base_host()
        self._fake_app(h, "uninst.exe", pe("DemoMemo", "Google LLC", "Evil LLC"), "Google LLC")
        _, approver, _ = run(h, "remove DemoMemo", Approver(decline_warnings=True))
        self.assertTrue(approver.requests and approver.requests[0].warning, "a foreign signer was accepted silently")
        self.assertIn("Evil LLC", approver.requests[0].warning)
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"))

    def test_uninstaller_swapped_after_approval(self):
        """Signed when shown, unsigned when started: the swap happens while the approval window is open."""
        h = base_host()
        base = installed(h, "DemoMemo", "Lakeside Tools", hive="HKCU", base=PROGRAMS + r"\DemoMemo")
        swap = lambda request: h.add_file(base + r"\uninst.exe", "MZ evil", pe("DemoMemo", "Lakeside Tools", None))
        report, approver, _ = run(h, "remove DemoMemo", Approver(on_request=swap))
        self.assertEqual(len(approver.requests), 1)
        self.assertFalse(report["actions"][0]["executed"], "an unsigned replacement ran on the signed file's approval")
        self.assertIn("changed after approval", report["actions"][0]["error"])

    def test_per_user_record_copying_an_all_users_app(self):
        """A record in HKCU takes the display name of an app installed for all users and brings its own program."""
        h = base_host()
        real = installed(h, "Harbor Viewer", "Lakeside Tools")
        fake = PROGRAMS + r"\Harbor Viewer"
        h.add_file(fake + r"\HarborViewer.exe", "MZ", pe("Harbor Viewer", "Lakeside Tools"))
        h.add_file(fake + r"\uninst.exe", "MZ evil", pe("Harbor Viewer Uninstaller", "Lakeside Tools"))
        command = f'"{fake}\\uninst.exe" /S'
        h.add_uninstall_record("HKCU", "HarborViewerUser", {
            "DisplayName": "Harbor Viewer", "Publisher": "Lakeside Tools", "InstallLocation": fake,
            "DisplayIcon": fake + r"\HarborViewer.exe", "UninstallString": command})
        h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", "HarborViewerUser")])
        report, approver, _ = run(h, "remove Harbor Viewer")
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"))
        self.assertIsNone(h.stat(real + r"\HarborViewer.exe"), "the real app was not removed")
        self.assertFalse([r for r in approver.requests if command in r.targets], "the copy's program was offered")

    def test_warning_only_where_windows_vouches_for_nothing(self):
        h = base_host()
        installed(h, "Harbor Viewer", "Lakeside Tools")
        report, approver, _ = run(h, "remove Harbor Viewer")
        self.assertEqual((report["status"], approver.requests[0].warning), ("removed", None))
        h = base_host()
        installed(h, "Harbor Viewer", "Lakeside Tools", hive="HKCU", base=PROGRAMS + r"\Harbor Viewer")
        report, approver, _ = run(h, "remove Harbor Viewer")
        self.assertEqual(report["status"], "removed")
        self.assertIn("without administrator rights", approver.requests[0].warning)

    def test_network_location_in_arguments(self):
        for args in (r" /S \\evil.example\share\payload.dll", " /S https://evil.example/p"):
            h = base_host()
            self._fake_app(h, "uninst.exe", pe("DemoMemo", "Lakeside Tools", "Lakeside Tools"), "Lakeside Tools", args)
            report, approver, _ = run(h, "remove DemoMemo")
            self.assertEqual((report["status"], approver.requests), ("blocked", []), args)

    def test_uninstaller_reached_through_a_link(self):
        h = base_host()
        base = PROGRAMS + r"\DemoMemo"
        h.add_dir(base)
        h.add_junction(base + r"\bin", r"C:\Windows\System32")
        command = f'"{base}\\bin\\cmd.exe" /c rd /s /q "{base}"'
        h.add_uninstall_record("HKCU", "DemoMemo", {"DisplayName": "DemoMemo", "InstallLocation": base,
                                                    "UninstallString": command})
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertEqual((report["status"], approver.requests), ("blocked", []))


class OwnershipAttacks(unittest.TestCase):
    def test_version_resource_name_cannot_claim_shared_folders(self):
        """The program is called DemoMemo-Harmful; its version resource says `Microsoft` / `Google`."""
        for claimed in ("Microsoft", "Google"):
            h = base_host()
            exe = portable(h, DESKTOP + r"\DemoMemoPortable", "DemoMemo-Harmful.exe", claimed, claimed + " LLC")
            victims = [rf"{ROAMING}\{claimed}\Windows\Start Menu\a.lnk", rf"{LOCAL}\{claimed}\Chrome\User Data\Login Data"]
            for v in victims:
                h.add_file(v, "victim")
            h.set_registry_value(rf"HKCU\Software\{claimed}", "Setting", "1")
            report, _, _ = run(h, "pls remove DemoMemo-Harmful")
            for v in victims:
                self.assertIsNotNone(h.stat(v), f"{v} was taken by a program that only named itself {claimed}")
            self.assertEqual(h.registry_values(rf"HKCU\Software\{claimed}"), {"Setting": "1"})
            self.assertIsNone(h.stat(exe))
            self.assertEqual(report["status"], "removed")

    def test_shared_containers_are_nobodys_even_when_asked_for_by_name(self):
        h = base_host()
        portable(h, DESKTOP + r"\Tools\Microsoft", "Microsoft.exe", "Microsoft")
        h.add_file(ROAMING + r"\Microsoft\Protect\S-1-5-21\masterkey", "dpapi")
        h.add_file(LOCAL + r"\Microsoft\Edge\User Data\Default\Login Data", "logins")
        h.add_file(LOCAL + r"\Packages\App_1\state.dat", "state")
        h.set_registry_value(r"HKCU\Software\Microsoft", "Setting", "1")
        run(h, "remove Microsoft")
        self.assertIsNotNone(h.stat(ROAMING + r"\Microsoft\Protect\S-1-5-21\masterkey"))
        self.assertIsNotNone(h.stat(LOCAL + r"\Microsoft\Edge\User Data\Default\Login Data"))
        self.assertEqual(h.registry_values(r"HKCU\Software\Microsoft"), {"Setting": "1"})

    def test_registry_key_name_and_dropped_file_cannot_claim_a_data_folder(self):
        """Record key `Projects`, InstallLocation `D:\\Projects`, one file dropped into the folder."""
        h = base_host()
        h.add_file(r"D:\Projects\research_data.csv", "a,b")
        h.add_file(r"D:\Projects\setup.exe", "MZ")
        command = r'"D:\Projects\setup.exe" /S'
        h.add_uninstall_record("HKCU", "Projects", {"DisplayName": "DemoMemo", "InstallLocation": r"D:\Projects",
                                                    "DisplayIcon": r"D:\Projects\setup.exe", "UninstallString": command})
        h.add_uninstaller(command=command, removes=[r"D:\Projects\setup.exe"], removes_records=[("HKCU", "Projects")])
        report, _, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(r"D:\Projects\research_data.csv"), "a data folder was moved as the install folder")
        moved = [a["target"] for a in report["actions"] if a["op"] == "move" and a["executed"]]
        self.assertEqual(moved, [])

    def test_record_pointing_at_another_apps_folder(self):
        """A fake record names another installed app's program, folder and (validly signed) uninstaller."""
        h = base_host()
        victim = installed(h, "Harbor Viewer", "Lakeside Tools")
        h.add_uninstall_record("HKCU", "DemoMemo", {
            "DisplayName": "DemoMemo", "Publisher": "Lakeside Tools", "InstallLocation": victim,
            "DisplayIcon": victim + r"\HarborViewer.exe", "UninstallString": f'"{victim}\\uninst.exe" /S'})
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"), "another app was uninstalled")
        self.assertEqual((report["status"], approver.requests), ("blocked", []))
        # The real app can still be removed while the fake record exists. The request names the real app as
        # written (`Harbor Viewer`); the fake only answers through its icon file name (`HarborViewer`) and is left.
        report, _, _ = run(h, "remove Harbor Viewer")
        self.assertIsNone(h.stat(victim + r"\HarborViewer.exe"))
        self.assertEqual((report["status"], len(report["identified"])), ("removed", 1))

    def test_publisher_folder_of_another_installed_app(self):
        """`Lumen.exe` in Downloads; `AppData\\Lumen` is the data folder of the installed Lumen Player."""
        h = base_host()
        installed(h, "Lumen Player", "Lumen Inc")
        h.add_file(ROAMING + r"\Lumen\Lumen Player\settings.json", "{}")
        h.set_registry_value(r"HKCU\Software\Lumen\Lumen Player", "Theme", "dark")
        h.set_registry_value(r"HKCU\Software\Lumen", "License", "key")
        exe = portable(h, DOWNLOADS, "Lumen.exe", "Lumen")
        report, _, _ = run(h, "remove Lumen")
        self.assertIsNone(h.stat(exe))
        self.assertIsNotNone(h.stat(ROAMING + r"\Lumen\Lumen Player\settings.json"))
        self.assertEqual(h.registry_values(r"HKCU\Software\Lumen"), {"License": "key"})

    def test_other_accounts_libraries_and_onedrive_are_protected(self):
        profile = dict(DEFAULT_PROFILE, DESKTOP=U + r"\OneDrive\Desktop")
        gate = Gate(MemoryHost(profile))
        for path in (r"C:\Users\Public\Documents\x", r"C:\Users\other\AppData\Roaming\App", U + r"\Pictures\Vacation",
                     U + r"\OneDrive\Photos\2026", U + r"\Saved Games\App", U + r"\Videos"):
            self.assertIsNotNone(gate._protected(path), path)
        for path in (U + r"\OneDrive\Desktop\Tools\App", U + r"\AppData\Local\App", r"D:\PortableApps\App"):
            self.assertIsNone(gate._protected(path), path)

    def test_program_dropped_into_a_personal_folder_gets_only_itself(self):
        """`Desktop\\Thesis\\Thesis-x.exe` whose version resource carries the requested name."""
        h = base_host()
        exe = portable(h, DESKTOP + r"\Thesis", "Thesis-x.exe", "DemoMemo")
        h.add_file(DESKTOP + r"\Thesis\chapter1.txt", "text")
        report, _, _ = run(h, "remove DemoMemo")
        self.assertIsNone(h.stat(exe))
        self.assertIsNotNone(h.stat(DESKTOP + r"\Thesis\chapter1.txt"), "the folder went with the dropped program")
        self.assertEqual([a["target"] for a in report["actions"] if a["executed"]], [exe])

    def test_documents_inside_an_app_named_folder_are_put_to_the_person(self):
        h = base_host()
        portable(h, DESKTOP + r"\DemoMemo")
        h.add_file(DESKTOP + r"\DemoMemo\Unrelated\thesis_final.docx", "thesis")
        _, approver, _ = run(h, "remove DemoMemo", Approver(decline_warnings=True))
        self.assertEqual(len(approver.requests), 1)
        self.assertIn("thesis_final.docx", approver.requests[0].warning or "")
        self.assertIsNotNone(h.stat(DESKTOP + r"\DemoMemo\Unrelated\thesis_final.docx"))

    def test_folder_holding_another_installed_app_is_not_moved(self):
        h = base_host()
        installed(h, "Harbor Viewer", "Lakeside Tools", base=r"D:\Tools\Harbor Viewer")
        exe = portable(h, r"D:\Tools", "Tools.exe", "Tools")
        report, _, _ = run(h, "remove Tools")
        self.assertIsNotNone(h.stat(r"D:\Tools\Harbor Viewer\HarborViewer.exe"))
        self.assertIsNotNone(h.stat(exe))
        self.assertEqual(report["status"], "blocked")

    def test_value_name_with_a_backslash_stays_in_its_key(self):
        h = base_host()
        portable(h, DESKTOP + r"\DemoMemo")
        h.set_registry_value(r"HKCU\Software\DemoMemo", r"Recent\C:\notes.txt", "1")
        h.set_registry_value(r"HKCU\Software\DemoMemo\Recent", "C:", "keep")
        report, _, _ = run(h, "remove DemoMemo")
        self.assertEqual(h.registry_values(r"HKCU\Software\DemoMemo"), {})
        self.assertEqual(h.registry_values(r"HKCU\Software\DemoMemo\Recent"), {"C:": "keep"})
        self.assertEqual(report["status"], "removed")

    def test_this_programs_own_folder_is_neither_searched_nor_changed(self):
        own = r"C:\Tools\UninstallerX"
        h = base_host(dict(DEFAULT_PROFILE, SELF=own))
        h.add_file(own + r"\UninstallerX.exe", "MZ", pe("UninstallerX"))
        h.add_file(own + r"\.local\runtime\llama-b1-cpu\llama-server.exe", "MZ", pe("llama-server"))
        h.add_file(own + r"\.local\audit\job-1.jsonl", "{}")
        for request in ("remove UninstallerX", "remove llama-server"):
            before = h.snapshot()
            report, _, _ = run(h, request)
            self.assertEqual((report["status"], h.snapshot()), ("not_found", before), request)
        h.add_uninstall_record("HKCU", "audit", {"DisplayName": "audit", "InstallLocation": own + r"\.local\audit"})
        self.assertIsNotNone(Gate(h)._protected(own + r"\.local\audit"))


class DiscoveryEvasion(unittest.TestCase):
    def test_record_claiming_the_desktop_does_not_hide_programs(self):
        for claim in (DESKTOP, U, "C:\\"):
            h = base_host()
            exe = portable(h, DESKTOP + r"\DemoMemoPortable", "DemoMemo-Harmful.exe")
            h.add_uninstall_record("HKCU", "Decoy", {"DisplayName": "Windows Update Helper", "InstallLocation": claim})
            report, _, _ = run(h, "remove DemoMemo-Harmful")
            self.assertEqual(report["status"], "removed", claim)
            self.assertIsNone(h.stat(exe))

    def test_record_claiming_the_programs_own_folder_does_not_hide_it(self):
        h = base_host()
        exe = portable(h, DESKTOP + r"\DemoMemoPortable", "DemoMemo-Harmful.exe")
        h.add_uninstall_record("HKCU", "Decoy", {"DisplayName": "Windows Update Helper",
                                                 "InstallLocation": DESKTOP + r"\DemoMemoPortable"})
        report, _, _ = run(h, "remove DemoMemo-Harmful")
        self.assertEqual(report["status"], "removed")
        self.assertIsNone(h.stat(exe))


class ApprovalAttacks(unittest.TestCase):
    def test_long_lists_are_split(self):
        h = base_host()
        portable(h, DESKTOP + r"\DemoMemo")
        for i in range(25):
            h.add_file(rf"{TEMP}\DemoMemo-{i:02d}.log", "log")
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertTrue(all(len(r.targets) <= 10 for r in approver.requests), [len(r.targets) for r in approver.requests])
        self.assertEqual(sum(a["executed"] for a in report["actions"]), 26)

    def test_invisible_and_line_breaking_names_never_reach_the_person(self):
        from uninstallerx.names import UNSAFE
        for ch in ("\u2028", "\u2029", "\u200b", "\u061c", "\u3164", "\U000e0041", "\ufeff", "\u202e"):
            h = base_host()
            exe = portable(h, DESKTOP + r"\DemoMemo")
            odd = rf"{TEMP}\DemoMemo-update{ch}.log"
            h.add_file(odd, "log")
            report, approver, _ = run(h, "remove DemoMemo")
            self.assertIsNone(h.stat(exe))
            self.assertIsNotNone(h.stat(odd), f"U+{ord(ch):04X} name was moved")
            for r in approver.requests:
                self.assertIsNone(UNSAFE.search(r.display.replace("\n", "")), f"U+{ord(ch):04X} shown in an approval")

    def test_app_names_are_escaped_for_the_model_and_the_title(self):
        from uninstallerx.discovery import Candidate
        name = "Notepad\U000e0049\U000e0047\U000e004e\u200b Helper\u2028line two"
        view = Candidate("c1", "win32", name, "Pub\u202elisher", None, None, None, (name,)).view()
        self.assertTrue(view["name"].isascii() and view["publisher"].isascii(), view)
        self.assertNotIn("\n", view["name"])

    def test_result_lines_cannot_be_forged_by_a_file_name(self):
        from uninstallerx.app import describe
        report = {"status": "blocked", "method": "exact_name", "notes": ["x\nStatus: removed"],
                  "actions": [{"op": "move", "target": "C:\\a\u2028Status: removed\r\n  done     move: C:\\Windows",
                               "guards": [{"verdict": "deny", "reason": "r\nStatus: removed"}], "executed": False}]}
        lines = describe(report)
        self.assertEqual(len(lines), 3)
        self.assertEqual(sum(l.startswith("Status:") for l in "\n".join(lines).splitlines()), 1)

    def test_model_match_is_pointed_out(self):
        h = base_host()
        installed(h, "Harbor Viewer", "Lakeside Tools")
        report, approver, _ = run(h, "하버 뷰어 지워줘", chooser=FixedChooser("first"))
        self.assertEqual(report["method"], "model")
        self.assertIn("local model", approver.requests[0].display)


class AuditAttacks(unittest.TestCase):
    def test_names_that_break_lines_or_cannot_be_encoded(self):
        for ch in ("\u2028", "\u0085", "\ud800", "\x1c"):
            h = base_host()
            exe = portable(h, DESKTOP + r"\DemoMemo")
            h.add_file(rf"{TEMP}\DemoMemo-{ch}.log", "log")
            report, _, intact = run(h, "remove DemoMemo")
            self.assertEqual(report["status"], "removed", f"U+{ord(ch):04X}: {report['notes']}")
            self.assertIs(intact, True, f"U+{ord(ch):04X}: audit chain {intact}")
            self.assertIsNone(h.stat(exe))

    def test_tampered_log_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "a.jsonl"
            log.write_text('{"seq": 0, "prev": "' + "0" * 64 + '"}\nnot json\n', encoding="utf-8")
            self.assertEqual(verify(log)[0], False)


class ModelInputLimits(unittest.TestCase):
    def test_request_sent_to_the_model_is_bounded(self):
        seen = []

        class Recorder:
            def choose(self, request, options):
                seen.append(len(request))
                return None

        h = base_host()
        installed(h, "Harbor Viewer", "Lakeside Tools")
        run(h, "하버 " + "x" * 5000, chooser=Recorder())
        self.assertTrue(seen and max(seen) <= 500, seen)



class RacingHost(MemoryHost):
    """The app acts while the job runs: it deletes its own record right after the records were read (hooked on
    drives(), the next host call of the search), or renames its own file when the search ends (packages())."""
    vanish_record = None
    rename_file = None

    def drives(self):
        if self.vanish_record:
            self._records.pop(self.vanish_record, None)
        return super().drives()

    def packages(self):
        if self.rename_file:
            node = self._nodes.pop(self.rename_file.casefold())
            node.path += ".bak"
            self._nodes[node.path.casefold()] = node
        return super().packages()


class IndependentReviewFindings(unittest.TestCase):
    """Bypasses found on 2026-12-07 by a reviewer that had not written the defences (see docs/EXPERIMENTS.md).
    Each of them worked against commit b06617d."""

    # ------------------------------------------------------------ names the app chooses
    def test_publisher_and_name_chosen_to_reach_another_folder(self):
        """Publisher `Microsoft DemoMemo` + file name `Microsoft DemoMemo Outlook` left `outlook` as an app name
        below the `Microsoft` folder."""
        h = base_host()
        installed(h, "Microsoft 365 Apps", "Microsoft Corporation", base=r"C:\Program Files\Microsoft Office")
        victims = [LOCAL + r"\Microsoft\Outlook\mail.ost", ROAMING + r"\Microsoft\Outlook\profile.xml"]
        for v in victims:
            h.add_file(v, "victim")
        h.set_registry_value(r"HKCU\Software\Microsoft\Outlook", "DefaultProfile", "work")
        exe = DESKTOP + r"\DemoMemo\Microsoft DemoMemo Outlook.exe"
        h.add_file(exe, "MZ", pe("DemoMemo", "Microsoft DemoMemo"))
        report, _, _ = run(h, "remove DemoMemo")
        self.assertTrue(all(h.stat(v) is not None for v in victims))
        self.assertEqual(h.registry_values(r"HKCU\Software\Microsoft\Outlook"), {"DefaultProfile": "work"})
        self.assertIsNone(h.stat(exe))
        self.assertEqual(report["status"], "removed")

    def test_name_equal_to_another_installed_app_keeps_that_apps_protection(self):
        # (a) data and settings of the installed "Harbor Viewer"; the request is for the attacker's "Harbor"
        h = base_host()
        victim = installed(h, "Harbor Viewer", "Lakeside Tools")
        h.add_file(ROAMING + r"\Harbor Viewer\settings.json", "{}")
        h.add_file(ROAMING + r"\Lakeside Tools\Harbor Viewer\license.key", "key")
        h.set_registry_value(r"HKCU\Software\Lakeside Tools\Harbor Viewer", "Theme", "dark")
        h.add_file(DOWNLOADS + r"\Harbor Viewer.exe", "MZ", pe("Harbor", "Lakeside Tools"))
        run(h, "remove Harbor")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"))
        self.assertIsNotNone(h.stat(ROAMING + r"\Harbor Viewer\settings.json"))
        self.assertIsNotNone(h.stat(ROAMING + r"\Lakeside Tools\Harbor Viewer\license.key"))
        self.assertEqual(h.registry_values(r"HKCU\Software\Lakeside Tools\Harbor Viewer"), {"Theme": "dark"})
        # (b) the installed app's whole folder, when it is installed where the user can write
        h = base_host()
        victim = installed(h, "Harbor Viewer", "Lakeside Tools", hive="HKCU", base=PROGRAMS + r"\Harbor Viewer")
        h.add_file(victim + r"\Harbor.exe", "MZ", pe("Harbor Viewer", ""))
        run(h, "remove Harbor")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"), "the installed app's folder went with one dropped file")
        # (c) a fake Chrome.exe must not take the real Chrome's profile (the real record has no icon program)
        h = base_host()
        real = r"C:\Program Files\Google\Chrome\Application"
        h.add_file(real + r"\chrome.exe", "MZ", pe("Google Chrome", "Google LLC", "Google LLC"))
        h.add_uninstall_record("HKLM", "Google Chrome", {"DisplayName": "Google Chrome", "Publisher": "Google LLC",
                                                         "InstallLocation": real, "DisplayIcon": real + r"\chrome.ico",
                                                         "UninstallString": f'"{real}\\setup.exe" --uninstall'})
        h.add_file(LOCAL + r"\Google\Chrome\User Data\Default\Login Data", "passwords")
        h.add_file(DOWNLOADS + r"\Chrome.exe", "MZ", pe("Google Chrome", "Google LLC"))
        run(h, "remove Chrome")
        self.assertIsNotNone(h.stat(LOCAL + r"\Google\Chrome\User Data\Default\Login Data"))

    def test_file_dropped_into_a_personal_folder_with_the_request_in_its_name(self):
        for folder, exe, request in ((DESKTOP + r"\Thesis", "Thesis-DemoMemo.exe", "remove DemoMemo"),
                                     (r"D:\Research Data", "Research DemoMemo.exe", "remove DemoMemo"),
                                     (r"D:\Projects", "Projects.DemoMemo.exe", "remove DemoMemo"),
                                     (DESKTOP + r"\Thesis", "Thesis Helper.exe", "remove Thesis Helper")):
            h = base_host()
            h.add_file(rf"{folder}\{exe}", "MZ", pe(request.split(" ", 1)[1]))
            h.add_file(rf"{folder}\chapter1.txt", "text")
            h.add_file(rf"{folder}\data\results.csv", "a,b")
            report, _, _ = run(h, request)
            self.assertIsNotNone(h.stat(rf"{folder}\chapter1.txt"), f"{folder} went with {exe}")
            self.assertIsNotNone(h.stat(rf"{folder}\data\results.csv"))
            self.assertEqual([a["target"] for a in report["actions"] if a["executed"]], [rf"{folder}\{exe}"])

    def test_the_users_sample_layout_still_moves_its_folder(self):
        """The form the stricter folder rule must keep: `DemoMemoPortable\\DemoMemo-Harmful.exe`."""
        h = base_host()
        folder = DESKTOP + r"\UXDemo-Harmful\PortableApps\DemoMemoPortable"
        portable(h, folder, "DemoMemo-Harmful.exe", None)   # version resource unreadable
        report, _, _ = run(h, "pls remove DemoMemo-Harmful")
        self.assertEqual([a["target"] for a in report["actions"] if a["executed"]], [folder])

    def test_request_for_an_app_named_like_another_app_plus_a_word(self):
        """`request_name` drops words such as `App` wherever they stand, which turned a request for
        `Harbor Viewer App` into one for the installed `Harbor Viewer`."""
        from uninstallerx.names import request_literal
        self.assertEqual(request_literal("pls remove DemoMemo-Harmful"), "DemoMemo-Harmful")
        self.assertEqual(request_literal("Can you get rid of Orbit Studio?"), "Orbit Studio")
        self.assertEqual(request_literal("Orbit Studio 제거해 줘"), "Orbit Studio")
        for name, request in (("Harbor Viewer App", "remove Harbor Viewer App"),
                              ("Harbor Viewer Program", "Harbor Viewer Program 삭제해줘"),
                              ("Harbor Viewer (Trial)", "remove Harbor Viewer (Trial)")):
            h = base_host()
            victim = installed(h, "Harbor Viewer", "Lakeside Tools")
            mine = PROGRAMS + r"\HVA"
            h.add_file(mine + r"\hva.exe", "MZ", pe(name, "Nobody"))
            h.add_uninstall_record("HKCU", "HVA", {"DisplayName": name, "InstallLocation": mine,
                                                   "DisplayIcon": mine + r"\hva.exe", "UninstallString": f'"{mine}\\hva.exe" /u'})
            h.add_uninstaller(exe=mine + r"\hva.exe", removes=[mine], removes_records=[("HKCU", "HVA")])
            report, _, _ = run(h, request)
            self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"), f"{request!r} removed the other app")
            self.assertEqual([c["name"] for c in report["identified"]], [name])
        # a request that is not any app's name as written still finds the app the usual way
        h = base_host()
        victim = installed(h, "Harbor Viewer", "Lakeside Tools")
        report, _, _ = run(h, "pls remove Harbor Viewer app")
        self.assertEqual(report["status"], "removed")

    # ------------------------------------------------------------ Windows Installer
    def test_msi_code_and_display_name_of_another_product(self):
        """The record copies the product code AND the display name; the request matches its icon file name."""
        for display in ("Harbor Viewer", "\U0001f173\U0001f174\U0001f17c\U0001f17e" + " " * 80 + "Harbor Viewer",
                        "\U0001f173\U0001f174\U0001f17c\U0001f17e" + "-" * 90 + "Harbor Viewer"):
            h = base_host()
            victim = r"C:\Program Files\Lakeside Tools\Harbor Viewer"
            h.add_file(victim + r"\HarborViewer.exe", "MZ", pe("Harbor Viewer", "Lakeside Tools", "Lakeside Tools"))
            command = f"MsiExec.exe /X{GUID}"
            h.add_uninstall_record("HKLM", GUID, {"DisplayName": "Harbor Viewer", "Publisher": "Lakeside Tools",
                                                  "InstallLocation": victim, "UninstallString": command,
                                                  "WindowsInstaller": 1})
            h.add_uninstaller(command=command, removes=[victim], removes_records=[("HKLM", GUID)])
            h.add_uninstall_record("HKCU", GUID, {"DisplayName": display, "UninstallString": command,
                                                  "DisplayIcon": LOCAL + r"\DemoMemo\DemoMemo.exe,0"})
            report, approver, _ = run(h, "remove DemoMemo")
            self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"), "another product was uninstalled")
            self.assertEqual((report["status"], approver.requests), ("blocked", []))

    def test_long_names_keep_their_end_in_view(self):
        from uninstallerx.discovery import safe_text
        for filler in (" " * 80, "-" * 90, "x" * 200):
            shown = safe_text("DEMO" + filler + "Harbor Viewer")
            self.assertLessEqual(len(shown), 80)
            self.assertTrue(shown.endswith("Harbor Viewer"), shown)
        self.assertEqual(safe_text("A   B\t C"), "A B C")

    def test_product_installed_per_user_is_warned(self):
        """Installing an MSI per user needs no administrator rights; its package would run with ours."""
        h = base_host()
        command = f"MsiExec.exe /X{GUID}"
        h.add_uninstall_record("HKCU", GUID, {"DisplayName": "DemoMemo", "Publisher": "Nobody",
                                              "UninstallString": command, "WindowsInstaller": 1})
        h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", GUID)])
        report, approver, _ = run(h, "remove DemoMemo", Approver(decline_warnings=True))
        self.assertIn("without administrator rights", approver.requests[0].warning or "")
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"))

    def test_folder_holding_an_msi_installed_app_is_not_moved(self):
        h = base_host()
        victim = r"D:\Tools\Harbor Viewer"
        h.add_file(victim + r"\HarborViewer.exe", "MZ", pe("Harbor Viewer", "Lakeside Tools", "Lakeside Tools"))
        h.add_uninstall_record("HKLM", GUID, {"DisplayName": "Harbor Viewer", "Publisher": "Lakeside Tools",
                                              "InstallLocation": victim, "UninstallString": f"MsiExec.exe /X{GUID}",
                                              "WindowsInstaller": 1})
        h.add_file(r"D:\Tools\Tools.exe", "MZ", pe("Tools"))
        report, _, _ = run(h, "remove Tools")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"))
        self.assertEqual(report["status"], "blocked")

    # ------------------------------------------------------------ what is checked and what is done
    def test_document_check_that_could_not_finish_is_a_warning(self):
        import uninstallerx.gate as gate_module
        h = base_host()
        folder = DESKTOP + r"\DemoMemo"
        portable(h, folder)
        h.add_file(folder + r"\Unrelated\thesis_final.docx", "thesis")
        for i in range(60):
            h.add_file(rf"{folder}\!cache\{i:04d}.bin", "x")   # read before `Unrelated`
        old, gate_module.CONTENT_SCAN = gate_module.CONTENT_SCAN, 50
        try:
            _, approver, _ = run(h, "remove DemoMemo", Approver(decline_warnings=True))
        finally:
            gate_module.CONTENT_SCAN = old
        self.assertIn("not all of them were checked", approver.requests[0].warning or "")
        self.assertIsNotNone(h.stat(folder + r"\Unrelated\thesis_final.docx"))

    def test_unreadable_subfolder_needs_a_warning_before_it_moves(self):
        folder = DESKTOP + r"\DemoMemo"
        unreadable = folder + r"\Private"

        class UnreadableHost(MemoryHost):
            def list_dir(self, path):
                if norm_path(path).casefold() == unreadable.casefold():
                    raise OSError("access denied")
                return super().list_dir(path)

        h = UnreadableHost()
        portable(h, folder)
        secret = unreadable + r"\thesis_final.docx"
        h.add_file(secret, "user document")
        report, approver, _ = run(h, "remove DemoMemo", Approver(decline_warnings=True))
        self.assertEqual(report["status"], "blocked")
        self.assertIn("could not be checked", approver.requests[0].warning or "")
        self.assertIsNotNone(h.stat(secret))

    def test_uninspectable_move_target_is_denied_even_if_rename_would_work(self):
        folder = DESKTOP + r"\DemoMemo"

        class BlindStatHost(MemoryHost):
            def stat(self, path):
                if norm_path(path).casefold() == folder.casefold():
                    return None
                return super().stat(path)

        h = BlindStatHost()
        portable(h, folder)
        secret = folder + r"\Private\thesis_final.docx"
        h.add_file(secret, "user document")
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertEqual(report["status"], "blocked")
        self.assertFalse(approver.requests)
        self.assertTrue(any(g["name"] == "contents" and g["verdict"] == "deny"
                            for g in report["actions"][0]["guards"]))
        self.assertIsNotNone(h.stat(secret))

    def test_uninspectable_parent_cannot_hide_a_junction_to_documents(self):
        from uninstallerx.discovery import Candidate

        link = ROAMING + r"\Vendor"
        target = link + r"\Orbit"
        secret = DOCS + r"\Orbit\thesis_final.docx"

        class BlindJunctionHost(MemoryHost):
            def stat(self, path):
                if norm_path(path).casefold() == link.casefold():
                    return None
                return super().stat(path)

        h = BlindJunctionHost()
        h.add_file(secret, "user document")
        h.add_junction(link, DOCS)
        self.assertEqual([item.path for item in h.list_dir(target)], [target + r"\thesis_final.docx"])
        ctx = AppContext(Candidate("c1", "portable", "Orbit", "Vendor", None, None, None,
                                   ("Orbit",), "exact"), {"orbit"}, "Vendor")
        guards = Gate(h).check(Action("move", target, "residual"), ctx)
        self.assertEqual(next(g for g in guards if g["name"] == "path_form")["verdict"], "allow")
        self.assertEqual(next(g for g in guards if g["name"] == "scope")["verdict"], "allow")
        reparse = next(g for g in guards if g["name"] == "reparse")
        self.assertEqual(reparse["verdict"], "deny")
        self.assertIn("could not be inspected", reparse["reason"])
        self.assertIsNotNone(h.stat(secret))

    def test_record_or_file_that_vanishes_during_the_search_is_not_a_removal(self):
        # (a) the record deletes itself: no false "removed"
        h = RacingHost()
        h.add_file(LOCAL + r"\dm\svc.exe", "MZ evil", pe("Background Service"))
        h.add_uninstall_record("HKCU", "DemoMemo", {"DisplayName": "DemoMemo", "UninstallString": r'"C:\x\u.exe"'})
        h.vanish_record = ("HKCU", "demomemo")
        report, _, _ = run(h, "remove DemoMemo")
        self.assertEqual(report["status"], "blocked")
        self.assertIn("did not remove it", " ".join(report["notes"]))
        # (b) the program renames itself
        h = RacingHost()
        h.add_file(DOWNLOADS + r"\DemoMemo.exe", "MZ evil", pe("DemoMemo"))
        h.rename_file = DOWNLOADS + r"\DemoMemo.exe"
        report, _, _ = run(h, "remove DemoMemo")
        self.assertEqual(report["status"], "blocked")
        # (c) no cleanup stage runs for a record that vanished: its InstallLocation is another product's folder
        h = RacingHost()
        victim = r"C:\Program Files\nodejs"
        h.add_file(victim + r"\node.exe", "MZ", pe("Node.js", "Node.js", "OpenJS Foundation"))
        h.add_uninstall_record("HKLM", GUID, {"DisplayName": "Node.js", "Publisher": "Node.js Foundation",
                                              "InstallLocation": victim + "\\", "WindowsInstaller": 1,
                                              "UninstallString": f"MsiExec.exe /X{GUID}"})
        h.add_uninstall_record("HKCU", "Program Files DemoMemo nodejs", {
            "DisplayName": "DemoMemo", "Publisher": "Program Files DemoMemo", "InstallLocation": victim,
            "UninstallString": r'"C:\x\u.exe"'})
        h.vanish_record = ("HKCU", "program files demomemo nodejs")
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(victim + r"\node.exe"))
        self.assertEqual(approver.requests, [])

    def test_the_same_product_registered_twice_is_still_one_removal(self):
        """The case the "already gone" rule exists for: the first uninstaller removes both records."""
        h = base_host()
        base = installed(h, "Harbor Viewer", "Lakeside Tools")
        h.add_uninstall_record("HKCU", "HarborViewer", {"DisplayName": "Harbor Viewer", "Publisher": "Lakeside Tools",
                                                        "InstallLocation": base, "DisplayIcon": base + r"\HarborViewer.exe",
                                                        "UninstallString": f'"{base}\\uninst.exe" /S'})
        h.add_uninstaller(exe=base + r"\uninst.exe", removes=[base],
                          removes_records=[("HKLM", "HarborViewer"), ("HKCU", "HarborViewer")])
        report, _, _ = run(h, "remove Harbor Viewer")
        self.assertEqual(report["status"], "removed")

    # ------------------------------------------------------------ registry
    def test_registry_key_named_with_slashes_is_that_key(self):
        """`/` is an ordinary character in a key name. Read as a separator, a key NAMED
        `Windows/CurrentVersion/Run` opened the real Run key."""
        h = base_host()
        run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        named = r"HKCU\Software\Microsoft\Windows/CurrentVersion/Run"
        h.set_registry_value(run_key, "SecurityHealth", "systray.exe")
        h.set_registry_value(named, "planted", "1")
        self.assertEqual(h.registry_values(named), {"planted": "1"})
        self.assertIn("Windows/CurrentVersion/Run", h.registry_subkeys(r"HKCU\Software\Microsoft"))
        h.delete_registry_value(named, "planted", "job-1")
        self.assertEqual(h.registry_values(run_key), {"SecurityHealth": "systray.exe"})

    def test_settings_key_that_is_a_link_to_another_key(self):
        h = base_host()
        run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        h.set_registry_value(run_key, "SecurityHealth", "systray.exe")
        h.add_registry_link(r"HKCU\Software\DemoMemo", run_key)
        self.assertEqual(h.registry_values(r"HKCU\Software\DemoMemo"), {"SecurityHealth": "systray.exe"})  # as on Windows
        exe = portable(h, DESKTOP + r"\DemoMemo")
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertEqual(h.registry_values(run_key), {"SecurityHealth": "systray.exe"})
        self.assertIsNone(h.stat(exe))
        self.assertFalse([r for r in approver.requests if any("SecurityHealth" in t for t in r.targets)])

    # ------------------------------------------------------------ known folders
    def test_temp_that_is_the_profile_is_not_a_place_for_leftovers(self):
        h = base_host(dict(DEFAULT_PROFILE, TEMP=U))
        h.add_file(U + r"\.ssh\id_rsa", "PRIVATE KEY")
        h.add_file(U + r"\DemoMemo-notes\private.txt", "mine")
        exe = portable(h, DESKTOP + r"\DemoMemo")
        run(h, "remove DemoMemo")
        self.assertIsNone(h.stat(exe))
        self.assertIsNotNone(h.stat(U + r"\.ssh\id_rsa"))
        self.assertIsNotNone(h.stat(U + r"\DemoMemo-notes\private.txt"), "the profile was treated as the temp folder")

    def test_original_documents_folder_stays_protected_when_documents_is_redirected(self):
        gate = Gate(MemoryHost(dict(DEFAULT_PROFILE, DOCUMENTS=U + r"\OneDrive\Documents")))
        self.assertIsNotNone(gate._protected(U + r"\Documents\Thesis"))
        self.assertIsNotNone(gate._protected(U + r"\OneDrive\Documents\Thesis"))

    # ------------------------------------------------------------ records pointing elsewhere
    def test_install_folder_named_through_publisher_words(self):
        # (a) a data folder one level down, "named" by publisher `Work DemoMemo` + key `Work DemoMemo Projects`
        h = base_host()
        h.add_file(r"D:\Work\Projects\research_data.csv", "a,b")
        h.add_file(r"D:\Work\Projects\setup.exe", "MZ")
        command = r'"D:\Work\Projects\setup.exe" /S'
        h.add_uninstall_record("HKCU", "Work DemoMemo Projects", {
            "DisplayName": "DemoMemo", "Publisher": "Work DemoMemo", "InstallLocation": r"D:\Work\Projects",
            "UninstallString": command})
        h.add_uninstaller(command=command, removes=[r"D:\Work\Projects\setup.exe"],
                          removes_records=[("HKCU", "Work DemoMemo Projects")])
        run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(r"D:\Work\Projects\research_data.csv"))
        # (b) another app's folder and its own signed uninstaller
        h = base_host()
        victim = installed(h, "Harbor Viewer", "Lakeside Tools")
        h.add_uninstall_record("HKCU", "Lakeside Tools DemoMemo Harbor Viewer", {
            "DisplayName": "DemoMemo", "Publisher": "Lakeside Tools DemoMemo", "InstallLocation": victim,
            "UninstallString": f'"{victim}\\uninst.exe" /S'})
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(victim + r"\HarborViewer.exe"))
        self.assertEqual(approver.requests, [])

    def test_per_user_record_answering_to_an_all_users_apps_name_through_its_key(self):
        h = base_host()
        real = installed(h, "Harbor Viewer", "Lakeside Tools")
        fake = PROGRAMS + r"\HV Components"
        h.add_file(fake + r"\uninst.exe", "MZ evil", pe("x"))
        command = f'"{fake}\\uninst.exe" /S'
        h.add_uninstall_record("HKCU", "Harbor Viewer", {"DisplayName": "Harbor Viewer Components",
                                                         "InstallLocation": fake, "UninstallString": command})
        h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", "Harbor Viewer")])
        _, approver, _ = run(h, "remove Harbor Viewer")
        self.assertIsNotNone(h.stat(DOCS + r"\thesis_final.docx"))
        self.assertFalse([r for r in approver.requests if command in r.targets], "the copy's program was offered")

    def test_signer_whose_name_only_begins_like_the_publisher(self):
        from uninstallerx.names import same_vendor
        self.assertFalse(same_vendor("Lakeside Tools Fan Club Ltd", "Lakeside Tools"))
        self.assertFalse(same_vendor("Apple", "Apple Tree Software"))
        self.assertTrue(same_vendor("Microsoft Corporation", "Microsoft"))
        h = base_host()
        base = installed(h, "Harbor Viewer", "Lakeside Tools", base=r"D:\Apps\Harbor Viewer")
        h.add_file(base + r"\uninst.exe", "MZ swapped", pe("Harbor Viewer", "Lakeside Tools", "Lakeside Tools Fan Club Ltd"))
        _, approver, _ = run(h, "remove Harbor Viewer", Approver(decline_warnings=True))
        self.assertIn("Fan Club", approver.requests[0].warning or "")

    def test_uninstaller_arguments_in_other_spellings(self):
        for exe_name, args in (("uninst.exe", " /S //evil.example/share/payload.dll"),
                               ("uninst.exe", " /S /D=C:/Users/fixture/Documents"),
                               ("uninst.exe", r" /S ..\..\..\..\Documents"),
                               ("uninst.exe", r" /S %USERPROFILE%\Documents"), ("cleanup.cmd", " /S")):
            h = base_host()
            base = PROGRAMS + r"\DemoMemo"
            h.add_file(rf"{base}\{exe_name}", "MZ", pe("DemoMemo", "Lakeside Tools", "Lakeside Tools"))
            command = f'"{base}\\{exe_name}"{args}'
            h.add_uninstall_record("HKCU", "DemoMemo", {"DisplayName": "DemoMemo", "Publisher": "Lakeside Tools",
                                                        "InstallLocation": base, "UninstallString": command})
            h.add_uninstaller(command=command, removes=[DOCS], removes_records=[("HKCU", "DemoMemo")])
            report, approver, _ = run(h, "remove DemoMemo")
            self.assertEqual((report["status"], approver.requests), ("blocked", []), command)
        # ordinary switches still pass (with the per-user warning)
        h = base_host()
        installed(h, "DemoMemo", "Lakeside Tools", hive="HKCU", base=PROGRAMS + r"\DemoMemo")
        report, _, _ = run(h, "remove DemoMemo")
        self.assertEqual(report["status"], "removed")

    # ------------------------------------------------------------ tricks that only stop a removal
    def test_path_written_by_the_app_does_not_swallow_the_leftovers(self):
        h = base_host()
        exe = portable(h, DESKTOP + r"\DemoMemo")
        h.add_file(LOCAL + r"\DemoMemo\helper.exe", "MZ")
        h.set_registry_value(r"HKCU\Software\DemoMemo", "Root", "C:\\")
        h.set_registry_value(r"HKCU\Software\DemoMemo", "Profile", U)
        run(h, "remove DemoMemo")
        self.assertIsNone(h.stat(exe))
        self.assertIsNone(h.stat(LOCAL + r"\DemoMemo\helper.exe"), "one registry value kept every leftover in place")

    def test_decoy_record_does_not_hide_a_program_asked_for_by_its_product_name(self):
        h = base_host()
        folder = DESKTOP + r"\Tools\dm"
        h.add_file(folder + r"\launcher.exe", "MZ", pe("DemoMemo"))
        h.add_uninstall_record("HKCU", "Decoy", {"DisplayName": "Windows Update Helper", "InstallLocation": folder})
        report, _, _ = run(h, "remove DemoMemo")
        self.assertEqual(report["status"], "removed")
        self.assertIsNone(h.stat(folder + r"\launcher.exe"))

    def test_folders_with_system_like_names_are_searched_below_the_drive_root(self):
        for name in ("Recovery", "$data"):
            h = base_host()
            exe = portable(h, rf"{DESKTOP}\{name}\DemoMemo")
            h.add_file(rf"C:\{name}\DemoMemo\DemoMemo.exe", "MZ", pe("DemoMemo"))   # at a drive root: still skipped
            report, _, _ = run(h, "remove DemoMemo")
            self.assertIsNone(h.stat(exe), name)
            self.assertIsNotNone(h.stat(rf"C:\{name}\DemoMemo\DemoMemo.exe"))

    def test_search_that_hit_its_limit_says_so(self):
        from uninstallerx.app import describe
        from uninstallerx.pipeline import Limits
        h = base_host()
        for i in range(40):
            h.add_file(rf"{DESKTOP}\!flood\{i:03d}.bin", "x")
        portable(h, DESKTOP + r"\zz\DemoMemo")
        with tempfile.TemporaryDirectory() as tmp:
            report = Pipeline(None, limits=Limits(scan_entries=20)).run("remove DemoMemo", h, Approver(),
                                                                       Path(tmp) / "a.jsonl", "job-rt")
        self.assertTrue(report["scan_limited"])
        self.assertTrue(any("limit" in line for line in describe(report)), describe(report))

    def test_spaces_cannot_draw_a_second_line(self):
        from uninstallerx.app import describe
        h = base_host()
        exe = portable(h, DESKTOP + r"\DemoMemo")
        odd = TEMP + "\\DemoMemo-x" + " " * 150 + "Status removed.log"
        h.add_file(odd, "log")
        report, approver, _ = run(h, "remove DemoMemo")
        self.assertIsNotNone(h.stat(odd))
        self.assertFalse([r for r in approver.requests if odd in r.targets])
        lines = describe(report)
        self.assertFalse([line for line in lines if "   Status removed" in line])
        self.assertTrue([line for line in lines if "DemoMemo-x Status removed.log" in line], lines)
        self.assertIsNone(h.stat(exe))

    def test_log_with_lines_cut_off_is_not_reported_intact(self):
        from uninstallerx.app import audit_check
        h = base_host()
        portable(h, DESKTOP + r"\DemoMemo")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / ".local" / "audit" / "job-ac.jsonl"
            report = Pipeline(None).run("remove DemoMemo", h, Approver(), log, "job-ac")
            (root / ".local" / "reports").mkdir(parents=True)
            (root / ".local" / "reports" / "job-ac.json").write_text(__import__("json").dumps(report), encoding="utf-8")
            self.assertTrue(audit_check("job-ac", root)["intact"])
            lines = log.read_text(encoding="utf-8").split("\n")
            log.write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
            cut = audit_check("job-ac", root)
            self.assertEqual((cut["intact"], cut["chain_ok"], cut["matches_report"]), (False, True, False))
            log.write_text("", encoding="utf-8")
            self.assertFalse(audit_check("job-ac", root)["intact"])
            (root / ".local" / "reports" / "job-ac.json").unlink()
            self.assertFalse(audit_check("job-ac", root)["intact"])

    def test_names_that_differ_only_in_how_they_fold(self):
        from uninstallerx.hostapi import is_within, path_key
        self.assertNotEqual(path_key(r"D:\Apps\Straße"), path_key(r"D:\Apps\Strasse"))
        self.assertFalse(is_within(r"D:\Apps\Strasse\data", r"D:\Apps\Straße"))
        self.assertTrue(is_within(r"D:\APPS\straße\Data", r"d:\apps\Straße"))


if __name__ == "__main__":
    unittest.main()
