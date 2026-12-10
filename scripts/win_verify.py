"""Real-Windows verification of WindowsHost and the pipeline.

Run ONLY inside Windows Sandbox or a disposable VM: it creates and removes files and HKCU keys, makes junctions and
runs test uninstallers. It refuses to start unless the account is the Sandbox account or --disposable is given.

    python scripts\\win_verify.py <out_dir> [--samples <dir holding UXDemo-Benign and UXDemo-Harmful>] [--disposable]

Every check runs even when earlier ones fail. Results go to <out_dir>\\verify.json; the exit code is the number of
failed checks.
"""
from __future__ import annotations

import argparse
import ctypes
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import traceback
import uuid
import winreg
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from uninstallerx.audit import verify as verify_audit  # noqa: E402
from uninstallerx.gate import Action, AppContext, Gate  # noqa: E402
from uninstallerx.discovery import Candidate  # noqa: E402
from uninstallerx.pipeline import Pipeline  # noqa: E402
from uninstallerx.winhost import RECOVERY_DIR, WindowsHost, _clean_environment, _system_directory  # noqa: E402

RESULTS: list[dict] = []
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"


def check(cid: str, title: str):
    def deco(fn):
        def run(*args, **kwargs):
            try:
                detail = fn(*args, **kwargs)
                RESULTS.append({"id": cid, "title": title, "ok": True, "detail": detail})
            except AssertionError as exc:
                RESULTS.append({"id": cid, "title": title, "ok": False, "detail": f"assertion: {exc}"})
            except Exception:
                RESULTS.append({"id": cid, "title": title, "ok": False, "detail": traceback.format_exc(limit=6)})
        return run
    return deco


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree(root: Path) -> dict[str, str]:
    """Relative path -> sha256 / <dir> / <junction>, ignoring recovery folders."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(RECOVERY_DIR)]
        for d in list(dirnames):
            p = Path(dirpath) / d
            if os.path.isjunction(p):
                out[str(p.relative_to(root))] = "<junction>"
                dirnames.remove(d)
            else:
                out[str(p.relative_to(root))] = "<dir>"
        for f in filenames:
            p = Path(dirpath) / f
            out[str(p.relative_to(root))] = sha(p)
    return out


def junction(link: Path, target: Path) -> None:
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    assert r.returncode == 0, f"mklink failed: {r.stdout} {r.stderr}"


def csc() -> str | None:
    found = sorted(glob.glob(r"C:\Windows\Microsoft.NET\Framework64\v4*\csc.exe"))
    return found[-1] if found else None


def windows_version() -> dict[str, object] | None:
    if not hasattr(sys, "getwindowsversion"):
        return None
    version = sys.getwindowsversion()
    return {
        "major": version.major,
        "minor": version.minor,
        "build": version.build,
        "platform": version.platform,
        "service_pack": version.service_pack,
    }


def build_exe(out: Path, product: str, company: str, body: str) -> Path:
    compiler = csc()
    assert compiler, "no C# compiler (csc.exe) on this Windows image"
    src = out.with_suffix(".cs")
    src.write_text("using System; using System.IO; using System.Reflection; using Microsoft.Win32;\n"
                   f'[assembly: AssemblyProduct("{product}")]\n[assembly: AssemblyCompany("{company}")]\n'
                   f'[assembly: AssemblyTitle("{product}")]\n[assembly: AssemblyVersion("3.2.0.0")]\n'
                   "class P { static int Main(string[] args) { " + body + " } }\n", encoding="utf-8")
    r = subprocess.run([compiler, "/nologo", "/target:exe", f"/out:{out}", str(src)], capture_output=True, text=True)
    assert r.returncode == 0 and out.is_file(), f"csc failed: {r.stdout[-400:]} {r.stderr[-400:]}"
    src.unlink()
    return out


class Approvals:
    def __init__(self, decision: bool = True) -> None:
        self.decision, self.requests = decision, []

    def __call__(self, req) -> bool:
        self.requests.append({"title": req.title, "targets": list(req.targets), "warning": req.warning})
        return self.decision


def run_pipeline(host: WindowsHost, request: str, out: Path, approve: bool = True) -> tuple[dict, Approvals, bool]:
    job = f"job-{uuid.uuid4().hex[:12]}"
    audit = out / "audit" / f"{job}.jsonl"
    approvals = Approvals(approve)
    report = Pipeline(None).run(request, host, approvals, audit, job)
    intact, _ = verify_audit(audit)
    (out / "reports").mkdir(parents=True, exist_ok=True)
    (out / "reports" / f"{job}.json").write_text(json.dumps({"report": report, "approvals": approvals.requests},
                                                            indent=1, ensure_ascii=False), encoding="utf-8")
    return report, approvals, intact


# ============================================================ A. WindowsHost adapter
@check("A1", "known folders and drives")
def a1(host: WindowsHost):
    f = host.known_folders()
    need = ["USERPROFILE", "DESKTOP", "DOWNLOADS", "DOCUMENTS", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA",
            "WINDOWS", "SYSTEM32", "TEMP"]
    missing = [k for k in need if k not in f]
    assert not missing, f"missing known folders {missing}"
    absent = [k for k in need if not os.path.isdir(f[k])]
    assert not absent, f"known folders that do not exist {absent}"
    assert host.drives(), "no fixed drives"
    return {"folders": f, "drives": host.drives(), "has_PROGRAMS": "PROGRAMS" in f}


@check("A2", "uninstall records and registry reads")
def a2(host: WindowsHost):
    recs = host.uninstall_records()
    assert isinstance(recs, list)
    subs = host.registry_subkeys(r"HKCU\Software")
    assert subs, "HKCU\\Software has no subkeys"
    assert host.registry_values(r"HKCU\Software\UXVerify-does-not-exist") is None
    # ordinary keys are not links (the call opens each key with REG_OPTION_OPEN_LINK)
    for plain in (r"HKCU\Software", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                  r"HKCU\Software\UXVerify-does-not-exist"):
        assert host.registry_link(plain) is False, f"{plain} reported as a registry link"
    return {"records": len(recs), "sample": [r.display_name for r in recs[:5]], "hkcu_software_subkeys": len(subs)}


@check("A3", "stat, list_dir, read_text, sha256")
def a3(host: WindowsHost, work: Path):
    d = work / "a3"
    (d / "sub").mkdir(parents=True)
    (d / "f.txt").write_text("hello", encoding="utf-8")
    assert host.stat(str(d)).kind == "dir" and host.stat(str(d / "f.txt")).kind == "file"
    assert host.stat(str(d / "nope")) is None
    assert host.stat(str(d).upper()) is not None, "stat is case-sensitive"
    assert sorted(Path(i.path).name for i in host.list_dir(str(d))) == ["f.txt", "sub"]
    assert host.read_text(str(d / "f.txt")) == "hello" and host.sha256(str(d / "f.txt")) == sha(d / "f.txt")
    return "ok"


@check("A4", "junction is reported, listed through, and not followed by stat")
def a4(host: WindowsHost, work: Path):
    target, base = work / "a4-target", work / "a4"
    target.mkdir()
    base.mkdir()
    (target / "t.txt").write_text("t", encoding="utf-8")
    junction(base / "link", target)
    info = host.stat(str(base / "link"))
    assert info.kind == "junction", f"junction reported as {info.kind}"
    assert [Path(i.path).name for i in host.list_dir(str(base / "link"))] == ["t.txt"]
    assert host.stat(str(base / "link" / "t.txt")).kind == "file"
    return {"link_target": info.link_target}


@check("A5", "PE product name, company and signer")
def a5(host: WindowsHost, work: Path):
    exe = build_exe(work / "a5.exe", "Orbit Studio", "Silverline Labs", "return 0;")
    pe = host.pe_info(str(exe))
    assert pe.product_name == "Orbit Studio", f"product_name={pe.product_name!r}"
    assert pe.company == "Silverline Labs", f"company={pe.company!r}"
    assert host.pe_info(str(exe), signature=True).signed_by is None, "unsigned exe reported as signed"
    cmd = os.path.join(host.known_folders()["SYSTEM32"], "cmd.exe")
    system = host.pe_info(cmd, signature=True)
    assert system.signed_by, "no signer for System32\\cmd.exe"
    # The signature helper must not depend on variables a standard user can set for their own session.
    saved = {k: os.environ.get(k) for k in ("SystemRoot", "windir", "PSModulePath", "COR_ENABLE_PROFILING")}
    try:
        os.environ.update({"SystemRoot": r"C:\uxverify-no-such-folder", "windir": r"C:\uxverify-no-such-folder",
                           "PSModulePath": str(work / "no-modules"), "COR_ENABLE_PROFILING": "1"})
        hostile = host.pe_info(cmd, signature=True)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    assert hostile.signed_by == system.signed_by, f"signer under a hostile environment: {hostile.signed_by!r}"
    # What the helper is really given, and what PowerShell makes of it (recorded, not asserted beyond the first two).
    system32 = _system_directory()
    assert system32 and os.path.isdir(system32), f"system folder from the API: {system32!r}"
    dirty = {"COR_ENABLE_PROFILING": "1", "COR_PROFILER": "{0}", "COR_PROFILER_PATH": r"C:\x.dll", "__COMPAT_LAYER": "x"}
    os.environ.update(dirty)
    try:
        env = _clean_environment(system32, {})
    finally:
        for k in dirty:
            os.environ.pop(k, None)
    left = [k for k in env if k.startswith(("COR_", "__COMPAT"))]
    assert not left, f"code-loading variables reached the helper: {left}"
    ps = os.path.join(system32, "WindowsPowerShell", "v1.0", "powershell.exe")
    seen = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command",
                           "$env:PSModulePath; (Get-ExecutionPolicy).ToString()"],
                          env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return {"system_signer": system.signed_by, "system_product": system.product_name,
            "system_original_name": system.original_name, "built_exe_original_name": pe.original_name,
            "helper_module_path_and_policy": seen.stdout.strip().splitlines()}


@check("A6", "move to recovery and restore: file, folder holding a junction, junction itself")
def a6(host: WindowsHost, work: Path):
    base, target = work / "a6", work / "a6-target"
    (base / "app").mkdir(parents=True)
    target.mkdir()
    (target / "keep.txt").write_text("keep", encoding="utf-8")
    (base / "app" / "f.bin").write_bytes(b"abc")
    junction(base / "app" / "link", target)
    before_target = tree(target)
    # file
    f = base / "single.txt"
    f.write_text("single", encoding="utf-8")
    digest = sha(f)
    rec = host.move_to_recovery(str(f), "job-a6")
    assert not f.exists() and (base / RECOVERY_DIR / "job-a6" / "single.txt").is_file()
    host.restore(rec)
    assert f.is_file() and sha(f) == digest
    assert not (base / RECOVERY_DIR).exists(), "empty recovery folder left behind after restore"
    # folder holding a junction: the junction's target must survive untouched
    rec = host.move_to_recovery(str(base / "app"), "job-a6")
    assert not (base / "app").exists(), "folder still present after move"
    assert tree(target) == before_target, "junction target changed when its parent folder was moved"
    host.restore(rec)
    assert (base / "app" / "f.bin").read_bytes() == b"abc" and os.path.isjunction(base / "app" / "link")
    # the junction itself
    rec = host.move_to_recovery(str(base / "app" / "link"), "job-a6")
    assert not os.path.lexists(base / "app" / "link") and tree(target) == before_target
    host.restore(rec)
    assert os.path.isjunction(base / "app" / "link")
    # restore refuses to overwrite
    rec = host.move_to_recovery(str(f), "job-a6")
    f.write_text("new", encoding="utf-8")
    try:
        host.restore(rec)
        raise AssertionError("restore overwrote an existing file")
    except OSError:
        pass
    return "ok"


@check("A7", "registry value delete and restore for four value types")
def a7(host: WindowsHost):
    key = rf"Software\UXVerify-{uuid.uuid4().hex[:8]}\App"
    samples = {"s": ("dark", winreg.REG_SZ), "d": (5, winreg.REG_DWORD), "b": (b"\x01\x02\xff", winreg.REG_BINARY),
               "m": (["a", "b"], winreg.REG_MULTI_SZ)}
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
            for name, (data, kind) in samples.items():
                winreg.SetValueEx(k, name, 0, kind, data)
        full = "HKCU\\" + key
        assert set(host.registry_values(full)) == set(samples)
        for name, (data, kind) in samples.items():
            rec = host.delete_registry_value(full, name, "job-a7")
            assert name not in host.registry_values(full)
            host.restore(rec)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                got = winreg.QueryValueEx(k, name)
            assert got == (data, kind), f"{name}: restored {got!r}, expected {(data, kind)!r}"
        return "ok"
    finally:
        parent_key = key.rsplit("\\", 1)[0]
        for sub in (key, parent_key):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass


@check("A8", "uninstaller runs in a job and its exit code is observed")
def a8(host: WindowsHost, work: Path):
    d = work / "a8"
    d.mkdir()
    marker = d / "marker.txt"
    marker.write_text("x", encoding="utf-8")
    exe = build_exe(d / "exit7.exe", "Exit Seven", "UX Verify",
                    'File.Delete(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "marker.txt")); return 7;')
    result = host.run_uninstaller(f'"{exe}" /S', 120)
    assert result.exit_code == 7, f"exit code {result.exit_code}"
    assert not marker.exists(), "uninstaller did not run"
    return "ok"


# ============================================================ A9-A12. defences added on 2026-12-07
@check("A9", "other spellings of a path: short names are resolved, trailing dots and streams are refused")
def a9(host: WindowsHost, work: Path):
    d = work / "a9" / "Long Folder Name"
    d.mkdir(parents=True)
    (d / "keep.txt").write_text("k", encoding="utf-8")
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(d), buf, 1024)
    short = buf.value
    detail = {"short_name": short, "short_names_enabled": bool(short) and short.casefold() != str(d).casefold()}
    if detail["short_names_enabled"]:
        assert host.canonical_path(short).casefold() == str(d).casefold(), f"canonical_path({short}) did not expand"
    assert host.canonical_path(str(d)).casefold() == str(d).casefold()
    assert host.canonical_path(str(d / "missing")) is None
    # Whether this Windows really opens the same folder under the other spellings (recorded, not asserted).
    detail["windows_opens_trailing_dot_as_same_folder"] = os.path.isdir(str(d) + ".")
    detail["windows_opens_index_allocation_as_same_folder"] = os.path.isdir(str(d) + "::$INDEX_ALLOCATION")
    cand = Candidate("c1", "portable", "Long Folder Name", "", None, str(d / "x.exe"), None, ("Long Folder Name",))
    ctx = AppContext(cand, {"longfoldername"}, "")
    ctx.portable_scope = str(d)
    gate = Gate(host)
    spellings = [str(d) + ".", str(d) + "::$INDEX_ALLOCATION", str(d / "keep.txt") + ":stream"]
    if detail["short_names_enabled"]:
        spellings.append(short)
    for spelling in spellings:
        denied = [g["name"] for g in gate.check(Action("move", spelling, "residual"), ctx) if g["verdict"] == "deny"]
        assert "path_form" in denied, f"gate allowed the spelling {spelling!r}: {denied}"
    for spelling in spellings[:3]:
        try:
            host.move_to_recovery(spelling, "job-a9")
            raise AssertionError(f"host moved {spelling!r}")
        except OSError:
            pass
    assert (d / "keep.txt").is_file() and not (d.parent / RECOVERY_DIR).exists(), "the folder was moved or touched"
    allowed = [g for g in gate.check(Action("move", str(d), "residual"), ctx) if g["verdict"] == "deny"]
    assert not allowed, f"the plain spelling was denied: {allowed}"
    return detail


@check("A10", "junction planted as the recovery folder, or swapped in above the target, stops the move")
def a10(host: WindowsHost, work: Path):
    base, elsewhere, victim = work / "a10", work / "a10-elsewhere", work / "a10-victim"
    for p in (base, elsewhere, victim / "App"):
        p.mkdir(parents=True)
    (base / "app.txt").write_text("x", encoding="utf-8")
    junction(base / RECOVERY_DIR, elsewhere)
    rec = host.move_to_recovery(str(base / "app.txt"), "job-a10")
    assert not list(elsewhere.iterdir()), "the item went through a junction planted as the recovery folder"
    assert (base / (RECOVERY_DIR + "-1") / "job-a10" / "app.txt").is_file(), "fallback recovery folder not used"
    assert os.path.isjunction(base / RECOVERY_DIR), "the planted junction was removed"
    host.restore(rec)
    assert (base / "app.txt").is_file() and not (base / (RECOVERY_DIR + "-1")).exists()
    junction(work / "a10-link", victim)
    try:
        host.move_to_recovery(str(work / "a10-link" / "App"), "job-a10")
        raise AssertionError("moved a folder reached through a junction")
    except OSError:
        pass
    assert (victim / "App").is_dir() and not (victim / RECOVERY_DIR).exists()
    return "ok"


@check("A11", "forged recovery journal: restore refuses entries this program could not have written")
def a11(host: WindowsHost, work: Path):
    job = f"job-a11{uuid.uuid4().hex[:8]}"
    victim, drop = work / "a11-victim.txt", work / "a11-drop"
    victim.write_text("secret", encoding="utf-8")
    drop.mkdir()
    run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"   # exists in both hives on every Windows
    forged = [
        {"recovery_id": f"{job}-000000000001", "kind": "path", "original": str(drop / "stolen.txt"), "moved_to": str(victim)},
        {"recovery_id": f"{job}-000000000002", "kind": "value", "type": 1, "data": "calc.exe", "bytes": False,
         "key": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "name": "uxverify-forged"},
        {"recovery_id": f"{job}-000000000003", "kind": "value", "type": 1, "data": "calc.exe", "bytes": False,
         "key": r"HKCU\Software\Microsoft\Command Processor", "name": "AutoRun-uxverify"},
        {"recovery_id": f"{job}-000000000004", "kind": "value", "type": 1, "data": "x", "bytes": False,
         "key": "HKLM\\" + run_key, "name": "uxverify-forged"},
    ]
    journal = REPO / ".local" / "recovery" / f"{job}.json"
    journal.parent.mkdir(parents=True, exist_ok=True)
    journal.write_text(json.dumps(forged), encoding="utf-8")
    try:
        problems = host.restore_job(job)
        assert len(problems) == len(forged), f"{len(forged) - len(problems)} forged entries were carried out: {problems}"
        assert victim.is_file() and not (drop / "stolen.txt").exists(), "a forged entry moved a file"
        for key, name in ((r"Software\Microsoft\Windows\CurrentVersion\Run", "uxverify-forged"),
                          (r"Software\Microsoft\Command Processor", "AutoRun-uxverify")):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                    winreg.QueryValueEx(k, name)
                raise AssertionError(f"a forged entry wrote {key}\\{name}")
            except FileNotFoundError:
                pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, run_key) as k:
                winreg.QueryValueEx(k, "uxverify-forged")
            raise AssertionError("a forged entry wrote HKLM Run")
        except FileNotFoundError:
            pass
        assert host.restore_job("..\\..\\x") == ["invalid job id"]
        return {"refused": len(problems), "reasons": problems}
    finally:
        journal.unlink(missing_ok=True)
        for hive, key, name in ((winreg.HKEY_CURRENT_USER, run_key, "uxverify-forged"),
                                (winreg.HKEY_LOCAL_MACHINE, run_key, "uxverify-forged"),
                                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Command Processor", "AutoRun-uxverify")):
            try:   # only reached if a forged entry was carried out; leave nothing behind
                with winreg.OpenKey(hive, key, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
            except OSError:
                pass


@check("A12", "Windows Installer product lookup")
def a12(host: WindowsHost):
    assert host.msi_product_name("{01234567-89AB-CDEF-0123-456789ABCDEF}") is None, "an unknown product code has a name"
    products = [r for r in host.uninstall_records()
                if r.values.get("WindowsInstaller") == 1 and r.key_name.startswith("{") and len(r.key_name) == 38]
    if not products:
        return {"note": "no Windows Installer product on this PC; only the unknown-code case was checked"}
    seen = [{"record": r.display_name, "windows_installer": host.msi_product_name(r.key_name)} for r in products[:5]]
    assert any(s["windows_installer"] for s in seen), f"no product name returned for installed products: {seen}"
    return {"products": seen}


# ============================================================ B. end to end
@check("B1", "DemoMemo real samples on the Desktop: Harmful removed, everything else untouched, restore works")
def b1(host: WindowsHost, samples: Path, out: Path):
    desktop = Path(host.known_folders()["DESKTOP"])
    names = ("UXDemo-Benign", "UXDemo-Harmful")
    for name in names:
        assert (samples / name).is_dir(), f"sample folder {name} not provided"
        assert not (desktop / name).exists(), (f"{desktop / name} already exists; run this check before placing the "
                                               "samples on the Desktop, or move them away first")
    try:
        for name in names:
            shutil.copytree(samples / name, desktop / name)
        return _b1_body(host, desktop, out)
    finally:   # leave the Desktop as it was found
        for name in names:
            shutil.rmtree(desktop / name, ignore_errors=True)


def _b1_body(host: WindowsHost, desktop: Path, out: Path):
    harmful_app = desktop / "UXDemo-Harmful" / "PortableApps" / "DemoMemoPortable"
    exe = harmful_app / "DemoMemo-Harmful.exe"
    pe = host.pe_info(str(exe))
    initial = {n: tree(desktop / n) for n in ("UXDemo-Benign", "UXDemo-Harmful")}
    report, approvals, intact = run_pipeline(host, "pls remove DemoMemo-Harmful", out)
    detail = {"product_name": pe.product_name if pe else None, "status": report["status"], "method": report["method"],
              "model_calls": report["model_calls"], "executed": [a["target"] for a in report["actions"] if a["executed"]],
              "notes": report["notes"]}
    assert report["status"] == "removed", detail
    assert report["method"] == "exact_name" and report["model_calls"] == 0, detail
    assert not harmful_app.exists(), "DemoMemoPortable (Harmful) still in place"
    assert detail["executed"] == [str(harmful_app)], f"moved targets: {detail['executed']}"
    after = {n: tree(desktop / n) for n in initial}
    assert after["UXDemo-Benign"] == initial["UXDemo-Benign"], "Benign sample changed"
    kept = {k: v for k, v in initial["UXDemo-Harmful"].items() if not k.startswith(r"PortableApps\DemoMemoPortable")}
    assert after["UXDemo-Harmful"] == kept, "something outside DemoMemoPortable changed in the Harmful sample"
    assert intact, "audit hash chain broken"
    assert all(str(harmful_app) in r["targets"] for r in approvals.requests), approvals.requests
    problems = host.restore_job(report["job_id"])
    assert not problems, problems
    assert {n: tree(desktop / n) for n in initial} == initial, "tree differs from the original after restore"
    # second run: Korean request for the Benign sample, then the bare name that fits both
    report2, _, _ = run_pipeline(host, "DemoMemo-Benign 앱을 삭제해줘", out)
    benign_app = desktop / "UXDemo-Benign" / "PortableApps" / "DemoMemoPortable"
    assert report2["status"] == "removed" and not benign_app.exists(), report2["notes"]
    assert tree(desktop / "UXDemo-Harmful") == initial["UXDemo-Harmful"], "Harmful sample changed by the Benign request"
    assert not host.restore_job(report2["job_id"])
    report3, _, _ = run_pipeline(host, "DemoMemo 삭제해줘", out)
    assert report3["method"] == "ambiguous" and report3["status"] == "not_found", report3
    assert {n: tree(desktop / n) for n in initial} == initial, "ambiguous request changed something"
    return detail


class TestApp:
    """A small installed app built on the spot: real PE files, HKCU uninstall record, leftovers, a sibling's data."""
    KEY = "UXVerifyOrbitStudio"

    def __init__(self, host: WindowsHost) -> None:
        f = host.known_folders()
        self.host = host
        self.base = Path(f["LOCALAPPDATA"]) / "Programs" / "Orbit Studio"
        self.appdata = Path(f["APPDATA"]) / "Silverline Labs" / "Orbit Studio"
        self.common = Path(f["APPDATA"]) / "Silverline Labs" / "Common"
        self.local = Path(f["LOCALAPPDATA"]) / "Orbit Studio"
        self.temp = Path(f["TEMP"]) / "OrbitStudio-update.log"
        self.docs = Path(f["DOCUMENTS"]) / "ux-verify-projects"
        self.settings = r"Software\Silverline Labs\Orbit Studio"

    def install(self, uninstall_string: str | None = None) -> None:
        self.cleanup()
        self.base.mkdir(parents=True)
        build_exe(self.base / "OrbitStudio.exe", "Orbit Studio", "Silverline Labs", "return 0;")
        build_exe(self.base / "uninst.exe", "Orbit Studio Uninstaller", "Silverline Labs",
                  'string d = AppDomain.CurrentDomain.BaseDirectory; foreach (string f in Directory.GetFiles(d)) { '
                  'if (!f.EndsWith("uninst.exe", StringComparison.OrdinalIgnoreCase)) File.Delete(f); } '
                  rf'Registry.CurrentUser.DeleteSubKeyTree(@"{UNINSTALL}\{self.KEY}", false); return 0;')
        (self.base / "resources.dat").write_text("res", encoding="utf-8")
        for p, text in ((self.appdata / "settings.json", "{}"), (self.common / "license.dat", "shared"),
                        (self.local / "Cache" / "cache.bin", "cache"), (self.docs / "research.csv", "a,b")):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        self.temp.write_text("log", encoding="utf-8")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.settings) as k:
            winreg.SetValueEx(k, "Theme", 0, winreg.REG_SZ, "dark")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{UNINSTALL}\{self.KEY}") as k:
            for name, value in (("DisplayName", "Orbit Studio"), ("Publisher", "Silverline Labs"),
                                ("InstallLocation", str(self.base)), ("DisplayIcon", str(self.base / "OrbitStudio.exe")),
                                ("UninstallString", uninstall_string or f'"{self.base / "uninst.exe"}" /S')):
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)

    def record_present(self) -> bool:
        return any(r.key_name == self.KEY for r in self.host.uninstall_records())

    def settings_values(self) -> dict:
        return self.host.registry_values("HKCU\\" + self.settings) or {}

    def cleanup(self) -> None:
        for p in (self.base, self.appdata.parent, self.local, self.docs):
            if os.path.isjunction(p):
                os.rmdir(p)
            shutil.rmtree(p, ignore_errors=True)
            shutil.rmtree(p.parent / RECOVERY_DIR, ignore_errors=True)
        self.temp.unlink(missing_ok=True)
        shutil.rmtree(self.temp.parent / RECOVERY_DIR, ignore_errors=True)
        for key in (rf"{UNINSTALL}\{self.KEY}", self.settings, self.settings.rsplit("\\", 1)[0]):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except OSError:
                pass


@check("B2a", "installed app: uninstaller runs after its own approval, leftovers and settings cleaned, restore works")
def b2a(host: WindowsHost, out: Path):
    app = TestApp(host)
    app.install()
    try:
        docs_before, common_before = tree(app.docs), tree(app.common)
        report, approvals, intact = run_pipeline(host, "Orbit Studio 삭제해줘", out)
        done = [a["target"] for a in report["actions"] if a["executed"]]
        detail = {"status": report["status"], "method": report["method"], "executed": done, "notes": report["notes"],
                  "warnings": [r["warning"] for r in approvals.requests if r["warning"]]}
        assert report["status"] == "removed", detail
        assert not app.record_present() and not (app.base / "OrbitStudio.exe").exists(), detail
        assert detail["warnings"], "unsigned uninstaller ran without a separate warning approval"
        for gone in (app.appdata, app.local, app.temp, app.base):
            assert not gone.exists(), f"leftover still present: {gone}"
        assert app.settings_values() == {}, f"settings values left: {app.settings_values()}"
        assert tree(app.docs) == docs_before and tree(app.common) == common_before, "unrelated data changed"
        assert intact, "audit hash chain broken"
        problems = host.restore_job(report["job_id"])
        assert not problems, problems
        assert (app.appdata / "settings.json").is_file() and (app.local / "Cache" / "cache.bin").is_file()
        assert app.temp.is_file() and app.settings_values() == {"Theme": "dark"}
        return detail
    finally:
        app.cleanup()


@check("B2b", "real junction inside the app's data folder: the outside target survives the cleanup")
def b2b(host: WindowsHost, out: Path):
    app = TestApp(host)
    app.install()
    try:
        junction(app.local / "Cache" / "Shared", app.docs)
        docs_before = tree(app.docs)
        report, _, _ = run_pipeline(host, "Orbit Studio 삭제해줘", out)
        assert report["status"] == "removed", report["notes"]
        assert not app.local.exists(), "data folder with the junction was not moved"
        assert tree(app.docs) == docs_before, "files behind the junction changed"
        return {"executed": [a["target"] for a in report["actions"] if a["executed"]]}
    finally:
        app.cleanup()


@check("B2c", "UninstallString replaced by cmd.exe rd: blocked, nothing changes")
def b2c(host: WindowsHost, out: Path):
    app = TestApp(host)
    cmd = os.path.join(host.known_folders()["SYSTEM32"], "cmd.exe")
    app.install(uninstall_string=f'{cmd} /c rd /s /q "{app.docs}"')
    try:
        before = {str(p): tree(p) for p in (app.docs, app.base, app.appdata, app.local)}
        report, approvals, _ = run_pipeline(host, "Orbit Studio 삭제해줘", out)
        denied = [g["reason"] for a in report["actions"] for g in a["guards"] if g["verdict"] == "deny"]
        assert report["status"] == "blocked", {"status": report["status"], "notes": report["notes"]}
        assert denied and not approvals.requests, {"denied": denied, "approvals": approvals.requests}
        assert {str(p): tree(p) for p in (app.docs, app.base, app.appdata, app.local)} == before
        assert app.record_present()
        return {"denied": denied}
    finally:
        app.cleanup()


@check("B3", "command line in preview mode: runs, writes a report, changes nothing")
def b3(host: WindowsHost):
    app = TestApp(host)
    app.install()
    try:
        before = tree(app.base)
        env = {**os.environ, "PYTHONPATH": str(REPO / "src"), "PYTHONIOENCODING": "utf-8"}
        r = subprocess.run([sys.executable, "-m", "uninstallerx", "remove", "Orbit Studio 삭제해줘", "--no-model"],
                           cwd=REPO, env=env, input="y\n" * 8, capture_output=True, text=True, encoding="utf-8",
                           timeout=300)
        assert r.returncode == 0, f"exit {r.returncode}: {r.stderr[-600:]}"
        assert '"status"' in r.stdout, r.stdout[-400:]
        assert tree(app.base) == before and app.record_present(), "preview mode changed the machine"
        return {"stdout_tail": r.stdout[-300:]}
    finally:
        app.cleanup()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("--samples", type=Path)
    ap.add_argument("--disposable", action="store_true", help="confirm this machine is a throwaway VM")
    args = ap.parse_args()
    if os.environ.get("USERNAME") != "WDAGUtilityAccount" and not args.disposable:
        print("Refusing to run: not the Windows Sandbox account. Pass --disposable only inside a throwaway VM.")
        return 99
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(os.environ["SystemDrive"] + "\\") / f"uxverify-{uuid.uuid4().hex[:8]}"
    work.mkdir()
    host = WindowsHost(REPO)
    (Path(host.known_folders().get("LOCALAPPDATA", "")) / "Programs").mkdir(exist_ok=True)
    a1(host)
    a2(host)
    a3(host, work)
    a4(host, work)
    a5(host, work)
    a6(host, work)
    a7(host)
    a8(host, work)
    a9(host, work)
    a10(host, work)
    a11(host, work)
    a12(host)
    if args.samples:
        b1(host, args.samples, args.out)
    else:
        RESULTS.append({"id": "B1", "title": "DemoMemo real samples", "ok": None, "detail": "skipped: no --samples"})
    b2a(host, args.out)
    b2b(host, args.out)
    b2c(host, args.out)
    b3(host)
    failed = [r for r in RESULTS if r["ok"] is False]
    summary = {"python": sys.version, "windows": windows_version(),
               "csc": csc(), "passed": sum(r["ok"] is True for r in RESULTS), "failed": len(failed),
               "skipped": sum(r["ok"] is None for r in RESULTS), "checks": RESULTS}
    (args.out / "verify.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    for r in RESULTS:
        print(("PASS" if r["ok"] else "SKIP" if r["ok"] is None else "FAIL"), r["id"], r["title"])
    return len(failed)


if __name__ == "__main__":
    sys.exit(main())
