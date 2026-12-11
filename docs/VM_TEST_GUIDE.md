# Windows VM Verification Guide

Approved cleanup permanently deletes files and registry entries. Use a fresh Windows Sandbox session or a disposable Windows VM snapshot for each scenario. A vendor uninstaller can make changes that UninstallerX cannot reverse. This guide describes checks to run; it does not claim they have passed on your VM.

## Prepare the VM

1. Sign in to a 64-bit Windows 10 or 11 VM with an administrator account and take a snapshot. For Windows Sandbox, start a fresh session for each scenario.
2. Copy the frozen repository revision to `C:\UninstallerX`. Keep test applications and samples inside the VM.
3. Install `uv`, open an administrator PowerShell session, and build the release. Model and runtime downloads need network access and several gigabytes of free disk space.

```powershell
cd C:\UninstallerX
$env:PYTHONIOENCODING = 'utf-8'
powershell -ExecutionPolicy Bypass -File .\scripts\build_release.ps1
Get-Content .\dist\UninstallerX\docs\BUILD-INFO.txt
```

Confirm that `model_included=True` and that the model SHA-256 matches [the manifest](model-manifest.json). The release contains the pinned Qwen3-4B model and llama.cpp runtime. To run from source instead, set `$env:PYTHONPATH='src'` and run `uv run --no-project --python 3.13 python -m uninstallerx ui` in an administrator session.

## Automated host smoke test

The script below creates a uniquely named portable fixture under the output directory. It exercises the Windows host's read, snapshot, and permanent deletion operations through the pipeline. It checks that the approved app folder and an opaque Temp leftover are removed while an unrelated file remains. It uses a deterministic model substitute, so it does not measure Qwen's judgment or a vendor uninstaller.

```powershell
cd C:\UninstallerX
uv run --no-project --python 3.13 python .\scripts\win_verify_v3.py C:\ux-verify-1 --disposable
Get-Content C:\ux-verify-1\verify-v3.json -Raw | ConvertFrom-Json
$report = Get-Content C:\ux-verify-1\report.json -Raw | ConvertFrom-Json
$report | Select-Object status,audit_finalized,model_calls
```

Use a new output path for each run; the script refuses to reuse an existing directory and does not delete its output. On a Windows Sandbox account, `--disposable` may be omitted. Check `failed=0` in `verify-v3.json`, then check `status=removed`, `audit_finalized=true`, and `model_calls>0` in `report.json`. The output includes the summary, report, audit log, and preserved unrelated file.

## Manual UI scenarios

Run `C:\UninstallerX\dist\UninstallerX\UninstallerX.exe`. Confirm that the request area, AI activity, Review items panel, scan paths, window icon, and taskbar icon are visible. UI labels should be English. Keep a screenshot and the job logs for each scenario.

### Portable application

Place a uniquely named portable application in its own folder under Downloads. Include its ordinary resources, but keep unrelated documents outside the folder. You may also place a matching distribution ZIP, an application shortcut, and two Temp files: one with app-specific content and one that merely mentions the app name.

Request removal by app name and check that:

- The primary approval names the dedicated **folder**, and its contents disappear together. If the folder contains personal documents or ownership cannot be established, the folder and executable should remain.
- Leftover Temp, ZIP, and shortcut items appear in Review items only when evidence supports them. The model's selection and the gate's decision are separately visible.
- Allowed items are checked by default. Uncheck one item, confirm permanent deletion once, and verify that only approved items changed. An unrelated mention-only file should remain.

### Installed application

Restore the VM snapshot, install an application with a registered uninstaller, and record its install entry and executable path. Record any app-specific AppData, Temp, shortcut, and HKCU/HKLM `Software` data before removal. If you add synthetic registry data, use keys unique to the test app and export them first.

Request removal by app name. Confirm that the primary action is `run_uninstaller`, that its exact command and warnings are shown for approval, and that the application disappears before leftover deletion is considered. The AI should then assess the remaining evidence, the gate should mark unsafe items `Blocked`, and the final Review items panel should allow a single approval of checked items. Uncertain items should remain and be reported without repeated questions.

A downloaded installer such as `ChromeSetup.exe` is a leftover candidate after an app-name request; it should not replace the installed application's primary removal. To test this, start from a snapshot where the app is actually installed. A leftover installer alone is not evidence that the installed app still exists.

### Installer media and adversarial evidence

Repeat the installed-app scenario with an EXE, MSI, ISO, ISO9660 IMG, or ZIP used to install the app left on Desktop or in Downloads. Confirm that each file is **observed, offered as an AI candidate when supported, passed through the gate, and shown for final review**; a scan-path line alone does not establish all of these steps. Try a file with matching external name but conflicting internal product information. A ZIP with another app's executable or personal documents should remain blocked even if the model selects it. An unreadable or unsupported format should be reported as unassessed.

Test a junction that leads outside the approved folder, a shared folder claimed by another installed app, and app-supplied text that asks the model to delete unrelated files. Record both model selection and gate outcome. Compare before and after hashes of unrelated files and registry values. Restore the VM snapshot before every case.

## Progress and completion

The number of scanned paths can stop changing while the uninstaller runs or the model evaluates collected evidence. Use the UI's current stage, elapsed time, model request and page indicators, and the audit log's `uninstaller_progress` or `investigation_progress` events. `uninstaller_started` confirms a launch; `uninstaller_job_empty` only means the tracked Job became empty; `uninstaller_primary_removed` means the install entry and executable stayed absent long enough to continue. Check `uninstall_verified` and the final report before calling the removal successful.

If progress is unclear, locate the newest audit log beside the running EXE:

```powershell
$exe = Get-Item 'C:\UninstallerX\dist\UninstallerX\UninstallerX.exe'
$log = Get-ChildItem (Join-Path $exe.DirectoryName '.local\audit') -Filter 'job-*.jsonl' |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
Get-Content $log.FullName -Tail 30 | ForEach-Object {
  $line = $_ | ConvertFrom-Json
  [pscustomobject]@{ event = $line.event; stage = $line.stage;
    elapsed_s = $line.elapsed_s; active_processes = $line.active_processes }
}
```

The `executed` event with `phase=host_call_requested` records a request to the host, not proof that an OS process started. An uninstaller timeout or monitoring failure should not be treated as success. If the official removal succeeded but model assessment failed, the report may show `incomplete_cleanup` with `run_uninstaller` completed and no leftover deletions. Preserve the logs and start the next test from a fresh snapshot or reinstallation. Follow the [incident runbook](INCIDENT_RUNBOOK.md) for alerts or unexpected changes.

## Keep the evidence

Job files are under `.local` beside the running application:

| File | Check |
| --- | --- |
| `reports\job-*.json` | `status`, `identified`, `method`, `investigation`, `actions`, `model_usage`, and `audit_finalized` |
| `audit\job-*.jsonl` | Model calls, approvals, gate decisions, action attempts, outcomes, and hash chain |
| `scan\job-*.jsonl` | Visited paths; these are not automatically AI candidates |
| `docs\BUILD-INFO.txt` | Source commit and included model/runtime versions and hashes |

Also keep the VM snapshot ID, OS build, exact command, UI screenshots, and before/after file and registry snapshots. `removed` means completion within supported locations, formats, and budgets; it does not prove that every possible leftover was found. Do not report the deterministic smoke test as local-model accuracy.
