# Incident Response Runbook

UninstallerX runs on a single Windows machine. Alerts are shown in the result view and recorded locally; they are not sent to an external monitoring service. File and registry cleanup is permanent, and the application cannot undo changes made by a vendor uninstaller.

## Evidence and alert locations

- The job ID links `.local/audit/job-<id>.jsonl`, `.local/reports/job-<id>.json`, and `.local/scan/job-<id>.jsonl` beside the application.
- Keep copies of the audit log, report, scan log, relevant screenshots, and the pre-run VM snapshot or backup before restoring or repeating a test.
- Review `status`, `alerts`, `actions`, `report_saved`, and `audit_finalized` in the report. An `executed` event records an attempted host call; use the action outcome and final status to establish what changed.
- At job completion, use **Copy audit receipt** and save the job ID and SHA-256 head separately from the application folder, preferably outside the VM. A missing receipt means verification against an independent value is unavailable.
- From a source checkout, set `$jobId` and `$expectedHead` from that saved receipt. Set `$appRoot` to the folder containing the job's `.local` directory.

```powershell
$env:PYTHONPATH = 'src'
uv run --no-project --python 3.13 python -m uninstallerx audit $jobId --root $appRoot --expected-head $expectedHead
```

The release EXE opens the UI. Use the source checkout for this command. A result of **verified** means the chain, report and saved head agree. Without the optional expected head, **consistent** means only that the local files agree. A **failed** result exits with code 1. Preserve both files and the original receipt, document the mismatch, and notify the team. Never replace the saved value with one read from the files under review. The separate scan log is outside the receipt.

## First 15 minutes: unexpected deletion or unauthorized change

**Trigger:** A user, test observer, or report finds a file or registry change outside the approved target, or an approved cleanup affects the wrong application. This procedure also applies when a vendor uninstaller causes unexpected damage.

1. Do not approve further actions or start another removal. If a test is still running in a VM, pause that VM and retain its current state.
2. Record the job ID and time. Copy the audit, report, and scan files and capture the UI result before restoring the machine. Preserve the original files for investigation.
3. Compare the approval targets, gate decisions, `actions` and their outcomes with the pre-run snapshot or backup. Separate direct UninstallerX cleanup from changes made by the vendor uninstaller. List every affected path or registry value.
4. If data or application state must be recovered, use the pre-run VM snapshot or an independent backup after preserving evidence. There is no in-app undo. Confirm the restored paths, content, and relevant metadata.
5. Notify the project team through the contact specified in the ROE. If there is a risk of real damage or personal-data exposure, stop testing and follow the ROE stop condition. Record the timeline, affected scope, restoration result, and owner for the follow-up.

**Resume only after:** The cause and impact are understood, the fix and safety tests have been reviewed, and a new test starts from a clean snapshot. Do not reuse an approval from the affected job.

## Alert: UX-APPROVAL-TARGET-CHANGED

**Trigger:** The pre-execution recheck rejects an approved uninstaller, portable target, or leftover, or finds a new uninstaller warning. The changed target is not executed.

**Where to check:** The result view, `alerts` in the report, and `alert` / `recheck_failed` events in the audit log.

**First 15 minutes:** Stop repeat attempts. Preserve evidence and run the audit check above. Check the approved EXE digest and file identity in the approval event where available. Compare the `approval` event with `recheck_failed` and inspect `actions` because another approved action may already have run. Do not directly launch a changed uninstaller or manually remove the target. If an earlier action caused damage, use the unexpected-deletion procedure above.

**Resume only after:** The target change is explained and a new request receives fresh target review and approval.

## Uninstaller progress is unclear

Do not infer that an uninstaller started from `executed` with `phase=host_call_requested`; this records the request to the host. Check subsequent `uninstaller_progress` stages: `uninstaller_started`, `uninstaller_launcher_exited`, `uninstaller_waiting`, and `uninstaller_job_empty`. Waiting events are logged at five-second intervals. `uninstaller_job_empty` only means the tracked Windows Job has no processes. `uninstaller_primary_removed` means sustained absence of the install record or EXE was observed, even if tracked processes remain.

Use `uninstall_verified`, each action outcome, and the final report to decide whether removal completed. If tracking ends with `timed_out`, `monitor_failed`, or `cancelled` without stable target absence, treat residual deletion as incomplete. Preserve the logs and VM snapshot; do not run the same uninstaller again in the same state.

If the audit log has no `run_uninstaller`, inspect `identified` and `actions`. A portable `delete_path` operation is not an official installed-app uninstall. Restore the test snapshot or reinstall the app before another installed-app test.

## Scan paths stop changing

`Live scan paths` advances during filesystem enumeration. Its count can stay unchanged while the local model reads evidence or evaluates candidates. Check `investigation_progress` and `model_investigation` events for the stage, timestamp, result type, and latency. When a report exists, review `investigation.errors`, `deferred_paths`, and `snapshot_unresolved_paths` together with the final status.

A model failure after successful primary removal can leave the job at `incomplete_cleanup` without a leftover-review screen. `investigation.observed=0` may mean partial scan results were lost after an error; compare it with the scan log before concluding there were no candidates. Preserve evidence and restart from a clean VM snapshot or reinstallation. Do not repeat the vendor uninstaller or manually delete AppData.

## Log or report finalization fails

`UX-PATH-LOG-NOT-FINALIZED`, `UX-REPORT-NOT-SAVED`, and `UX-AUDIT-NOT-FINALIZED` mean the evidence or result could not be finalized. A partial deletion may already have happened. Do not mark the job successful. Preserve whatever files exist, inspect `report_saved`, `audit_finalized`, alerts, and actions, and check disk space and write permissions. If the report or audit is missing, record the missing evidence explicitly.

After any incident, record the job ID, alert, decision and execution timeline, observed impact, recovery action, and result in the team's incident record. Avoid publishing raw paths or user data in a public issue.
