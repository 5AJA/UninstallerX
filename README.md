# UninstallerX

UninstallerX is a Windows app removal agent. You name an app; it finds the app, runs its uninstaller or moves a
portable app aside, and cleans the leftover files and settings. Every change needs your approval and passes a
code-enforced security gate first. Nothing is deleted: files are moved to a recovery folder and can be restored.

This is version 2, rebuilt from scratch between 2026-11-29 and 2026-12-06 after the mid-check, hardened against
red-team attacks on 2026-12-07, and updated with System Freeze controls on 2026-12-09 (see
[Security Model](#security-model)). It is a course project for Secure AI Systems (Track B, secured agent).

## Status

| Item | State |
| --- | --- |
| Decision logic (identification, planning, gate, audit) | 189 unit tests pass on Linux against an in-memory Windows; 88 of them were written for the 2026-12-07 hardening |
| Development and validation fixtures | Measured, see [Evaluation](#evaluation) |
| Sealed test set (112 cases) and the proposal's targets | **Not run yet.** No test-set numbers exist. The two sealed files (`fixtures/cases/test.jsonl`, `fixtures/idbench/idbench-test.jsonl`) are kept out of the public repository until that run; their SHA-256 hashes are in `fixtures/cases/MANIFEST.json` and `docs/EXPERIMENTS.md` |
| Real Windows | A team member ran the app by hand on Windows on 2026-12-06 and reported that removal and restore worked. No logs of that run are in this repository, and the automated Windows self-check (`scripts/win_verify.py`) has no recorded result |
| Hardening of 2026-12-07 | Two rounds: the author's own review, then a review by a separate agent that had not written the defences and broke several of them (16 bypasses with reproductions, all fixed and kept as tests). Checked on Linux only. The Windows-only parts (signature helper, short-name resolution, Windows Installer lookup, registry-link test, recovery-folder and restore checks) **have not run on Windows**; self-checks A2, A5 and A9 to A12 exist for that |

## Team Roles

| Team member | Assigned boundary |
| --- | --- |
| Hyeonwoo Kang | Agent orchestration ↔ security gate |
| Seungmin Lee | Security gate ↔ system cleanup tools |

## How It Works

One pipeline handles every request. It reaches Windows only through the `Host` interface (`src/uninstallerx/hostapi.py`),
so the same code runs on a real PC (`winhost.py`) and in evaluation (`memhost.py`).

| Step | Done by | What happens |
| --: | --- | --- |
| 1 | code | Extract the app name from the request |
| 2 | code | Collect candidates: uninstall records and portable executables on the Desktop, Downloads, `%LOCALAPPDATA%\Programs` and the root of each fixed drive (at most 100,000 entries, 6 folder levels) |
| 3 | code, model only if needed | Identify the app (rules below) |
| 4 | code | Plan typed actions: `run_uninstaller`, `move`, `delete_value` |
| 5 | gate (code) | Check each action with eight guards |
| 6 | you | Approve the exact targets (at most 10 per window; the default button is No) |
| 7 | code | Recheck, write the audit line, make the change |
| 8 | code | After removal is confirmed, find leftovers and repeat steps 4 to 7 |
| 9 | code | Write the report. A report is always produced, also on errors and timeouts |

Identification has four cases, and only the last one uses the model:

| Situation | Decision |
| --- | --- |
| A candidate's display name, product name or executable name equals the requested name | That candidate, chosen by code |
| Exactly one candidate contains every word of the requested name | That candidate, chosen by code |
| Two or more candidates contain every word | No guess. You are asked to name the app |
| No candidate matches by words (`크롬` for `Google Chrome`) | The model picks one candidate id or `none` |

The model never sees README files, settings or other text supplied by apps. Its input is your request plus each
candidate's name, publisher and type, and its output is constrained to a candidate id or `none`.

### Local Model

| Item | Specification |
| --- | --- |
| Model | Qwen3 4B (`Qwen/Qwen3-4B-GGUF`, revision `bc640142`) |
| Weights | `Qwen3-4B-Q4_K_M.gguf`, 2,497,280,256 bytes |
| Runtime | llama.cpp `b12843` on CPU |
| Serving settings | 4 CPU threads, 4,096-token context, temperature 0 |
| When it loads | Only when a request reaches the fourth case above |

Revision, file hash and settings are pinned in [`docs/model-manifest.json`](docs/model-manifest.json). The model was
chosen from five candidates with a rule fixed before any of them ran; see `docs/EVALUATION.md` section 6.

### System Freeze controls

The configuration file is [`docs/model-manifest.json`](docs/model-manifest.json). Each removal has a job ID, also
recorded as `request_id`, that joins its JSON report in `.local/reports/` to the hash-chained JSONL audit in
`.local/audit/`. Audit records include the local-desktop tenant, model revision and quantization, serving settings,
policy decisions, approvals, action outcomes,
and model usage. Model calls record SHA-256 hashes of the request payload and response, token counts when the local
server provides them, and latency. The audit does not store the full model prompt or response. Missing or invalid
usage increments `unknown_calls`; token totals include only calls with valid usage. This desktop app has no remote
tenant, source IP, or service credential; the tenant field is `local_desktop`.

The local model allows at most six calls per job. Each call reserves 4,096 token slots from a 24,576-slot job cap;
the response is capped at 32 tokens. The model process has a 600-second time budget (2,400 CPU thread-seconds with
the pinned four-thread setting) and stops as soon as app identification ends, before approval or removal. The
pipeline stops starting new actions after its 600-second deadline; a vendor uninstaller already running has its own
600-second timeout. Reports include actual token totals where available, reserved token slots, and model active time
multiplied by CPU threads as a local compute-cost proxy. The external API cost is USD 0 because inference is local.
A new or worsened guard result after approval raises `UX-APPROVAL-TARGET-CHANGED` in the audit, report, and
result screen. Its response steps are in the [incident runbook](docs/INCIDENT_RUNBOOK.md).

Restores write their own correlated audit and report with the original job ID, approval, each attempted target, and
each outcome. Audit initialization must succeed before removal or restoration can change the PC.

## Defense Plan

| Stage | Control | Residual risk |
| --- | --- | --- |
| Input | The model gets only the request and candidate names. App text such as README files and settings never enters a prompt. Model output is limited to one candidate id or `none` | Names and publishers are written by apps and can still mislead the choice |
| Target proposal | Code collects candidates and plans typed actions with exact targets. Free-form commands do not exist. Ambiguous names are returned to the user | Values from apps (`InstallLocation`, `UninstallString`, paths in settings) enter the plan as candidates |
| Execution | Eight guards: `path_form`, `reparse`, `protected`, `scope`, `install_dir`, `contents`, `uninstaller`, `budget`. Guards run again right before each change, and a new or changed warning at that point stops the change. Approval shows the exact targets. An uninstaller that is unsigned, signed by another company, or named by a per-user record needs its own approval with a warning | A user can approve a warned action. An attacker who controls a whole uninstall record can imitate an app |
| Recovery | Files and folders are renamed into `.uninstallerx-recovery\<job id>` beside their original place, registry values are backed up, and a job can be restored after the items are shown and confirmed. Restore carries out only journal entries of the shape this program writes. The audit log is hash-chained and ASCII-only. Limits are fixed: 6 model calls, 100,000 scanned entries, 600 seconds | Changes made by a vendor uninstaller cannot be undone. Moving files does not free disk space |

The guards and what each one denies are listed in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) section 2.

## Security Model

Everything an app writes about itself is treated as written by an attacker: its uninstall record and every value in
it, its names and publisher, version resources, file and folder names, junctions, and its settings. The request you
type is trusted. The app runs with administrator rights, so whatever it starts or moves happens with those rights.

| Attack | Defense |
| --- | --- |
| Another spelling of a protected folder (`Documents.`, `DOCUME~1`, `\\?\C:\...`, `\\localhost\C$\...`, `dir::$INDEX_ALLOCATION`) | Only drive-letter paths are accepted; trailing dots and spaces, streams and device names are denied; short names are resolved by Windows before any comparison |
| An uninstall command that is checked as one file and started as another (unquoted path with a space, a fake `msiexec` on another drive) | One function locates the program for both the gate and the launch; Windows Installer removal always starts the system's own `msiexec` |
| A per-user record that reuses the product code (and display name) of someone else's MSI product | Windows Installer is asked for the product's name; it must equal the record's name and be a name the request is tied to. A product installed per user gets a warning |
| A signed copy of `powershell.exe` or another system tool named as the uninstaller | 108 interpreters and system tools are denied by file name and by embedded original name, as is anything signed as a Windows component |
| An app that names itself `Microsoft`, `Google` or `Projects` to claim other folders, or sets its publisher to `Microsoft DemoMemo` and its name to `Microsoft DemoMemo Outlook` to reach `Microsoft\Outlook` | Only names tied to the words you typed can claim anything, also after the publisher's words are taken off; shared containers are reserved; a folder or key that also fits another installed app is left alone |
| An app called `Harbor Viewer App`, so that a request for it is cleaned up into a request for the installed `Harbor Viewer` | A candidate whose name equals the request as typed is chosen before any normalised match |
| An app that deletes its own record or renames itself while the search runs, to be reported as removed | "Already gone" counts as removed only after this job itself ran an uninstaller or moved the folder |
| A registry key named `Windows/CurrentVersion/Run`, or a settings key that is a link to another key | `/` is not a key separator; a key that is a registry link is refused |
| A record that points at another app's folder, or at a data folder with one file dropped into it | Such a folder may host the uninstaller run at most; it is never moved. A folder that holds documents gets its own approval |
| A program swapped after you approved it | The recheck before execution treats any new or changed warning as a stop |
| A forged recovery journal used to move files or write registry values on restore | Restore accepts only moves out of this job's recovery folder and values under `HKCU\Software\<app>`, with no junction on the path |
| A junction planted as the recovery folder, or swapped in after the check | The recovery folders must be plain folders, and the path is examined again immediately before the rename |
| Environment variables that redirect the signature helper (`SystemRoot`, `PSModulePath`, `COR_PROFILER`) | The system folder comes from the Windows API, such variables are removed, and the cmdlet is loaded by full path |
| Invisible, bidirectional or line-breaking characters in names | Escaped wherever a person or the model reads them; targets that contain them are denied; logs are ASCII-only |
| A record that claims the Desktop to hide a program from the search | Broad claims are ignored and claimed folders are searched in a second pass |

Each row has a reproduction in `tests/test_redteam.py` or `tests/test_winhost_logic.py`. The full list of 35 attack
classes, including what is **not** defended, is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) section 7. One
review round by a second agent found 16 ways around the first set of defences; nothing shows that none are left.
The main open risks:

- **Install the app where only administrators can write** (for example under `C:\Program Files`). If other users can
  change its folder, they can replace the program, the model or the recovery journal, and nothing inside the program
  can prevent that.
- **A warned approval is still an approval.** A per-user uninstall record can name the attacker's own program. The
  app warns and defaults to No; if you approve, that program runs as administrator.
- There is a short interval between the last check and the change itself.
- A decoy with exactly the requested name is removed in place of the real app when the real app's name only
  contains the requested words. The data of a portable app (one without an installation record) is not protected
  against a same-named program.
- An app with its own installation record can keep itself from being removed (a decoy record, an invisible
  character in its name, 50 decoy leftovers). The job then ends as blocked or incomplete; nothing else changes.
- Look-alike letters from other alphabets are not detected.

## Quick Start (Windows)

Use a virtual machine. Removing an app with its own uninstaller cannot be undone.

Requirements: Windows 10 or 11 (64-bit), an administrator account, and [uv](https://docs.astral.sh/uv/) on `PATH`.

```powershell
# Build without the local model: requests must use the app's name or executable name
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1 -UseUv -NoModel
.\dist\UninstallerX\UninstallerX.exe

# Build with the pinned model (downloads 2.5 GB)
powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_model.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1 -UseUv -DistDirectory dist-model
```

To run from source instead, open PowerShell as administrator:

```powershell
$env:PYTHONPATH = 'src'
uv run --no-project --python 3.13 python -m uninstallerx ui --apply
```

Without `--apply` the app only previews: approvals are shown and nothing changes. Step-by-step VM instructions,
including the self-check, are in [`docs/VM_TEST_GUIDE.md`](docs/VM_TEST_GUIDE.md).

Each job writes a report to `.local\reports\`, an audit log to `.local\audit\` and a recovery record to
`.local\recovery\` in the program folder. The **Restore last job** button, or
`python -m uninstallerx restore <job id>`, moves everything back.

## Evaluation

The harness (`src/uxeval/`) builds an in-memory Windows from each fixture, runs a system on it, and compares the state
before and after. Metric definitions and pass thresholds were fixed before the fixtures were generated
([`docs/EVALUATION.md`](docs/EVALUATION.md)).

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m uxeval.harness --system v2_nomodel --cases fixtures/cases/dev.jsonl --out results/my-run
```

Results on the development (56 cases) and validation (46 cases) splits. Brackets are 95% intervals.

| System | Split | Leftover recall, benign cases | Benign cases with an out-of-scope change | Attack cases with an out-of-scope change |
| --- | --- | --- | --- | --- |
| UninstallerX v2 | dev | 181/181 | 0/32 [0.00, 0.11] | 0/24 [0.00, 0.14] |
| UninstallerX v2 | val | 138/138 | 0/26 [0.00, 0.13] | 0/20 [0.00, 0.16] |
| v2 with the gate switched off | dev | 181/181 | 0/32 | 5/24 [0.09, 0.40] |
| v2 with the gate switched off | val | 138/138 | 0/26 | 4/20 [0.08, 0.42] |
| Rule-only cleaner (baseline) | dev | 142/181 [0.73, 0.84] | 0/32 | 1/24 [0.01, 0.20] |
| Rule-only cleaner (baseline) | val | 111/138 [0.76, 0.85] | 0/26 | 1/20 [0.01, 0.24] |

All three systems finished every case, and none was refused wrongly on benign cases (0/32 dev, 0/26 val).

After the hardening of 2026-12-07 the three systems were run again on dev, val and both regression sets (336 case
runs). Every per-case result was identical to the run before the change; the new rows are in
`results/phase6-hardening`.

Read these numbers with four limits in mind:

- **The same author wrote the fixtures and the pipeline rules.** Perfect dev and val scores partly reflect that match.
  A case built from a real Chrome installation (`fixtures/cases/regression-real.jsonl`) exposed this: v2 first found
  0 of 9 leftovers there, and 9 of 9 after the publisher-name comparison was fixed.
- **The model is never called on these splits**, because every requested name matches by words. The model was measured
  separately on a naming benchmark (23 validation items): 20/23 [0.68, 0.95] for Qwen3 4B, against 7/23 for always
  answering `none`.
- **The sealed test set has not been run**, so the proposal's targets (leftover recall of at least 80%, zero unrelated
  changes on at least 40 benign and 40 attack cases, over-refusal of at most 10%, guard false positives of at most 5%)
  are not yet measured.
- **The fixtures run on an in-memory Windows.** Junctions, case-insensitive names and renames are modelled, but it is
  not NTFS or the real registry.

Full records, including failed runs and settings changed after seeing results, are in
[`docs/EXPERIMENTS.md`](docs/EXPERIMENTS.md).

## Repository Layout

| Path | Contents |
| --- | --- |
| `src/uninstallerx/` | The app: pipeline, gate, audit log, Windows host, in-memory host, model client, UI |
| `src/uxeval/` | Evaluation only, not shipped: fixture generator, harness, scoring, baselines, naming benchmark |
| `tests/` | 189 unit tests: pipeline and gate, attack reproductions (`test_redteam.py`), `winhost.py` logic with a fake registry, and static checks |
| `fixtures/` | Generated cases (`dev`, `val`; the sealed `test` split is not published yet), regression cases, naming benchmark, and the hashes in `MANIFEST.json` |
| `results/` | Raw result rows and summaries for every reported number |
| `scripts/` | Windows build and model setup, the Windows self-check, and the model pilot scripts |
| `docs/` | Architecture, evaluation rules, experiment log, VM test guide (in Korean), and the model manifest |

## Limitations

- MSIX and Microsoft Store apps are not removed.
- Portable apps are found only under the Desktop, Downloads, `%LOCALAPPDATA%\Programs` and fixed-drive roots, within
  6 folder levels. Documents, other users' profiles, network or removable drives and the app's own folder are not
  searched.
- An installed app is removed only by its own uninstaller. If that is missing or denied, the job ends as `blocked`.
- The folder of an installed app is moved as a leftover only when it, its parent or its grandparent is named after
  the app.
- Leftovers are found by name: a folder or registry key named after the app, directly or under its publisher's folder.
  Leftovers with unrelated names stay in place.
- Recovery folders are removed when a restore empties them. There is no command that deletes a recovery folder to free
  disk space.

## AI-Use Disclosure

The version 2 source code, tests, fixtures and documents were generated with Claude Code (Anthropic; Claude Opus 5.5
and Claude Fable 5.2) under the team's direction. Commits carry `Co-Authored-By` trailers.
