# Architecture and Safety Boundaries

UninstallerX combines code-based discovery and guarded removal with a local model that judges leftover evidence. The UI and CLI use the same removal pipeline. `WindowsHost` operates on Windows; `MemoryHost` provides an isolated host for evaluation.

```mermaid
flowchart LR
    U[User request] --> D[Code: discover uninstall records and executables]
    D --> I[Code and model when needed: identify the app]
    I --> P[Code: plan registered uninstaller or portable app folder]
    P --> A[User: approve primary removal]
    A --> H[Host: remove and verify primary target]
    H --> S[Code: collect bounded leftover candidates and evidence]
    S --> M[Qwen3-4B: inspect, select, or defer observed IDs]
    M --> G[Code: security gate]
    G --> R[User: review items and confirm permanent deletion]
    R --> X[Host: recheck and delete approved items]
    X --> L[Report, audit log, and scan path log]
```

## Model responsibility

The model judges whether an observed leftover candidate belongs to the requested app. Code gathers candidates from names, metadata, file contents, registry values, and shortcut targets; that search is not the final ownership decision. The model can request one additional bounded read or search, then assess up to three pages of four candidates each. It returns observed candidate IDs, evidence IDs, and reasons. Uncertain candidates remain in place and are recorded in the result.

The model cannot access the filesystem or registry directly, supply a deletion path, or execute a command. `model.py` checks the JSON structure, duplicate keys, completion status, allowed IDs, evidence IDs, and response size. Executable paths, file contents, registry data, and archive contents are untrusted input. Prompt instructions separate that data from the user's request. The independent gate and user review remain necessary because model ownership decisions can be wrong.

The pinned model is Qwen3-4B Q4_K_M GGUF on the llama.cpp CPU runtime. Its revision, hashes, and settings are in [the model manifest](model-manifest.json). The model runs for identification and leftover assessment, and is stopped while waiting for an uninstaller or user review. The release build requires the model.

## Discovery and evidence

`discovery.py` reads registered uninstall entries and finds portable executable candidates. `investigator.py` visits bounded locations after primary removal:

| Source | Evidence collected |
| --- | --- |
| App data and temporary locations | Roaming AppData, LocalAppData, LocalLow, ProgramData, Temp, verified install folders, and portable source folders. Names, bounded content excerpts, folder children, and file identity are observed. |
| Desktop and Downloads | Files at each root and one directory level below it, regardless of extension. EXE PE product and company, MSI product and manufacturer, ISO9660 ISO/IMG volume and root names, and ZIP executable member names are read within format budgets. Images are not mounted and ZIPs are not extracted. |
| Shortcuts | User and shared Desktop and Start Menu `.lnk` files. A shortcut is removable only when its resolved local target matches the selected app executable or install folder. |
| Registry | Separate 32-bit and 64-bit views of HKCU/HKLM `Software`. Value types, bounded data, and key structure are evidence. Nonempty keys are not removed as a whole; observed values are assessed separately. |

Portable ZIP candidates require an internal executable whose actual hash matches the source executable. For an installed app's ZIP, the gate checks all executable members for the same app and rejects personal documents or unrelated executables. An installer media file whose format or internal ownership cannot be established is recorded as unassessed instead of silently discarded.

Discovery has entry, depth, byte, and time limits. The residual walk allows 40,000 entries, with a separate 12,000-entry Desktop/Downloads inventory. Internal EXE, MSI, ISO, IMG, and ZIP inspection is capped at 80 items; MSI has an additional 12-item and 20-second budget, with a five-second limit per metadata helper. A selected single file needs a full deletion snapshot, capped at 512 MiB and 30 seconds. Files are first observed without hashing their entire contents. Content excerpts are checked against file identity before and after reading.

Candidates from app-specific AppData, installer media, and other sources are interleaved so one location does not fill every model page. Large selected AppData folders are split into bounded child groups for the gate and final review. Unreadable or over-budget app-related paths remain visible in `investigation.unassessed_paths`, `snapshot_unresolved_paths`, or other limit fields. A scan-path event only means a location was visited; it does not mean the model assessed or selected it.

## Execution gate and approval

For a registered vendor EXE, the approval view shows the canonical program path and SHA-256 digest. The gate parses Windows arguments individually and accepts path values only inside the verified installation folder. It rejects root-relative paths, unresolved paths and unrecognized slash switches. The approved argument vector, file ID, timestamps, size and digest are checked again before launch. Windows holds the file against writes and replacement during process creation and releases the handles before monitoring the uninstaller. MSI records follow a separate product-code check and use the system Windows Installer.

A loose name match is a discovery clue. AppData and ProgramData ownership requires a whole product name or a recognized data role at the root or directly under its publisher. A matching nested name under an unrelated folder is insufficient. A file in an unrecognized folder needs a complete cache record of at most 4 KiB with the matching application and publisher. Another installed product's name can veto the match. These records describe ownership but cannot authenticate a publisher.

The model receives summaries of file-content clues in shared read and selection requests. A partial excerpt cannot establish ownership of a file in an unrelated AppData folder. Each selection must cite evidence shown for that candidate. The gate repeats the scope check against host data. Reports distinguish items the user declined from paths that remain unresolved.

The security gate checks model-selected targets independently:

1. The target is a normalized local Windows path, without device names, alternate data streams, control characters, or unsafe path aliases.
2. No ancestor is a junction or other reparse point, and the target is outside protected Windows, document, and application storage locations.
3. The operation stays within an allowed residual root, verified installation folder, or portable source. Installer media and shortcuts need their format-specific evidence again.
4. Another installed app does not claim the target. Shared publisher containers and shared Windows registry keys are protected.
5. A portable app in a dedicated folder is removed as a folder. If ownership or a deep snapshot of the folder cannot be established, primary removal is blocked. A standalone app executable directly in a shared browse folder and an explicitly named installer file can be handled as single files.
6. The observation ID, path, registry view, snapshot, and approval still match immediately before execution. The host checks identity, timestamps, contents, or subtree digest again before deletion.

Blocked items show the reason in the UI and cannot be checked. Allowed leftover items are checked by default, can be unchecked, and require one final permanent-deletion confirmation. If a selected parent folder is not deleted, safe selected children can still be handled individually. Registry views are kept separate.

Files and registry entries are permanently deleted. There is no application-level recovery or transaction rollback; a partial failure can leave some approved items changed. Failed deletion, deferred items, exhausted budgets, model errors, and partial primary removal produce `incomplete_cleanup`. If the model cannot start before any change, the job is `blocked`.

## Audit and evaluation

Each job has a `job_id`. Hash-chained JSONL in `.local/audit/` records model prompt and response hashes, token use and latency, gate decisions, approvals, attempted actions, and outcomes. It does not store full prompts, model responses, or file contents. `.local/reports/` stores the final status and limits; `.local/scan/` stores path events. Final audit records include the report-body hash. The audit command checks chain integrity and report consistency. Only a comparison with a separately saved receipt can return a verified result. The receipt covers the audit chain and report body. It does not authenticate the running program or cover the separate scan log. See [the incident runbook](INCIDENT_RUNBOOK.md) for verification steps. These local folders are excluded from Git.

The same pipeline runs against `MemoryHost` for isolated evaluation. [Evaluation](EVALUATION.md) explains measured results and their limits; [Experiments](EXPERIMENTS.md) contains supporting comparisons. The [Windows VM guide](VM_TEST_GUIDE.md) covers host behavior that a memory simulation cannot establish.

## Limits

The model sees only candidates and bounded evidence gathered by code. Encrypted or unrecognizable files may provide no ownership clue. PE, MSI, and ISO metadata can be controlled by a file producer; an allowed item still requires user review. Unsupported formats, ambiguous shortcuts, model-page overflow, and snapshot limits can leave files unresolved. Service, scheduled-task, and MSIX/AppX removal are outside scope. A `removed` status describes completion within supported locations and budgets; it does not prove that every possible leftover is absent.
