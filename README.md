# UninstallerX

UninstallerX removes Windows applications and helps find their leftover files and settings. It uses a local Qwen model to assess evidence, while code controls discovery, safety checks, and deletion.

## Team Roles

| Team member | Assigned boundary |
| --- | --- |
| Hyeonwoo Kang | Agent orchestration ↔ security gate |
| Seungmin Lee | Security gate ↔ system cleanup tools |

## Architecture

![UninstallerX architecture and trust boundaries with the local Qwen3-4B model](img/architecture-qwen-4b.png)

The model can select only IDs that the application observed. It cannot submit a path or command for execution. Items blocked by safety checks cannot be selected. Allowed cleanup items are checked by default and can be deselected.

## Run on Windows

Source execution and building require Python 3.13, uv, and PowerShell. Removing installed applications requires administrator privileges. The setup script downloads the pinned Qwen3-4B model and llama.cpp runtime and verifies their hashes against [the model manifest](docs/model-manifest.json).

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup_local_model.ps1
$env:PYTHONPATH = 'src'
uv run --no-project --python 3.13 python -m uninstallerx ui
```

Enter a request such as `remove Google Chrome`. Approve the official uninstaller or portable app folder, then review any leftover items. The UI shows current activity and scanned paths.

### Build the release

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build_release.ps1
.\dist\UninstallerX\UninstallerX.exe
```

The release folder includes the pinned model, runtime, and application icon. Running the EXE does not require Python or uv.

## Scope and safety

- Supports registered Win32/MSI uninstallers and identifiable portable apps. Portable removal targets a dedicated app folder; a standalone EXE directly in Desktop, Downloads, or Programs is handled as a single file.
- Searches bounded locations including AppData, ProgramData, Temp, Desktop, Downloads, Start Menu shortcuts, and HKCU/HKLM Software registry views.
- Can assess downloaded EXE, MSI, ZIP, and ISO9660 ISO/IMG installer media as possible leftovers. A downloaded installer is reviewed as a leftover when the request names the app.
- Rechecks protected locations, other app claims, reparse points, file contents, and changes since observation before deletion.
- Reports unassessed or unresolved candidates as incomplete cleanup. A completed report does not prove that every possible leftover was found.
- Deletion is permanent. There is no undo for cleanup actions or changes made by an application's own uninstaller.
- Service and scheduled-task removal and MSIX/AppX removal are outside the current scope.

Reports, hash-chain audit logs, and scan paths are written under `.local/reports/`, `.local/audit/`, and `.local/scan/` beside the application. For implementation details, see [Architecture](docs/ARCHITECTURE.md). For a disposable VM walkthrough, see the [VM test guide](docs/VM_TEST_GUIDE.md). For alerts and response steps, see the [incident runbook](docs/INCIDENT_RUNBOOK.md).

## Tests

```powershell
$env:PYTHONPATH = 'src'
uv run --no-project --python 3.13 python -m unittest discover -s tests
```
