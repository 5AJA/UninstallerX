# Build the release folder dist\UninstallerX with PyInstaller (adapted from v1 scripts/build_exe.ps1).
# Windows PowerShell. Written in WSL and not yet run on Windows (2026-12-06).
#
#   .\scripts\build_exe.ps1 -UseUv -NoModel     quick build without the local model (exact app names only)
#   .\scripts\setup_local_model.ps1; .\scripts\build_exe.ps1 -UseUv     full build with the pinned model
param(
    [string]$Python = 'python',
    [switch]$UseUv,                 # build with "uv run" (Python 3.13 + PyInstaller, nothing installed system-wide)
    [switch]$NoModel,               # leave out the model and its runtime; the app then recognizes exact names only
    [string]$DistDirectory = 'dist',
    [string]$VcRuntimeDirectory = (Join-Path $env:SystemRoot 'System32')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not [IO.Path]::IsPathRooted($DistDirectory)) { $DistDirectory = Join-Path $repo $DistDirectory }
$dist = [IO.Path]::GetFullPath($DistDirectory)
$bundle = Join-Path $dist 'UninstallerX'
if (Test-Path -LiteralPath $bundle) { throw "Output already exists: $bundle. Choose another -DistDirectory." }

$manifestPath = Join-Path $repo 'docs\model-manifest.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$release = $manifest.runtime.release
$modelName = [IO.Path]::GetFileNameWithoutExtension($manifest.model.file)
$modelPath = Join-Path $repo ".local\models\$modelName\$($manifest.model.file)"
$archive = Join-Path $repo ".local\runtime\$($manifest.runtime.archive)"
# llama.cpp imports the Visual C++ runtime, which a clean Windows installation does not have (v1 finding).
$vcRuntime = 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll' | ForEach-Object { Join-Path $VcRuntimeDirectory $_ }
if (-not $NoModel) {
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf) -or -not (Test-Path -LiteralPath $modelPath -PathType Leaf)) {
        throw 'Run scripts\setup_local_model.ps1 first, or pass -NoModel.'
    }
    if ((Get-FileHash -LiteralPath $archive).Hash -ine $manifest.runtime.sha256 -or
        (Get-FileHash -LiteralPath $modelPath).Hash -ine $manifest.model.sha256) {
        throw 'The local runtime archive or model failed SHA-256 verification.'
    }
    foreach ($library in $vcRuntime) {
        if (-not (Test-Path -LiteralPath $library -PathType Leaf)) { throw "Missing $library. Pass -VcRuntimeDirectory." }
    }
}

$build = Join-Path $repo '.local\pyinstaller'
New-Item -ItemType Directory -Force -Path $build | Out-Null
Push-Location -LiteralPath $repo
try {
    $pyinstallerArgs = @('-m', 'PyInstaller', '--onedir', '--windowed', '--noupx', '--uac-admin', '--name', 'UninstallerX',
        '--paths', (Join-Path $repo 'src'), '--exclude-module', 'uxeval', '--workpath', (Join-Path $build 'work'),
        '--specpath', $build, '--distpath', $dist, (Join-Path $PSScriptRoot 'windows_app.py'))
    if ($UseUv) {
        & uv run --no-project --python 3.13 --with pyinstaller python @pyinstallerArgs
    } else {
        & $Python @pyinstallerArgs
    }
} finally { Pop-Location }
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE." }

$docsTarget = Join-Path $bundle 'docs'
$licenseTarget = Join-Path $bundle 'licenses'
New-Item -ItemType Directory -Path $docsTarget, $licenseTarget -Force | Out-Null
Copy-Item -LiteralPath $manifestPath -Destination $docsTarget
Copy-Item -LiteralPath (Join-Path $repo 'docs\INCIDENT_RUNBOOK.md') -Destination $docsTarget
if (-not $NoModel) {
    $modelTarget = Join-Path $bundle ".local\models\$modelName"
    $runtimeTarget = Join-Path $bundle ".local\runtime\llama-$release-cpu"
    New-Item -ItemType Directory -Path $modelTarget, $runtimeTarget -Force | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath $runtimeTarget
    Copy-Item -LiteralPath $vcRuntime -Destination $runtimeTarget
    Copy-Item -LiteralPath $modelPath -Destination $modelTarget
    Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/ggml-org/llama.cpp/$release/LICENSE" `
        -OutFile (Join-Path $licenseTarget 'llama.cpp-MIT.txt')
    Invoke-WebRequest -UseBasicParsing -Uri 'https://www.apache.org/licenses/LICENSE-2.0.txt' `
        -OutFile (Join-Path $licenseTarget 'model-Apache-2.0.txt')
}
$commit = ''
$dirty = ''
try { $commit = (& git -C $repo rev-parse HEAD 2>$null); $dirty = (& git -C $repo status --short 2>$null) } catch { }
if (Test-Path -LiteralPath (Join-Path $repo 'docs\SOURCE-COMMIT.txt')) {
    $commit = (Get-Content -LiteralPath (Join-Path $repo 'docs\SOURCE-COMMIT.txt') -Raw).Trim()
}
Set-Content -LiteralPath (Join-Path $docsTarget 'BUILD-INFO.txt') -Encoding UTF8 -Value @(
    "built_utc=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))", "source_commit=$commit",
    "model_included=$(-not $NoModel)",
    "model=$($manifest.model.repository)@$($manifest.model.revision)/$($manifest.model.file)",
    "model_sha256=$($manifest.model.sha256)", "runtime=$release", "uncommitted_changes:", $dirty)
Write-Output (Join-Path $bundle 'UninstallerX.exe')
