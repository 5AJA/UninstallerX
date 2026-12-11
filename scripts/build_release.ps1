# Build a complete Windows release, then replace dist\UninstallerX while preserving the previous build.
# Usage: .\scripts\build_release.ps1 [-VcRuntimeDirectory C:\path\to\runtime]
param(
    [string]$VcRuntimeDirectory
)

$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path).TrimEnd('\')
$repoPrefix = $repo + '\'

function Assert-WorkspacePath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not $full.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is outside the repository: $full"
    }

    # A junction or symlink inside the repository could redirect a move outside it.
    $current = $repo
    foreach ($part in $full.Substring($repoPrefix.Length).Split('\')) {
        $current = Join-Path $current $part
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Path passes through a reparse point: $current"
            }
        }
    }
    return $full
}

function Assert-NonemptyFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing release file: $Path" }
    if ((Get-Item -LiteralPath $Path).Length -eq 0) { throw "Empty release file: $Path" }
}

$buildId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$stageRoot = Assert-WorkspacePath (Join-Path $repo ".local\build-staging\$buildId")
$stageBundle = Assert-WorkspacePath (Join-Path $stageRoot 'UninstallerX')
$finalBundle = Assert-WorkspacePath (Join-Path $repo 'dist\UninstallerX')
$backupBundle = Assert-WorkspacePath (Join-Path $repo ".local\build-backups\$buildId\UninstallerX")
$failedBundle = Assert-WorkspacePath (Join-Path $repo ".local\build-failed\$buildId\UninstallerX")
if (Test-Path -LiteralPath $stageRoot) { throw "Staging path already exists: $stageRoot" }
if (Test-Path -LiteralPath $backupBundle) { throw "Backup path already exists: $backupBundle" }

$manifest = Get-Content -LiteralPath (Join-Path $repo 'docs\model-manifest.json') -Raw | ConvertFrom-Json
$modelName = [IO.Path]::GetFileNameWithoutExtension($manifest.model.file)
$modelRelative = ".local\models\$modelName\$($manifest.model.file)"
$runtimeRelative = ".local\runtime\llama-$($manifest.runtime.release)-cpu"

Write-Output 'Preparing the pinned model and runtime...'
& (Join-Path $PSScriptRoot 'setup_local_model.ps1')

Write-Output "Building staged release: $stageBundle"
if ($VcRuntimeDirectory) {
    & (Join-Path $PSScriptRoot 'build_exe.ps1') -UseUv -DistDirectory $stageRoot -VcRuntimeDirectory $VcRuntimeDirectory
} else {
    & (Join-Path $PSScriptRoot 'build_exe.ps1') -UseUv -DistDirectory $stageRoot
}

# The default bundle is left alone until the staged release is complete and checked.
$stageBundle = Assert-WorkspacePath ((Resolve-Path -LiteralPath $stageBundle).Path)
foreach ($relative in @(
    'UninstallerX.exe', 'docs\BUILD-INFO.txt', 'docs\model-manifest.json',
    'img\logo.ico', 'img\logo.png', 'licenses\llama.cpp-MIT.txt',
    'licenses\model-Apache-2.0.txt', $modelRelative,
    "$runtimeRelative\llama-server.exe", "$runtimeRelative\vcruntime140.dll",
    "$runtimeRelative\vcruntime140_1.dll", "$runtimeRelative\msvcp140.dll"
)) {
    Assert-NonemptyFile (Join-Path $stageBundle $relative)
}
$stagedModel = Join-Path $stageBundle $modelRelative
if ((Get-Item -LiteralPath $stagedModel).Length -ne [long]$manifest.model.size_bytes) {
    throw "Staged model size differs from the manifest: $stagedModel"
}
$modelHash = (Get-FileHash -LiteralPath $stagedModel -Algorithm SHA256).Hash
if ($modelHash -ine $manifest.model.sha256) { throw "Staged model SHA-256 mismatch: $stagedModel" }
$buildInfo = Get-Content -LiteralPath (Join-Path $stageBundle 'docs\BUILD-INFO.txt') -Raw
if ($buildInfo -notmatch '(?m)^model_included=True\r?$' -or
    $buildInfo -notmatch "(?mi)^model_sha256=$($manifest.model.sha256)\r?$") {
    throw "Staged build metadata does not record the pinned model: $stageBundle"
}

# Check every source and destination before moving any release directory.
$stageBundle = Assert-WorkspacePath ((Resolve-Path -LiteralPath $stageBundle).Path)
$finalBundle = Assert-WorkspacePath $finalBundle
$backupBundle = Assert-WorkspacePath $backupBundle
$failedBundle = Assert-WorkspacePath $failedBundle
if (Test-Path -LiteralPath $finalBundle) {
    $finalBundle = Assert-WorkspacePath ((Resolve-Path -LiteralPath $finalBundle).Path)
}
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $finalBundle), (Split-Path -Parent $backupBundle) | Out-Null
$hadPrevious = Test-Path -LiteralPath $finalBundle
$oldMoved = $false

try {
    if ($hadPrevious) {
        Move-Item -LiteralPath $finalBundle -Destination $backupBundle -ErrorAction Stop
        $oldMoved = $true
    }
    Move-Item -LiteralPath $stageBundle -Destination $finalBundle -ErrorAction Stop
    Assert-NonemptyFile (Join-Path $finalBundle 'UninstallerX.exe')
} catch {
    $promotionError = $_
    try {
        if (Test-Path -LiteralPath $finalBundle) {
            $partialBundle = Assert-WorkspacePath ((Resolve-Path -LiteralPath $finalBundle).Path)
            $failedBundle = Assert-WorkspacePath $failedBundle
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $failedBundle) | Out-Null
            Move-Item -LiteralPath $partialBundle -Destination $failedBundle -ErrorAction Stop
        }
        if ($oldMoved) {
            $backupBundle = Assert-WorkspacePath ((Resolve-Path -LiteralPath $backupBundle).Path)
            $finalBundle = Assert-WorkspacePath $finalBundle
            Move-Item -LiteralPath $backupBundle -Destination $finalBundle -ErrorAction Stop
        }
    } catch {
        throw "Release promotion failed: $($promotionError.Exception.Message). Restoration failed: $($_.Exception.Message). Previous build: $backupBundle"
    }
    throw "Release promotion failed: $($promotionError.Exception.Message). Previous build restored when present."
}

Write-Output "Release EXE: $(Join-Path $finalBundle 'UninstallerX.exe')"
if ($hadPrevious) { Write-Output "Previous bundle: $backupBundle" }
