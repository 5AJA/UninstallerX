# Download the pinned llama.cpp runtime and model named in docs/model-manifest.json and verify their SHA-256.
# Windows PowerShell. Not yet run (written 2026-11-29 in WSL); verify on Windows before relying on it.
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes large downloads many times slower in Windows PowerShell
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$manifest = Get-Content -LiteralPath (Join-Path $repo 'docs\model-manifest.json') -Raw | ConvertFrom-Json
$runtimeRoot = Join-Path $repo '.local\runtime'
$modelName = [IO.Path]::GetFileNameWithoutExtension($manifest.model.file)
$modelRoot = Join-Path $repo ".local\models\$modelName"
New-Item -ItemType Directory -Force -Path $runtimeRoot, $modelRoot | Out-Null

function Get-Verified([string]$Url, [string]$Path, [string]$Sha) {
    if (-not (Test-Path -LiteralPath $Path)) { Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha.ToLowerInvariant()) {
        Remove-Item -LiteralPath $Path
        throw "SHA-256 mismatch for $Path (got $actual)"
    }
}

$release = $manifest.runtime.release
$archive = Join-Path $runtimeRoot $manifest.runtime.archive
Get-Verified "https://github.com/ggml-org/llama.cpp/releases/download/$release/$($manifest.runtime.archive)" $archive $manifest.runtime.sha256
$runtimeDir = Join-Path $runtimeRoot "llama-$release-cpu"
if (-not (Test-Path -LiteralPath (Join-Path $runtimeDir 'llama-server.exe'))) {
    Expand-Archive -LiteralPath $archive -DestinationPath $runtimeDir -Force
}
$model = Join-Path $modelRoot $manifest.model.file
Get-Verified "https://huggingface.co/$($manifest.model.repository)/resolve/$($manifest.model.revision)/$($manifest.model.file)" $model $manifest.model.sha256
Write-Output "Runtime ready: $runtimeDir"
Write-Output "Model ready: $model"
