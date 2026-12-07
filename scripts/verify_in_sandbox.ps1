# Run scripts\win_verify.py inside Windows Sandbox and collect the results on the host.
# The sandbox gets a read-only copy of the repository, uv.exe and (optionally) the DemoMemo sample folders, and one
# writable output folder. Nothing on the host is changed outside %TEMP%\uxv2-sandbox-<id>.
# Mechanics follow v1 scripts\run_tests_in_sandbox.ps1 (vGPU off, LogonCommand, exit-code file).
param(
    [ValidateRange(1, 240)][int]$TimeoutMinutes = 40,
    [string]$SamplesDirectory = (Join-Path $env:USERPROFILE 'Desktop'),
    [int]$MemoryInMB = 4096
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$sandbox = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
if (-not (Test-Path -LiteralPath $sandbox)) {
    throw 'Windows Sandbox is not available. Enable the Containers-DisposableClientVM feature and restart Windows.'
}
$uv = (Get-Command uv.exe -ErrorAction SilentlyContinue).Source
if (-not $uv) { $uv = Join-Path $env:USERPROFILE '.local\bin\uv.exe' }
if (-not (Test-Path -LiteralPath $uv)) { throw 'uv.exe is required to provide Python inside the sandbox.' }

$stage = Join-Path $env:TEMP ('uxv2-sandbox-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
$inputRoot = Join-Path $stage 'in'
$outputRoot = Join-Path $stage 'out'
$copy = Join-Path $inputRoot 'repo'
$samples = Join-Path $inputRoot 'samples'
New-Item -ItemType Directory -Path $copy, $outputRoot, $samples | Out-Null
& robocopy.exe $repoRoot $copy /E /XD .git .local results __pycache__ /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "Copying the repository failed with robocopy exit code $LASTEXITCODE." }
Copy-Item -LiteralPath $uv -Destination $inputRoot
$sampleArg = ''
$haveSamples = $true
foreach ($name in 'UXDemo-Benign', 'UXDemo-Harmful') {
    $src = Join-Path $SamplesDirectory $name
    if (Test-Path -LiteralPath $src -PathType Container) {
        & robocopy.exe $src (Join-Path $samples $name) /E /NFL /NDL /NJH /NJS /NP | Out-Null
    } else { $haveSamples = $false }
}
if ($haveSamples) { $sampleArg = '--samples C:\ux-in\samples' }

@"
@echo off
echo started> C:\ux-out\started.txt
robocopy C:\ux-in\repo C:\uxv2 /E /NFL /NDL /NJH /NJS /NP >nul
cd /d C:\uxv2
set PYTHONIOENCODING=utf-8
C:\ux-in\uv.exe run --no-project --python 3.13 python scripts\win_verify.py C:\ux-out $sampleArg > C:\ux-out\verify.log 2>&1
>C:\ux-out\exit-code.txt echo %ERRORLEVEL%
"@ | Set-Content -LiteralPath (Join-Path $inputRoot 'run.cmd') -Encoding Ascii

$config = Join-Path $stage 'verify.wsb'
@"
<Configuration>
  <vGPU>Disable</vGPU>
  <MemoryInMB>$MemoryInMB</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$inputRoot</HostFolder>
      <SandboxFolder>C:\ux-in</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$outputRoot</HostFolder>
      <SandboxFolder>C:\ux-out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>C:\ux-in\run.cmd</Command>
  </LogonCommand>
</Configuration>
"@ | Set-Content -LiteralPath $config -Encoding UTF8

Write-Output "stage=$stage"
Write-Output "samples_included=$haveSamples"
Start-Process -FilePath $sandbox -ArgumentList ('"' + $config + '"')
$exitFile = Join-Path $outputRoot 'exit-code.txt'
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
while (-not (Test-Path -LiteralPath $exitFile)) {
    if ((Get-Date) -gt $deadline) {
        $state = if (Test-Path -LiteralPath (Join-Path $outputRoot 'started.txt')) { 'The run started but did not finish' } else { 'The sandbox never ran the logon command' }
        throw "$state within $TimeoutMinutes minutes. Output folder: $outputRoot"
    }
    Start-Sleep -Seconds 5
}
$code = [int](Get-Content -LiteralPath $exitFile -Raw).Trim()
Get-Content -LiteralPath (Join-Path $outputRoot 'verify.log') -Encoding UTF8 -Tail 40
Write-Output "output=$outputRoot"
Write-Output "failed_checks=$code"
Write-Output 'The Windows Sandbox window stays open; close it (or wsb stop --id <ID>) to discard the environment.'
exit $code
