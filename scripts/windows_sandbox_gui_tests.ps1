<#
.SYNOPSIS
Run tests/sandbox_gui_examples.rs inside Windows Sandbox.

.DESCRIPTION
The desktop builtins' worked examples show dialogs, move and click the mouse,
capture the screen and replace the clipboard, so they run in a throwaway
Windows Sandbox desktop, never on the user's. This script builds the test
binary on the host, stages it with the C runtime it links against, starts a
sandbox with networking and clipboard sharing off that runs it at logon, waits
for it to finish, prints its output, and closes the sandbox.

Needs the Windows Sandbox feature (Containers-DisposableClientVM).

.PARAMETER Target
The Cargo target directory to build in (CARGO_TARGET_DIR).

.PARAMETER Stage
An empty folder to stage the binary and collect the results in.

.PARAMETER TimeoutMinutes
How long to wait for the sandbox run before giving up.

.PARAMETER Tests
Run only these tests (dialog_examples, mouse_examples, ...), as a list or one
comma-separated string; all of them when none is named.
#>
param(
    [string]$Target = 'target',
    [string]$Stage = 'target\sandbox-stage',
    [int]$TimeoutMinutes = 30,
    [string[]]$Tests = @()
)
$ErrorActionPreference = 'Stop'

$sandbox = Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe'
if (-not (Test-Path $sandbox)) {
    throw 'Windows Sandbox is not installed: Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All'
}
# The ids of the running sandboxes, from wsb (the Windows Sandbox command
# line) where it is installed.
function Get-SandboxIds {
    if (-not (Get-Command wsb -ErrorAction SilentlyContinue)) { return @() }
    $text = (& wsb list 2>$null) -join "`n"
    @([regex]::Matches($text, '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') |
        ForEach-Object Value)
}

# The processes of a running sandbox. WindowsSandboxServer is the app's
# background service, which wsb itself starts, not a sandbox.
function Get-SandboxProcesses {
    @(Get-Process -Name 'WindowsSandbox*' -ErrorAction SilentlyContinue |
        Where-Object Name -ne 'WindowsSandboxServer')
}

if ((Get-SandboxIds).Count -or (Get-SandboxProcesses).Count) {
    throw 'a Windows Sandbox is already running; only one can run at a time. Close it first.'
}

# Close every sandbox this run started and wait until it is gone: a sandbox
# started while the last one is still going away may not run its logon
# command.
function Stop-Sandboxes {
    foreach ($id in Get-SandboxIds) { & wsb stop --id $id 2>$null | Out-Null }
    Start-Sleep -Seconds 3
    Get-SandboxProcesses | Stop-Process -Force
    $until = (Get-Date).AddSeconds(60)
    while (((Get-SandboxIds).Count -or (Get-SandboxProcesses).Count) -and (Get-Date) -lt $until) {
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 10
}

# Build the test binary and find it from Cargo's messages.
$env:CARGO_TARGET_DIR = $Target
$exe = cargo test --test sandbox_gui_examples --no-run --message-format=json |
    ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } |
    Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.executable -and
        $_.target.name -eq 'sandbox_gui_examples' -and $_.target.kind -contains 'test'
    } |
    Select-Object -ExpandProperty executable -Last 1
if ($LASTEXITCODE -ne 0 -or -not $exe) { throw 'the test binary did not build' }

# Stage it. The sandbox has no Visual C++ runtime, so the DLLs it links
# against go beside it.
$stage = [System.IO.Path]::GetFullPath($Stage)
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
$bin = New-Item -ItemType Directory -Force (Join-Path $stage 'bin')
$results = New-Item -ItemType Directory -Force (Join-Path $stage 'results')
Copy-Item $exe (Join-Path $bin 'sandbox_gui_examples.exe')
foreach ($dll in 'vcruntime140.dll', 'vcruntime140_1.dll') {
    $path = Join-Path $env:SystemRoot "System32\$dll"
    if (Test-Path $path) { Copy-Item $path $bin }
}
$run = @'
@echo off
echo logon command started > C:\ironshell\results\progress.txt
set IRONSHELL_SANDBOX=1
set IRONSHELL_SANDBOX_RESULTS=C:\ironshell\results
rem Keep the desktop drawing for the whole run: a screen that turns off or
rem locks makes screen capture and the pointer calls fail.
powercfg /change monitor-timeout-ac 0 >nul 2>&1
powercfg /change standby-timeout-ac 0 >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /t REG_SZ /d 0 /f >nul 2>&1
echo display kept on; running the tests >> C:\ironshell\results\progress.txt
C:\ironshell\bin\sandbox_gui_examples.exe --ignored --test-threads=1 --nocapture __TESTS__ > C:\ironshell\results\log.txt 2>&1
echo %ERRORLEVEL% > C:\ironshell\results\exit.txt
'@
# libtest runs the tests whose names hold any of the filters given. Under
# `powershell -File` a list written `a,b` arrives as one string, so split it.
$Tests = @($Tests | ForEach-Object { $_ -split ',' } | ForEach-Object Trim | Where-Object { $_ })
foreach ($test in $Tests) {
    if ($test -notmatch '^[a-z_]+$') { throw "not a test name: $test" }
}
$run = $run.Replace('__TESTS__', ($Tests -join ' '))
Set-Content -Encoding ascii (Join-Path $bin 'run.cmd') $run

$config = Join-Path $stage 'gui-examples.wsb'
Set-Content -Encoding utf8 $config @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$bin</HostFolder>
      <SandboxFolder>C:\ironshell\bin</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$results</HostFolder>
      <SandboxFolder>C:\ironshell\results</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>C:\ironshell\bin\run.cmd</Command>
  </LogonCommand>
</Configuration>
"@

Write-Host 'Starting Windows Sandbox. Keep its window open and visible until it closes:'
Write-Host 'the sandbox draws its desktop only while the window shows it.'
if (Get-Command wsb -ErrorAction SilentlyContinue) {
    # wsb reports a failure to start as text. The sandbox it starts has no
    # window and nobody logged on until a session connects, and the logon
    # command runs at that logon.
    $reply = (& wsb start --raw --config (Get-Content -Raw $config)) -join "`n"
    $id = ([regex]::Match($reply, '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')).Value
    if (-not $id) { throw "wsb did not start a sandbox: $reply" }
    & wsb connect --id $id
} else {
    Start-Process $sandbox -ArgumentList "`"$config`""
}
$exitFile = Join-Path $results 'exit.txt'
$progress = Join-Path $results 'progress.txt'
$started = Get-Date
$deadline = $started.AddMinutes($TimeoutMinutes)
while (-not (Test-Path $exitFile) -and (Get-Date) -lt $deadline) {
    # The first logon of a sandbox has taken close to three minutes.
    if (-not (Test-Path $progress) -and (Get-Date) -gt $started.AddMinutes(10)) {
        Stop-Sandboxes
        throw 'the sandbox did not run its logon command within 10 minutes'
    }
    Start-Sleep -Seconds 5
}
Start-Sleep -Seconds 2
Stop-Sandboxes
if (Test-Path $progress) { Get-Content $progress }

$log = Join-Path $results 'log.txt'
if (Test-Path $log) { Get-Content $log }
# A dialog nobody answered leaves a screenshot and the window titles here.
Get-ChildItem $results -Filter 'stuck-*' -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "left behind: $($_.FullName)" }
if (-not (Test-Path $exitFile)) { throw "the sandbox run did not finish within $TimeoutMinutes minutes" }
$code = [int](Get-Content $exitFile -Raw).Trim()
exit $code
