<#
.SYNOPSIS
    One-click installer: registers Scheduled Tasks that run the event
    exporter every minute and keep the Python watcher running
    continuously, so LogWatcher survives reboots with no manual steps.

.DESCRIPTION
    Creates two Scheduled Tasks:
      1. "LogWatcher-Export"  — runs Export-SecurityEvents.ps1 every
         minute, requires SYSTEM privileges to read the Security log.
      2. "LogWatcher-Watch"   — runs the Python watcher
         (logwatcher.cli watch) at startup and keeps it running,
         restarting automatically if it exits.

    Must be run from an elevated (Administrator) PowerShell prompt.

.PARAMETER InstallDir
    Where LogWatcher's scripts, package files, and config live.
    Default: C:\LogWatcher

.PARAMETER PythonPath
    Path to python.exe (or the "py" launcher) to use for the watcher
    process. Resolved to an absolute path so the SYSTEM account does
    not depend on a user PATH.
    Default: py

.PARAMETER SourceRoot
    Root of the LogWatcher source tree that contains the "logwatcher"
    package folder and config.example.json.
    Default: the parent of this script's folder (the repo checkout).

.EXAMPLE
    .\Install-LogWatcher.ps1 -InstallDir C:\LogWatcher
#>

param(
    [string]$InstallDir = "C:\LogWatcher",
    [string]$PythonPath = "py",
    [string]$SourceRoot = ""
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator. Re-launch PowerShell with 'Run as administrator'."
    exit 1
}

# Default SourceRoot to the repository checkout (parent of scripts\).
if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Split-Path -Parent $PSScriptRoot
}

Write-Host "[*] Installing LogWatcher to $InstallDir ..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path "$PSScriptRoot\Export-SecurityEvents.ps1" -Destination $InstallDir -Force

$eventsPath   = Join-Path $InstallDir "events.jsonl"
$configPath   = Join-Path $InstallDir "config.json"
$alertLogPath = Join-Path $InstallDir "alerts.jsonl"
$exportScript = Join-Path $InstallDir "Export-SecurityEvents.ps1"

# --- Deploy the package files directly (no `pip install -e .` => no repo litter) ---
# logwatcher is 100% stdlib-only, so copying the .py files is enough.
$pkgSource = Join-Path $SourceRoot "logwatcher"
if (-not (Test-Path $pkgSource)) {
    Write-Error "LogWatcher package folder not found at '$pkgSource'. Pass -SourceRoot <repo-checkout>."
    exit 1
}
$pkgDest = Join-Path $InstallDir "logwatcher"
New-Item -ItemType Directory -Path $pkgDest -Force | Out-Null
$pyFiles = Get-ChildItem -Path $pkgSource -Filter "*.py" -File
$pyFiles | ForEach-Object { Copy-Item -Path $_.FullName -Destination $pkgDest -Force }
Write-Host "[+] Deployed $($pyFiles.Count) package file(s) to $pkgDest"

# --- Config: seed from example only when absent, never overwrite an existing one ---
$configExample = Join-Path $SourceRoot "config.example.json"
if (Test-Path $configPath) {
    Write-Host "[*] $configPath already exists — leaving it untouched."
} elseif (Test-Path $configExample) {
    Copy-Item -Path $configExample -Destination $configPath -Force
    Write-Host "[+] Created $configPath from config.example.json — edit thresholds / webhook / SMTP."
} else {
    Write-Warning "No config.example.json found at '$configExample'. Create $configPath before relying on alerts."
}

# --- Resolve Python to an absolute path (SYSTEM has no user PATH) ---
$pythonCmd = Get-Command $PythonPath -ErrorAction Stop
$ResolvedPython = $pythonCmd.Source
if ([string]::IsNullOrWhiteSpace($ResolvedPython)) { $ResolvedPython = $pythonCmd.Path }
if ([string]::IsNullOrWhiteSpace($ResolvedPython)) {
    Write-Error "Could not resolve an absolute path for Python from '$PythonPath'."
    exit 1
}
Write-Host "[+] Python interpreter: $ResolvedPython"

# The "py" launcher needs an explicit version selector to reach Python 3.
$pythonExeName = [System.IO.Path]::GetFileName($ResolvedPython).ToLowerInvariant()
$pythonPrefix = @("-B")
if ($pythonExeName -eq "py.exe" -or $pythonExeName -eq "py") {
    $pythonPrefix = @("-3", "-B")
}

# --- Validate the deployment BEFORE registering the Scheduled Tasks ---
& $ResolvedPython @($pythonPrefix + @("-c", "import sys; sys.path.insert(0, r'$InstallDir'); import logwatcher.cli"))
if ($LASTEXITCODE -ne 0) {
    Write-Error "Validation failed: '$ResolvedPython' could not import logwatcher from '$InstallDir'. Aborting before registering tasks."
    exit 1
}
Write-Host "[+] Validated: logwatcher.cli imports cleanly from $InstallDir"

# --- Task 1: event exporter, every minute, as SYSTEM (needed to read the Security log) ---
$exportAction  = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$exportScript`" -OutputPath `"$eventsPath`""
$exportTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
$exportPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask -TaskName "LogWatcher-Export" `
    -Action $exportAction -Trigger $exportTrigger -Principal $exportPrincipal `
    -Description "Exports Windows Security events for LogWatcher" -Force | Out-Null
Write-Host "[+] Registered scheduled task: LogWatcher-Export (every 1 min)"

# --- Task 2: Python watcher, runs at startup, restarts on failure ---
# Use the resolved absolute interpreter path and -B so SYSTEM never relies on
# a user PATH and no __pycache__ is written into $InstallDir.
$watchArgs = (($pythonPrefix + @("-m", "logwatcher.cli",
                                 "--config", "`"$configPath`"",
                                 "watch",
                                 "--events", "`"$eventsPath`"",
                                 "--alert-log", "`"$alertLogPath`"")) -join " ")
$watchAction = New-ScheduledTaskAction -Execute $ResolvedPython `
    -Argument $watchArgs `
    -WorkingDirectory $InstallDir
$watchTrigger = New-ScheduledTaskTrigger -AtStartup
$watchSettings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Days 0)  # 0 = no time limit, keep running indefinitely

Register-ScheduledTask -TaskName "LogWatcher-Watch" `
    -Action $watchAction -Trigger $watchTrigger -Settings $watchSettings `
    -Principal $exportPrincipal `
    -Description "Runs the LogWatcher Python detection engine continuously" -Force | Out-Null
Write-Host "[+] Registered scheduled task: LogWatcher-Watch (runs at startup)"

Write-Host ""
Write-Host "[*] Starting both tasks now..."
Start-ScheduledTask -TaskName "LogWatcher-Export"
Start-ScheduledTask -TaskName "LogWatcher-Watch"

Write-Host ""
Write-Host "[+] Installation complete."
Write-Host "    Config:    $configPath"
Write-Host "    Events:    $eventsPath"
Write-Host "    Alert log: $alertLogPath"
Write-Host "    Check task status with: Get-ScheduledTask -TaskName 'LogWatcher-*'"
