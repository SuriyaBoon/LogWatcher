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
    Where LogWatcher's scripts, config, and Python venv live.
    Default: C:\LogWatcher

.PARAMETER PythonPath
    Path to python.exe to use for the watcher process.
    Default: py -3 (uses the Python launcher)

.EXAMPLE
    .\Install-LogWatcher.ps1 -InstallDir C:\LogWatcher
#>

param(
    [string]$InstallDir = "C:\LogWatcher",
    [string]$PythonPath = "py"
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator. Re-launch PowerShell with 'Run as administrator'."
    exit 1
}

Write-Host "[*] Installing LogWatcher to $InstallDir ..."
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path "$PSScriptRoot\Export-SecurityEvents.ps1" -Destination $InstallDir -Force

$eventsPath   = Join-Path $InstallDir "events.jsonl"
$configPath   = Join-Path $InstallDir "config.json"
$alertLogPath = Join-Path $InstallDir "alerts.jsonl"
$exportScript = Join-Path $InstallDir "Export-SecurityEvents.ps1"

if (-not (Test-Path $configPath)) {
    Write-Warning "No config.json found at $configPath — copy config.example.json there " +
                   "and fill in your Slack webhook / SMTP settings before relying on alerts."
}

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
$watchAction = New-ScheduledTaskAction -Execute $PythonPath `
    -Argument "-m logwatcher.cli --config `"$configPath`" watch --events `"$eventsPath`" --alert-log `"$alertLogPath`"" `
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
