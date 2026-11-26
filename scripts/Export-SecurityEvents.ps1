<#
.SYNOPSIS
    Exports Windows Security Event Log entries relevant to LogWatcher
    (failed logons, account lockouts, privilege-assigned logons) to a
    JSON Lines file that the Python detection engine can tail or batch-read.

.DESCRIPTION
    Pulls Event IDs 4625 (failed logon), 4740 (account lockout), and
    4672 (special privileges assigned) via Get-WinEvent, extracts the
    fields the Python side needs from each event's XML, and appends
    them as one JSON object per line.

    Designed to run repeatedly (e.g. every minute via a Scheduled Task
    - see Install-LogWatcher.ps1). Uses a bookmark file to track the
    last exported event time so re-runs only pick up new events,
    keeping the export idempotent and cheap to run frequently.

.PARAMETER OutputPath
    Path to the JSONL file to append to. Default: C:\LogWatcher\events.jsonl

.PARAMETER BookmarkPath
    Path to the file that tracks the last export timestamp. Default:
    same directory as OutputPath with name ".bookmark"

.EXAMPLE
    .\Export-SecurityEvents.ps1

.EXAMPLE
    .\Export-SecurityEvents.ps1 -OutputPath D:\logs\events.jsonl
#>

param(
    [string]$OutputPath = "C:\LogWatcher\events.jsonl",
    [string]$BookmarkPath = ""
)

$ErrorActionPreference = "Stop"

$EventIds = 4625, 4740, 4672

# Ensure output directory exists
$outDir = Split-Path -Path $OutputPath -Parent
if (-not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

# Resolve BookmarkPath if not specified
if ([string]::IsNullOrWhiteSpace($BookmarkPath)) {
    $BookmarkPath = Join-Path $outDir ".bookmark"
}

# Ensure bookmark directory exists
$bookmarkDir = Split-Path -Path $BookmarkPath -Parent
if (-not (Test-Path $bookmarkDir)) {
    New-Item -ItemType Directory -Path $bookmarkDir -Force | Out-Null
}

# Resume from the last bookmarked time, or default to 15 minutes ago
# on first run so we don't dump the entire event log history.
if (Test-Path $BookmarkPath) {
    $rawBookmark = Get-Content $BookmarkPath -Raw
    if ([string]::IsNullOrWhiteSpace($rawBookmark)) {
        $since = [DateTimeOffset]::UtcNow.AddMinutes(-15)
    } else {
        $since = [DateTimeOffset]::Parse($rawBookmark.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
    }
} else {
    $since = [DateTimeOffset]::UtcNow.AddMinutes(-15)
}

# Use FilterHashtable with StartTime (local) - avoids UTC/LocalDateTime and calendar formatting issues
$filterHashtable = @{
    LogName   = 'Security'
    Id        = $EventIds
    StartTime = $since.LocalDateTime
}

try {
    $events = Get-WinEvent -FilterHashtable $filterHashtable -ErrorAction SilentlyContinue
} catch {
    # No matching events is not an error condition for us
    $events = @()
}

# Strictly filter to events strictly AFTER the bookmark (UtcTicks)
$events = @($events | Where-Object { ([DateTimeOffset]$_.TimeCreated).UtcTicks -gt $since.UtcTicks } | Sort-Object TimeCreated)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$latestTime = $since
$records = @(foreach ($evt in $events) {
    $xml = [xml]$evt.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        $data[$d.Name] = $d.'#text'
    }

    $record = [ordered]@{
        TimeCreated      = ([DateTimeOffset]$evt.TimeCreated).ToString("o", [System.Globalization.CultureInfo]::InvariantCulture)
        EventID          = $evt.Id
        Computer         = $evt.MachineName
        TargetUserName   = $data["TargetUserName"]
        IpAddress        = $data["IpAddress"]
        LogonType        = if ($data["LogonType"]) { [int]$data["LogonType"] } else { $null }
        FailureReason    = $data["FailureReason"]
        SubjectUserName  = $data["SubjectUserName"]
        PrivilegeList    = $data["PrivilegeList"]
    }

    if ([DateTimeOffset]$evt.TimeCreated -gt $latestTime) { $latestTime = [DateTimeOffset]$evt.TimeCreated }
    $record | ConvertTo-Json -Compress
})

if ($records) {
    # Ensure output directory exists
    $outDir = Split-Path -Path $OutputPath -Parent
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    [System.IO.File]::AppendAllText($OutputPath, ($records -join [Environment]::NewLine) + [Environment]::NewLine, $utf8NoBom)
    Write-Host "[+] Exported $($records.Count) event(s) to $OutputPath"
} else {
    Write-Host "[*] No new matching events since $since"
}

if ($records) {
    [System.IO.File]::WriteAllText($BookmarkPath, $latestTime.ToString("o", [System.Globalization.CultureInfo]::InvariantCulture), $utf8NoBom)
}