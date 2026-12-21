<#
.SYNOPSIS
    Read-only Sysmon Event ID 1 (Process Creation) XML/NDJSON exporter for BlueMoon Sentinel.
.DESCRIPTION
    Queries Microsoft-Windows-Sysmon/Operational for Event ID 1 records over a bounded lookback
    window and writes NDJSON compatible with `python -m src.main analyze`.
    NOTE: Windows-only script requiring pre-installed Sysmon. Not executed on macOS hosts.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 168)][int]$Hours = 24,
    [Parameter(Mandatory = $true)][string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$logName = "Microsoft-Windows-Sysmon/Operational"
$null = Get-WinEvent -ListLog $logName -ErrorAction Stop
$start = (Get-Date).AddHours(-$Hours)
$records = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; Id = 1; StartTime = $start } -ErrorAction SilentlyContinue)

$outLines = New-Object "System.Collections.Generic.List[string]"
foreach ($rec in $records) {
    [xml]$xmlDoc = $rec.ToXml()
    $fields = @{}
    foreach ($d in $xmlDoc.Event.EventData.Data) {
        $fields[[string]$d.Name] = [string]$d.'#text'
    }
    $obj = [ordered]@{
        event_id            = 1
        record_id           = [string]$rec.RecordId
        timestamp_utc       = [string]$fields["UtcTime"]
        computer            = [string]$rec.MachineName
        image               = [string]$fields["Image"]
        parent_image        = [string]$fields["ParentImage"]
        command_line        = [string]$fields["CommandLine"]
        parent_command_line = [string]$fields["ParentCommandLine"]
        process_guid        = [string]$fields["ProcessGuid"]
        parent_process_guid = [string]$fields["ParentProcessGuid"]
        user                = [string]$fields["User"]
        integrity_level     = [string]$fields["IntegrityLevel"]
    }
    $outLines.Add(($obj | ConvertTo-Json -Compress -Depth 3))
}

[System.IO.File]::WriteAllLines(
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath),
    $outLines
)
Write-Host "Exported $($outLines.Count) Sysmon Event ID 1 records to $OutputPath"
