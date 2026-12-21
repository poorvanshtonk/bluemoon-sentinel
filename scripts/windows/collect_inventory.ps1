<#
.SYNOPSIS
    Read-only Windows OS hotfix and Chromium browser inventory collector for BlueMoon Sentinel.
.DESCRIPTION
    Collects Windows caption, version, build number, recent installed KBs, and Chrome/Edge file
    versions/SHA-256 hashes into a JSON file compatible with `python -m src.main audit --windows-inventory`.
    NOTE: Windows-only script. Not executed or verified on macOS research hosts.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\windows_inventory.json"
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20)
$pf86 = [Environment]::GetFolderPath("ProgramFilesX86")
$candidates = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "$pf86\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$pf86\Microsoft\Edge\Application\msedge.exe"
)

$browsers = @()
foreach ($candidate in ($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)) {
    $item = Get-Item -LiteralPath $candidate
    $browsers += [ordered]@{
        filename         = $item.Name
        path             = $item.FullName
        version          = $item.VersionInfo.FileVersion
        sha256           = (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate).Hash.ToLowerInvariant()
        signature_status = (Get-AuthenticodeSignature -LiteralPath $candidate).Status.ToString()
    }
}

$payload = [ordered]@{
    schema       = "bluemoon-sentinel-windows-inventory-v1"
    captured_utc = (Get-Date).ToUniversalTime().ToString("o")
    windows      = [ordered]@{
        caption         = $os.Caption
        version         = $os.Version
        build_number    = $os.BuildNumber
        architecture    = $os.OSArchitecture
        recent_hotfixes = @($hotfixes | ForEach-Object {
            [ordered]@{
                hotfix_id    = $_.HotFixID
                installed_on = [string]$_.InstalledOn
            }
        })
    }
    browsers     = @($browsers)
}

$payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Saved read-only Windows inventory to $OutputPath"
