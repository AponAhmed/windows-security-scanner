<#
.SYNOPSIS
  Terminal menu for the security scanner and fixer. Keep it in the same folder as Security-Audit.ps1.
.DESCRIPTION
  Scanning only reads settings. Fixes are offered after a scan and need a Y for each one.
.PARAMETER Limited
  Starts without administrator rights. Some checks are skipped and fixes are not available.
#>
param([switch]$Limited)

$ErrorActionPreference = 'Stop'
$engine = Join-Path $PSScriptRoot 'Security-Audit.ps1'
if (-not (Test-Path -LiteralPath $engine)) { Write-Host "Security-Audit.ps1 is missing. Keep it in the same folder as this file." -ForegroundColor Red; exit 1 }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $Limited) {
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        exit 0
    } catch {
        Write-Host 'Administrator permission was not given.' -ForegroundColor Yellow
        if ("$(Read-Host 'Continue with a limited scan? Y = yes, Enter = close')" -notmatch '^\s*(y|yes)\s*$') { exit 0 }
    }
}
try { $Host.UI.RawUI.WindowTitle = 'Security Scanner' } catch { }

function Scan([hashtable]$options) {
    $started = Get-Date
    try { & $engine @options -SaveReport } catch { Write-Host "The scan stopped: $($_.Exception.Message)" -ForegroundColor Red }
    Write-Host "Time: $([int]((Get-Date) - $started).TotalSeconds) seconds"
}

while ($true) {
    Write-Host "`n==============================================" -ForegroundColor Cyan
    Write-Host '  SECURITY SCANNER AND FIXER' -ForegroundColor Cyan
    Write-Host "  $env:COMPUTERNAME - $(if ($isAdmin) { 'administrator' } else { 'LIMITED: no administrator rights, no fixes' })"
    Write-Host '==============================================' -ForegroundColor Cyan
    Write-Host '  1  Deep scan, then choose fixes (recommended)'
    Write-Host '  2  Quick scan, then choose fixes'
    Write-Host '  3  Deep scan only, change nothing'
    Write-Host '  4  Look for app updates (uses the internet)'
    Write-Host '  5  Open the reports folder'
    Write-Host '  Q  Quit'
    $choice = "$(Read-Host 'Choose')".Trim()
    switch -Regex ($choice) {
        '^1$' { Scan @{ Deep = $true; Fix = $isAdmin } }
        '^2$' { Scan @{ Fix = $isAdmin } }
        '^3$' { Scan @{ Deep = $true } }
        '^4$' {
            if (Get-Command winget -ErrorAction SilentlyContinue) {
                Write-Host 'This only lists updates. To install one: winget upgrade --id <Id>'
                winget upgrade --source winget --disable-interactivity
            } else { Write-Host 'winget is not available. Look for updates in the Microsoft Store and in each app.' -ForegroundColor Yellow }
        }
        '^5$' { Start-Process explorer.exe -ArgumentList "`"$PSScriptRoot`"" }
        '^(q|quit|exit)$' { exit 0 }
        default { Write-Host 'Type 1, 2, 3, 4, 5 or Q.' -ForegroundColor Yellow }
    }
}
