<#
.SYNOPSIS
  Security scanner and fixer for a Windows 10/11 PC.
.DESCRIPTION
  Scanning changes no settings. With -Fix it then asks before each change. Sends nothing over the network unless you use -ResolveNames.
  PASS = good, WARN = review, FAIL = fix, INFO = for your information, SKIP = could not be checked.
.PARAMETER Admin
  Reopens the script as administrator so that every check can run.
.PARAMETER Deep
  Also checks running programs, services, drivers, permissions, hiding places, files, saved passwords and event history.
.PARAMETER Fix
  After the scan, lets you choose fixes. Nothing is changed unless you answer Y. Needs administrator.
.PARAMETER SaveReport
  Saves the results as a text file next to this script. The report describes this PC, so keep it private.
.PARAMETER ResolveNames
  Looks up names for the addresses your programs are connected to. This sends those addresses to your DNS server.
.PARAMETER Days
  How many days of history to look at. Default 30.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Security-Audit.ps1 -Admin -SaveReport
.NOTES
  Exit code: 0 = no FAIL results, 1 = at least one FAIL (counted before any fixes).
#>
param([switch]$Admin, [switch]$Deep, [switch]$Fix, [switch]$SaveReport, [switch]$ResolveNames, [int]$Days = 30)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($Admin -and -not $isAdmin) {
    $a = "-NoProfile -NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Days $Days"
    if ($SaveReport) { $a += ' -SaveReport' }
    if ($Deep) { $a += ' -Deep' }
    if ($Fix) { $a += ' -Fix' }
    if ($ResolveNames) { $a += ' -ResolveNames' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $a
    return
}

$since = (Get-Date).AddDays(-$Days)
$results = New-Object System.Collections.Generic.List[object]
$fixes = New-Object System.Collections.Generic.List[object]
$colors = @{ PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Cyan'; SKIP = 'DarkGray' }

function Section($name) { $script:section = $name; Write-Host "`n== $name" -ForegroundColor White }

function Report($status, $check, $detail, $fix) {
    $results.Add([pscustomobject]@{ Section = $script:section; Status = $status; Check = $check; Detail = "$detail"; Fix = "$fix" })
    Write-Host ('[{0}] ' -f $status) -ForegroundColor $colors[$status] -NoNewline
    Write-Host "$check$(if ($detail) { ": $detail" })"
    if ($fix -and $status -in 'WARN', 'FAIL') { Write-Host "       Fix: $fix" -ForegroundColor DarkGray }
}

# Remembers a fix to offer after the scan. $do and $test receive $arg. $test returns true when the fix worked.
function Offer($title, $effect, $undo, $arg, [scriptblock]$do, [scriptblock]$test) {
    $fixes.Add([pscustomobject]@{ Title = $title; Effect = $effect; Undo = $undo; Arg = $arg; Do = $do; Test = $test })
}

# Quotes a value for use inside a PowerShell command.
function Quote($text) { "'" + ("$text" -replace "'", "''") + "'" }

# Runs one check. A check that errors is reported as SKIP, never as PASS.
function Check($name, [scriptblock]$body) {
    try { & $body } catch { Report 'SKIP' $name ("could not check - " + ($_.Exception.Message -replace '\s+', ' ')) }
}

function RegValue($path, $name) {
    if (Test-Path $path) { (Get-Item $path).GetValue($name) }
}

# Event log query: no matching events returns nothing; any other error (such as access denied) is thrown.
function Events($filter, $max = 500) {
    try { Get-WinEvent -FilterHashtable $filter -MaxEvents $max }
    catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } }
}

function EventFields($e) {
    $h = @{}
    ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { if ($_.Name) { $h[$_.Name] = $_.'#text' } }
    $h
}

# Finds the program file in a command line.
function ExePath($cmd) {
    if (-not $cmd) { return }
    $c = [Environment]::ExpandEnvironmentVariables($cmd).Trim()
    if ($c -match '^"+\s*([^"]+?)\s*"') { $p = $matches[1] }
    elseif ($c -match '(?i)^(.+?\.(exe|com|dll|cmd|bat|ps1|vbs|js|scr|service))(\s|$)') { $p = $matches[1] }
    else { $p = $c }
    if (Test-Path -LiteralPath $p -PathType Leaf) { $p }
}

# Asks Windows directly, because the text from "net accounts" depends on the display language.
function LockoutThreshold {
    if (-not ('Audit.Net' -as [type])) {
        Add-Type -Namespace Audit -Name Net -MemberDefinition '[DllImport("netapi32.dll", CharSet=CharSet.Unicode)] public static extern int NetUserModalsGet(string server, int level, out IntPtr buf); [DllImport("netapi32.dll")] public static extern int NetApiBufferFree(IntPtr buf);'
    }
    $buf = [IntPtr]::Zero
    $rc = [Audit.Net]::NetUserModalsGet($null, 3, [ref]$buf)
    if ($rc -ne 0) { throw "policy not available (code $rc)" }
    [Runtime.InteropServices.Marshal]::ReadInt32($buf, 8)
    [void][Audit.Net]::NetApiBufferFree($buf)
}

# Signature results are kept, so each file is checked only once.
$sigCache = @{}
$sigCode = {
    param($files)
    foreach ($f in $files) {
        try {
            $g = Get-AuthenticodeSignature -LiteralPath $f
            # Store apps are signed as a whole package, not file by file.
            if ("$($g.Status)" -ne 'Valid' -and $f -match '(?i)^([a-z]:\\Program Files\\WindowsApps\\[^\\]+)\\') {
                $pkg = "$($matches[1])\AppxSignature.p7x"
                if (Test-Path -LiteralPath $pkg) { $g = Get-AuthenticodeSignature -LiteralPath $pkg }
            }
            [pscustomobject]@{ Path = $f; Status = "$($g.Status)"; Signer = "$($g.SignerCertificate.Subject)" }
        } catch { [pscustomobject]@{ Path = $f; Status = 'could not be checked'; Signer = '' } }
    }
}
# Checks many files at once with a few parallel workers.
function PreSign($paths) {
    $todo = @($paths | Where-Object { $_ -and -not $sigCache.ContainsKey($_) } | Sort-Object -Unique)
    if ($todo.Count -lt 8) { return }
    $workers = [Math]::Max(1, [Math]::Min(6, [Environment]::ProcessorCount - 2))
    $jobs = foreach ($w in 0..($workers - 1)) {
        $mine = @(for ($i = $w; $i -lt $todo.Count; $i += $workers) { $todo[$i] })
        if ($mine.Count) { $ps = [PowerShell]::Create().AddScript($sigCode).AddArgument($mine); [pscustomobject]@{ Shell = $ps; Handle = $ps.BeginInvoke() } }
    }
    foreach ($j in $jobs) { foreach ($x in $j.Shell.EndInvoke($j.Handle)) { $sigCache[$x.Path] = $x }; $j.Shell.Dispose() }
}
function Signature($path) {
    if (-not $sigCache.ContainsKey($path)) { $sigCache[$path] = & $sigCode @($path) }
    $sigCache[$path]
}
function SigStatus($path) { (Signature $path).Status }
function Signer($path) { (Signature $path).Signer }

Write-Host "Security audit of $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
if (-not $isAdmin) { Write-Host 'Not running as administrator: some checks will be skipped. Use -Admin for all of them.' -ForegroundColor Yellow }

# ---------------------------------------------------------------- Protection
Section 'Virus protection and firewall'

Check 'Microsoft Defender' {
    $m = Get-MpComputerStatus
    if ($m.AMRunningMode -match 'Passive') {
        Report 'INFO' 'Microsoft Defender' 'passive: another antivirus is in charge'
    } elseif ($m.AntivirusEnabled -and $m.RealTimeProtectionEnabled) {
        Report 'PASS' 'Defender real-time protection' 'on'
    } else {
        Report 'FAIL' 'Defender real-time protection' 'off' 'Windows Security > Virus & threat protection'
        Offer 'Turn on Defender real-time protection' 'Files are checked for viruses as they are used.' 'Windows Security > Virus & threat protection' $null { Set-MpPreference -DisableRealtimeMonitoring $false } { (Get-MpComputerStatus).RealTimeProtectionEnabled }
    }
    if ($m.IsTamperProtected) { Report 'PASS' 'Tamper protection' 'on' }
    else { Report 'WARN' 'Tamper protection' 'off' 'Windows Security > Virus & threat protection > Manage settings' }
    $age = [Math]::Floor(((Get-Date) - $m.AntivirusSignatureLastUpdated).TotalDays)
    if ($age -le 3) { Report 'PASS' 'Virus definitions' "$age day(s) old" }
    else { Report 'WARN' 'Virus definitions' "$age days old" 'Windows Security > Protection updates' }
    if ($m.FullScanEndTime) { Report 'INFO' 'Last full scan' $m.FullScanEndTime }
    else {
        Report 'WARN' 'Full scan' 'no full scan on record' 'Windows Security > Scan options > Full scan'
        if ($m.AntivirusEnabled) {
            Offer 'Start a full virus scan' 'Runs in the background and can take hours. You can keep using the PC. See the result in Windows Security.' 'Cancel it in Windows Security' "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" { param($exe) Start-Process -FilePath $exe -ArgumentList '-Scan -ScanType 2' -WindowStyle Hidden } { Start-Sleep 2; [bool](Get-Process MpCmdRun -ErrorAction SilentlyContinue) }
        }
    }
}

Check 'Active threats' {
    $t = @(Get-MpThreat | Where-Object IsActive)
    if ($t.Count) { Report 'FAIL' 'Active threats' (($t.ThreatName | Sort-Object -Unique) -join ', ') 'Run a Defender offline scan' }
    else { Report 'PASS' 'Active threats' 'none' }
}

Check 'Detections in the last 90 days' {
    $d = @(Events @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116; StartTime = (Get-Date).AddDays(-90) } | ForEach-Object {
        $f = EventFields $_
        [pscustomobject]@{ Day = $_.TimeCreated.ToString('yyyy-MM-dd'); Threat = $f['Threat Name']; Path = $f['Path'] }
    } | Sort-Object Day, Threat, Path -Unique)
    if ($d.Count) { Report 'WARN' 'Detections in the last 90 days' (($d | ForEach-Object { "$($_.Day) $($_.Threat) ($($_.Path))" }) -join '; ') 'If you have not since then, run a Defender offline scan' }
    else { Report 'PASS' 'Detections in the last 90 days' 'none' }
}

Check 'Defender exclusions' {
    if (-not $isAdmin) { throw 'needs administrator' }
    $p = Get-MpPreference
    $x = @(@($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) + @($p.ExclusionIpAddress) | Where-Object { $_ })
    if ($x.Count) {
        Report 'WARN' 'Defender exclusions' ($x -join '; ') 'Remove any you did not add'
        foreach ($kind in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
            foreach ($v in @($p.$kind | Where-Object { $_ })) {
                Offer "Remove the Defender exclusion $v" 'Defender will check it again. Development tools there may run a little slower.' "Add-MpPreference -$kind $(Quote $v)" @{ Kind = $kind; Value = $v } { param($a) $h = @{ $a.Kind = $a.Value }; Remove-MpPreference @h } { param($a) $a.Value -notin @((Get-MpPreference).($a.Kind)) }
            }
        }
    }
    else { Report 'PASS' 'Defender exclusions' 'none' }
}

Check 'Firewall' {
    $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($off.Count) {
        Report 'FAIL' 'Firewall' "off for: $($off.Name -join ', ')" 'Windows Security > Firewall & network protection'
        Offer "Turn on the firewall for: $($off.Name -join ', ')" 'Unwanted incoming connections are blocked.' "Set-NetFirewallProfile -Name $($off.Name -join ',') -Enabled False" @($off.Name) { param($n) Set-NetFirewallProfile -Name $n -Enabled True } { param($n) -not @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Name -in $n -and "$($_.Enabled)" -ne 'True' }).Count }
    }
    else { Report 'PASS' 'Firewall' 'on for all network types' }
}

# ---------------------------------------------------------------- Device
Section 'Device and updates'

Check 'Drive encryption' {
    $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
    if ($null -eq $v) { throw 'status not available' }
    switch ([int]$v) {
        1 { Report 'PASS' 'Drive encryption' "$env:SystemDrive is encrypted" }
        3 { Report 'INFO' 'Drive encryption' 'encryption in progress' }
        2 {
            Report 'FAIL' 'Drive encryption' "$env:SystemDrive is not encrypted" 'Turn on BitLocker; save the recovery key off this PC first'
            Offer 'Open the BitLocker page to encrypt the drive' 'Only opens the page. You turn on encryption there. Save the recovery key somewhere other than this PC.' 'Nothing to undo' $null { Start-Process control.exe -ArgumentList '/name Microsoft.BitLockerDriveEncryption' } $null
        }
        default { Report 'WARN' 'Drive encryption' "suspended, locked or changing (code $v)" 'Open Manage BitLocker' }
    }
}

Check 'Secure Boot' {
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled') -eq 1) { Report 'PASS' 'Secure Boot' 'on' }
    else { Report 'WARN' 'Secure Boot' 'off or not supported' 'Turn it on in the firmware (BIOS) settings' }
}

Check 'User Account Control' {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ((RegValue $k 'EnableLUA') -ne 1) { Report 'FAIL' 'User Account Control' 'off' 'Search Start for "Change User Account Control settings"' }
    elseif ((RegValue $k 'ConsentPromptBehaviorAdmin') -eq 0) { Report 'FAIL' 'User Account Control' 'administrators are never asked' 'Search Start for "Change User Account Control settings"' }
    else { Report 'PASS' 'User Account Control' 'on' }
}

Check 'Windows updates' {
    $h = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $h) { throw 'no update history found' }
    $age = [Math]::Floor(((Get-Date) - $h.InstalledOn).TotalDays)
    if ($age -le 45) { Report 'PASS' 'Windows updates' "$($h.HotFixID) installed $age day(s) ago" }
    else { Report 'FAIL' 'Windows updates' "last installed $age days ago" 'Settings > Windows Update' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { Report 'WARN' 'Restart needed' 'updates are waiting for a restart' 'Restart the PC' }
}

Check 'Restarts' {
    $bad = @(Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since })
    if ($bad.Count) { Report 'WARN' 'Unexpected shutdowns' "$($bad.Count) in $Days days, last $($bad[0].TimeCreated)" 'Look for power, overheating or driver problems' }
    else { Report 'PASS' 'Unexpected shutdowns' "none in $Days days" }
    Events @{ LogName = 'System'; ProviderName = 'User32'; Id = 1074; StartTime = $since } 5 | ForEach-Object {
        $by = ("$($_.Properties[0].Value)" -split ' \(')[0]
        Report 'INFO' 'Planned restart or shutdown' "$($_.TimeCreated) by $by, user $($_.Properties[6].Value)"
    }
}

# ---------------------------------------------------------------- Accounts
Section 'Accounts'

Check 'Guest account' {
    $g = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' }
    if ($g.Enabled) {
        Report 'FAIL' 'Guest account' 'enabled' "Disable-LocalUser -Name '$($g.Name)' (as administrator)"
        Offer 'Disable the Guest account' 'Nobody can sign in as Guest.' "Enable-LocalUser -Name $(Quote $g.Name)" $g.Name { param($n) Disable-LocalUser -Name $n } { param($n) -not (Get-LocalUser -Name $n).Enabled }
    }
    else { Report 'PASS' 'Guest account' 'disabled' }
}

Check 'Local accounts' {
    $u = @(Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-501$' })
    $np = @($u | Where-Object { -not $_.PasswordRequired })
    if ($np.Count) { Report 'WARN' 'Accounts allowed to have a blank password' ($np.Name -join ', ') 'This does not mean the password is blank. Make sure each one has a strong password' }
    else { Report 'PASS' 'Accounts allowed to have a blank password' 'none' }
    $old = @($u | Where-Object { -not $_.LastLogon -or $_.LastLogon -lt (Get-Date).AddDays(-90) })
    if ($old.Count) {
        Report 'WARN' 'Accounts not used for 90 days' ($old.Name -join ', ') 'Disable the ones you do not need'
        foreach ($o in $old | Where-Object { $_.SID.Value -ne $identity.User.Value }) {
            Offer "Disable the unused account '$($o.Name)'" 'The account and its files stay, but nobody can sign in with it. An app that created it may stop working.' "Enable-LocalUser -Name $(Quote $o.Name)" $o.Name { param($n) Disable-LocalUser -Name $n } { param($n) -not (Get-LocalUser -Name $n).Enabled }
        }
    }
    else { Report 'PASS' 'Accounts not used for 90 days' 'none' }
}

Check 'Administrators' {
    Report 'INFO' 'Administrators' ((Get-LocalGroupMember -SID 'S-1-5-32-544').Name -join ', ')
}

Check 'Account lockout' {
    $n = LockoutThreshold
    if ($n -gt 0) { Report 'PASS' 'Account lockout' "after $n wrong passwords" }
    else {
        Report 'WARN' 'Account lockout' 'never, so passwords can be guessed without limit' 'net accounts /lockoutthreshold:10 (as administrator)'
        Offer 'Lock accounts after 10 wrong passwords' 'A locked account opens again after the waiting time set in Windows, normally 10 to 30 minutes. Someone could lock you out for that time on purpose.' 'net accounts /lockoutthreshold:0' $null { net accounts /lockoutthreshold:10 | Out-Null; if ($LASTEXITCODE) { throw "net accounts failed (code $LASTEXITCODE)" } } { (LockoutThreshold) -eq 10 }
    }
}

Check 'Guest sign-ins' {
    if (-not $isAdmin) { throw 'needs administrator' }
    $name = (Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' }).Name
    $ms = [int64]$Days * 86400000
    $q = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='TargetUserName']='$name']]"
    try { $e = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 50) }
    catch { if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $e = @() } else { throw } }
    $first = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1).TimeCreated
    if ($e.Count) {
        $from = ($e | ForEach-Object { $f = EventFields $_; "$($f['WorkstationName']) $($f['IpAddress'])".Trim() } | Sort-Object -Unique) -join ', '
        Report 'WARN' 'Guest sign-ins' "$($e.Count), last $($e[0].TimeCreated), from: $from" 'Check whether you recognise the source'
    } elseif ($first -gt $since) { Report 'INFO' 'Guest sign-ins' "none since $first; older records are already gone, so this is not the full $Days days" }
    else { Report 'PASS' 'Guest sign-ins' "none in $Days days" }
}

# ---------------------------------------------------------------- Remote access
Section 'Remote access and network'

Check 'Firewall rules' {
    # The rules are read from the registry because that also works without administrator rights.
    $script:fwRules = $null
    $list = foreach ($path in 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules') {
        if (Test-Path $path) {
            $k = Get-Item $path
            foreach ($n in $k.GetValueNames()) {
                $r = @{ Ports = @(); Remote = @(); Id = $n; Policy = $path -match 'Policies' }
                foreach ($part in ("$($k.GetValue($n))" -split '\|')) {
                    $key, $val = $part -split '=', 2
                    if ($key -eq 'LPort') { $r.Ports += $val } elseif ($key -match '^RA[46]$') { $r.Remote += $val } elseif ($key) { $r[$key] = $val }
                }
                if ($r.Action -eq 'Allow' -and $r.Active -eq 'TRUE' -and $r.Dir -eq 'In') { $r }
            }
        }
    }
    $script:fwRules = @($list)
}

Check 'Remote Desktop' {
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -ne 0) {
        Report 'PASS' 'Remote Desktop' 'off'
    } else {
        Report 'INFO' 'Remote Desktop' 'on'
        if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') -eq 1) { Report 'PASS' 'Remote Desktop sign-in first (NLA)' 'required' }
        else {
            Report 'FAIL' 'Remote Desktop sign-in first (NLA)' 'not required' 'Settings > System > Remote Desktop'
            Offer 'Require sign-in before a Remote Desktop session opens' 'Very old Remote Desktop programs may stop connecting.' "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 0" 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' { param($k) Set-ItemProperty $k -Name UserAuthentication -Value 1 -Type DWord } { param($k) (RegValue $k 'UserAuthentication') -eq 1 }
        }
        if ($null -eq $script:fwRules) { throw 'firewall rules could not be read' }
        $r = @($script:fwRules | Where-Object { $_.Ports -contains '3389' })
        if (@($r | Where-Object { -not $_.Remote.Count }).Count) {
            Report 'WARN' 'Remote Desktop firewall' 'accepts connections from any address' 'Limit the Remote Desktop rules to addresses you trust'
            $ids = @($r | Where-Object { -not $_.Remote.Count -and -not $_.Policy } | ForEach-Object { $_.Id })
            if ($ids.Count) {
                Offer 'Allow Remote Desktop only from your local network' 'Remote Desktop stays on. Devices on other networks or a VPN can no longer connect.' "Set-NetFirewallRule -Name $(($ids | ForEach-Object { Quote $_ }) -join ',') -RemoteAddress Any" $ids { param($i) Set-NetFirewallRule -Name $i -RemoteAddress LocalSubnet } { param($i) -not @(Get-NetFirewallRule -Name $i | Get-NetFirewallAddressFilter | Where-Object { "$($_.RemoteAddress)" -notmatch '^LocalSubnet' }).Count }
            }
        }
        elseif ($r.Count) { Report 'PASS' 'Remote Desktop firewall' "limited to: $(($r.Remote | Sort-Object -Unique) -join ', ')" }
        else { Report 'INFO' 'Remote Desktop firewall' 'no rule allows port 3389' }
    }
}

Check 'Remote Desktop connections' {
    $c = @(Events @{ LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149; StartTime = $since } | ForEach-Object {
        $x = ([xml]$_.ToXml()).Event.UserData.EventXML; "$($x.Param1) from $($x.Param3)" } | Group-Object)
    Report 'INFO' "Remote Desktop connections, $Days days" $(if ($c.Count) { ($c | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; ' } else { 'none' })
}

Check 'SSH server' {
    $s = Get-Service sshd -ErrorAction SilentlyContinue
    if (-not $s) { Report 'PASS' 'SSH server' 'not installed' }
    elseif ($s.Status -eq 'Stopped' -and $s.StartType -eq 'Disabled') { Report 'PASS' 'SSH server' 'off' }
    else { Report 'WARN' 'SSH server' "$($s.Status), startup $($s.StartType)" 'If unused: Stop-Service sshd; Set-Service sshd -StartupType Disabled (as administrator)'
        Offer 'Turn off the SSH server' 'Other devices can no longer connect to this PC over SSH. SSH from this PC still works.' "Set-Service sshd -StartupType $($s.StartType)$(if ("$($s.Status)" -eq 'Running') { '; Start-Service sshd' })" $null { Set-Service sshd -StartupType Disabled; Stop-Service sshd -Force } { $q = Get-Service sshd; "$($q.Status)" -eq 'Stopped' -and "$($q.StartType)" -eq 'Disabled' }
    }
    if ($s) {
        $m = @(Events @{ LogName = 'OpenSSH/Operational'; StartTime = $since } 5000 | ForEach-Object Message)
        Report 'INFO' "SSH sign-ins, $Days days" "$(@($m -match 'Accepted ').Count) successful, $(@($m -match 'Failed password').Count) failed"
    }
}

Check 'Other remote-control tools' {
    $svc = @(Get-Service | Where-Object { $_.Name -match '^(chromoting|AnyDesk|TeamViewer|RustDesk|tvnserver|uvnc_service|WinRM|RemoteRegistry|ScreenConnect.*)$' -and $_.Status -eq 'Running' } | ForEach-Object DisplayName)
    $proc = @(Get-Process | Where-Object { $_.ProcessName -match '^(AnyDesk|TeamViewer|RustDesk|ScreenConnect|vncserver|winvnc)' } | ForEach-Object ProcessName)
    $all = @($svc + $proc | Sort-Object -Unique)
    if ($all.Count) { Report 'WARN' 'Other remote-control tools running' ($all -join ', ') 'Remove the ones you do not use' }
    else { Report 'PASS' 'Other remote-control tools running' 'none found' }
}

Check 'Shared folders' {
    # Type 0 = ordinary disk share. Built-in shares such as C$ have another type.
    $s = @(Get-CimInstance Win32_Share | Where-Object { $_.Type -eq 0 })
    if (-not $s.Count) { Report 'PASS' 'Shared folders' 'none' }
    foreach ($x in $s) {
        $who = @(Get-SmbShareAccess -Name $x.Name | Where-Object { "$($_.AccessControlType)" -eq 'Allow' })
        $open = @($who | Where-Object { $sid = try { ([Security.Principal.NTAccount]$_.AccountName).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }; $sid -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-32-546' })
        $names = ($who | ForEach-Object { "$($_.AccountName) $($_.AccessRight)" } | Sort-Object -Unique) -join ', '
        Report $(if ($open.Count) { 'FAIL' } else { 'WARN' }) "Shared folder '$($x.Name)'" "$($x.Path) - $names" "If not needed: Remove-SmbShare -Name '$($x.Name)' (as administrator)"
        $back = @("New-SmbShare -Name $(Quote $x.Name) -Path $(Quote $x.Path)")
        foreach ($right in 'Full', 'Change', 'Read') { $acc = @($who | Where-Object { "$($_.AccessRight)" -eq $right } | ForEach-Object AccountName | Sort-Object -Unique); if ($acc.Count) { $back += "-$($right)Access $(($acc | ForEach-Object { Quote $_ }) -join ',')" } }
        Offer "Stop sharing '$($x.Name)' ($($x.Path))" 'The files stay on this PC, but other devices can no longer open them over the network.' ($back -join ' ') $x.Name { param($n) Remove-SmbShare -Name $n -Force } { param($n) -not (Get-SmbShare -Name $n -ErrorAction SilentlyContinue) }
        $secret = @(Get-ChildItem -LiteralPath $x.Path -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(\.env|wp-config\.php|id_rsa)$|\.(sql|pem|key)$' })
        if ($secret.Count) { Report 'FAIL' "Possible secrets in '$($x.Name)'" "$($secret.Count) files by name, such as $($secret[0].FullName)" 'Stop sharing them and change any live passwords' }
    }
}

Check 'File sharing (SMB)' {
    $c = Get-SmbServerConfiguration
    if ($c.EnableSMB1Protocol) { Report 'FAIL' 'Old SMBv1 protocol' 'on' 'Turn off "SMB 1.0/CIFS" in Windows Features'
        Offer 'Turn off the old SMBv1 protocol' 'Very old network devices may no longer reach files on this PC.' 'Set-SmbServerConfiguration -EnableSMB1Protocol $true' $null { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force } { -not (Get-SmbServerConfiguration).EnableSMB1Protocol }
    } else { Report 'PASS' 'Old SMBv1 protocol' 'off' }
    if ($c.RequireSecuritySignature) { Report 'PASS' 'SMB signing' 'required' } else { Report 'INFO' 'SMB signing' 'not required' }
}

Check 'Programs open to the network' {
    $l = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' } | ForEach-Object {
        $n = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        if ($n -and $n -notin 'svchost', 'System', 'lsass', 'wininit', 'services', 'spoolsv') { "$n`:$($_.LocalPort)" } } | Sort-Object -Unique)
    Report 'INFO' 'Programs listening on the network' $(if ($l.Count) { "$($l -join ', ') (the firewall may still block these)" } else { 'none besides Windows' })
}

Check 'Hosts file and proxy' {
    $odd = @(Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[0-9a-fA-F:]' -and $_ -notmatch '^\s*(127\.|0\.0\.0\.0|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' })
    if ($odd.Count) { Report 'WARN' 'Hosts file' "sites sent to outside addresses: $($odd -join '; ')" 'Remove lines you did not add' } else { Report 'PASS' 'Hosts file' 'no redirects to outside addresses' }
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $auto = RegValue $k 'AutoConfigURL'
    if ((RegValue $k 'ProxyEnable') -eq 1 -or $auto) { Report 'WARN' 'Proxy' "$(RegValue $k 'ProxyServer') $auto" 'Check that you set this up: Settings > Network & internet > Proxy' } else { Report 'PASS' 'Proxy' 'none' }
}

# ---------------------------------------------------------------- Network
Section 'Network connection and destinations'

Check 'Connection type' {
    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue)
    $up = @(Get-NetAdapter | Where-Object { "$($_.Status)" -eq 'Up' })
    if (-not $up.Count) { Report 'INFO' 'Connection type' 'not connected' }
    foreach ($n in $up) {
        $kind = if ("$($n.InterfaceDescription) $($n.Name)" -match 'VPN|WireGuard|TAP-|TUN|OpenVPN|Tailscale|ZeroTier|WARP|Fortinet|AnyConnect') { 'VPN' }
            elseif ($n.InterfaceDescription -match 'Hyper-V|VMware|VirtualBox|Virtual') { 'virtual (Docker, WSL or virtual machine)' }
            elseif ("$($n.PhysicalMediaType)" -match '802\.11') { 'Wi-Fi' }
            elseif ("$($n.PhysicalMediaType)" -match 'Wireless WAN') { 'mobile data' }
            elseif ("$($n.PhysicalMediaType)" -match '802\.3') { 'cable (Ethernet)' }
            else { "other ($($n.PhysicalMediaType))" }
        $ip = @(Get-NetIPAddress -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '
        $gw = @($routes | Where-Object ifIndex -eq $n.ifIndex | ForEach-Object NextHop | Sort-Object -Unique) -join ', '
        $dns = @((Get-DnsClientServerAddress -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ -notmatch '^fec0:' }) -join ', '
        $d = "$kind, address $ip"
        if ($gw) { $d += ", router $gw (used for internet)" }
        if ($dns) { $d += ", DNS $dns" }
        Report 'INFO' "Connection '$($n.Name)'" $d
        $p = Get-NetConnectionProfile -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue
        if ($p) { Report 'INFO' "Network profile of '$($n.Name)'" "$($p.NetworkCategory)$(if ("$($p.NetworkCategory)" -eq 'Private') { ' - use this only on networks you trust; choose Public in cafes, hotels and shared offices' })" }
    }
}

Check 'Wi-Fi security' {
    if (@(Get-NetAdapter | Where-Object { "$($_.Status)" -eq 'Up' -and "$($_.PhysicalMediaType)" -match '802\.11' }).Count) {
        $auth = @(netsh wlan show interfaces | Where-Object { $_ -match '^\s*Authentication\s*:\s*(.+)$' } | ForEach-Object { ($_ -split ':', 2)[1].Trim() })
        if (-not $auth.Count) { throw 'Windows did not give the Wi-Fi details (this can need administrator or location permission)' }
        if ($auth -match '^(Open|WEP|Shared)') { Report 'FAIL' 'Wi-Fi security' "$auth" 'This Wi-Fi is not protected. Use another network or a VPN' }
        elseif ($auth -match '^WPA-') { Report 'WARN' 'Wi-Fi security' "$auth is outdated" 'Set the router to WPA2 or WPA3' }
        else { Report 'PASS' 'Wi-Fi security' "$auth" }
    }
}

Check 'Current connections' {
    # Site names come from the local Windows DNS cache. Online lookups happen only with -ResolveNames.
    $names = @{}
    Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Data -and "$($_.Type)" -in '1', '28', 'A', 'AAAA' } | ForEach-Object { if (-not $names.ContainsKey($_.Data)) { $names[$_.Data] = $_.Entry } }
    if ($ResolveNames) {
        $ask = @{}
        Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object RemoteAddress | Sort-Object -Unique |
            Where-Object { $_ -notmatch '^(127\.|::1$)' -and -not $names.ContainsKey($_) } | ForEach-Object { $ask[$_] = [Net.Dns]::GetHostEntryAsync([string]$_) }
        $end = (Get-Date).AddSeconds(8)
        while ((Get-Date) -lt $end -and @($ask.Values | Where-Object { -not $_.IsCompleted }).Count) { Start-Sleep -Milliseconds 100 }
        foreach ($k in $ask.Keys) { if ("$($ask[$k].Status)" -eq 'RanToCompletion') { $names[$k] = $ask[$k].Result.HostName } }
    }
    $listening = @(Get-NetTCPConnection -State Listen | ForEach-Object LocalPort | Sort-Object -Unique)
    $private = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|f[cd])'
    $c = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1$)' } | ForEach-Object {
        $n = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        [pscustomobject]@{
            Program = $(if ($n) { $n } else { "process $($_.OwningProcess)" }); Local = $_.LocalAddress; LocalPort = $_.LocalPort; Incoming = $_.LocalPort -in $listening
            Remote = "$(if ($names[$_.RemoteAddress]) { "$($names[$_.RemoteAddress]) " })[$($_.RemoteAddress)]:$($_.RemotePort)$(if ($_.RemoteAddress -match $private) { ' (local network)' })"
        } })
    $in = @($c | Where-Object Incoming)
    if ($in.Count) { Report 'WARN' 'Incoming connections now' (($in | ForEach-Object { "$($_.Remote) to $($_.Program) on port $($_.LocalPort)" } | Sort-Object -Unique) -join '; ') 'Check that you recognise each device' }
    else { Report 'PASS' 'Incoming connections now' 'none' }
    $out = @($c | Where-Object { -not $_.Incoming })
    if (-not $out.Count) { Report 'INFO' 'Outgoing connections now' 'none' }
    foreach ($g in $out | Group-Object Program, Local) {
        Report 'INFO' "$($g.Group[0].Program)" "from $($g.Group[0].Local) to $(($g.Group.Remote | Sort-Object -Unique) -join ', ')"
    }
}

# ---------------------------------------------------------------- Startup
Section 'Startup programs and hidden launch points'

Check 'Startup programs' {
    $items = @()
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
        if (Test-Path $k) { $r = Get-Item $k; foreach ($n in $r.GetValueNames()) { $items += [pscustomobject]@{ Kind = 'Startup'; Name = $n; Cmd = "$($r.GetValue($n))" } } }
    }
    $sh = New-Object -ComObject WScript.Shell
    foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        if ($d -and (Test-Path $d)) { Get-ChildItem $d -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
            $items += [pscustomobject]@{ Kind = 'Startup'; Name = $_.Name; Cmd = $(if ($_.Extension -eq '.lnk') { '"' + $sh.CreateShortcut($_.FullName).TargetPath + '"' } else { '"' + $_.FullName + '"' }) } } }
    }
    Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and "$($_.State)" -ne 'Disabled' } | ForEach-Object {
        foreach ($a in $_.Actions) { if ($a.Execute) { $items += [pscustomobject]@{ Kind = 'Task'; Name = $_.TaskName; Cmd = $a.Execute } } }
    }
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.StartMode -ne 'Disabled' -and $_.PathName -notmatch '(?i)^"?[a-z]:\\windows\\' } | ForEach-Object {
        $items += [pscustomobject]@{ Kind = 'Service'; Name = $_.Name; Cmd = $_.PathName }
    }
    $bad = @(); $lost = @()
    foreach ($i in $items) {
        $p = ExePath $i.Cmd
        if (-not $p) { $lost += "$($i.Kind) $($i.Name)" }
        elseif ((SigStatus $p) -ne 'Valid') { $bad += "$($i.Kind) $($i.Name) ($p)" }
    }
    if ($bad.Count) { Report 'WARN' 'Unsigned programs that start by themselves' ($bad -join '; ') 'Remove any you do not recognise. Unsigned does not always mean harmful' }
    else { Report 'PASS' 'Unsigned programs that start by themselves' "none among $($items.Count)" }
    if ($lost.Count) { Report 'INFO' 'Startup items whose file could not be located' ($lost -join '; ') }
}

Check 'Hidden launch points' {
    $found = @()
    $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ((RegValue $w 'Shell') -ne 'explorer.exe') { $found += "Winlogon Shell = $(RegValue $w 'Shell')" }
    if ("$(RegValue $w 'Userinit')".TrimEnd(',', ' ') -notmatch '(?i)^[a-z]:\\windows\\system32\\userinit\.exe$') { $found += "Winlogon Userinit = $(RegValue $w 'Userinit')" }
    $ap = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($ap) { $found += "AppInit_DLLs = $ap" }
    $denied = @()
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue -ErrorVariable +denied | ForEach-Object {
        $g = $_.GetValue('Debugger'); if ($g) { $found += "$($_.PSChildName) is replaced by $g" } }
    Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Where-Object { $_.CimClass.CimClassName -in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer' } | ForEach-Object { $found += "WMI consumer $($_.Name)" }
    if ($found.Count) { Report 'WARN' 'Hidden launch points' ($found -join '; ') 'Malware can use these. Look up each one' }
    else { Report 'PASS' 'Hidden launch points' "none found$(if ($denied.Count) { " ($($denied.Count) registry entries need administrator)" })" }
}

Check 'Trusted root certificates' {
    $known = @(Get-ChildItem Cert:\LocalMachine\AuthRoot | ForEach-Object Thumbprint)
    $odd = @('CurrentUser', 'LocalMachine' | ForEach-Object { Get-ChildItem "Cert:\$_\Root" } | Sort-Object Thumbprint -Unique |
        Where-Object { $_.HasPrivateKey -or ($_.Thumbprint -notin $known -and $_.Subject -notmatch 'Microsoft|MSFT|VeriSign|Thawte|Symantec|DigiCert') })
    if ($odd.Count) { Report 'WARN' 'Extra trusted root certificates' (($odd | ForEach-Object { "$(($_.GetNameInfo('SimpleName', $false))) (added or created $($_.NotBefore.ToString('yyyy-MM-dd')))" }) -join '; ') 'Remove old development certificates in certmgr.msc' }
    else { Report 'PASS' 'Extra trusted root certificates' 'none' }
}

# ---------------------------------------------------------------- Licences and system files
Section 'Licences and system files'

Check 'Activation' {
    $p = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
    $win = @($p | Where-Object { $_.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f' })
    if (@($win | Where-Object LicenseStatus -eq 1).Count) { Report 'PASS' 'Windows activation' "activated, $($win[0].ProductKeyChannel)" }
    else { Report 'WARN' 'Windows activation' 'not activated' 'Settings > System > Activation' }
    foreach ($o in $p | Where-Object { $_.ApplicationID -ne '55c92734-d682-4d71-983e-d6ec3f16059f' }) {
        $left = if ($o.GracePeriodRemaining) { ", $([int]($o.GracePeriodRemaining / 1440)) days left" }
        $kms = $o.Description -match 'KMSCLIENT'
        Report $(if ($kms -and -not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { 'WARN' } else { 'INFO' }) 'Office licence' "$($o.Name)$left" 'A company (KMS) licence on a personal PC is usually not genuine. Get a proper licence'
    }
}

Check 'Activation server' {
    $h = @((Get-CimInstance SoftwareLicensingService).KeyManagementServiceMachine, (RegValue 'HKLM:\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform' 'KeyManagementServiceName') | Where-Object { $_ } | Sort-Object -Unique)
    if ($h.Count) {
        Report 'WARN' 'Saved activation server' ($h -join ', ') 'If it is not your company server: slmgr /ckms (as administrator)'
        Offer "Clear the saved activation server ($($h -join ', '))" 'Say no if this is your company server. Office or Windows activated through it will not renew.' "slmgr /skms $($h[0])" 'HKLM:\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform' {
            param($k)
            Get-CimInstance SoftwareLicensingService | Invoke-CimMethod -MethodName ClearKeyManagementServiceMachine | Out-Null
            if (RegValue $k 'KeyManagementServiceName') { Remove-ItemProperty $k -Name KeyManagementServiceName }
        } { param($k) -not (Get-CimInstance SoftwareLicensingService).KeyManagementServiceMachine -and -not (RegValue $k 'KeyManagementServiceName') }
    }
    else { Report 'PASS' 'Saved activation server' 'none' }
}

Check 'Activation tools' {
    $f = @("$env:ProgramData\Online_KMS_Activation", "$env:ProgramFiles\KMSpico", "$env:ProgramData\KMSAutoS", "$env:windir\KMSAutoS", "$env:ProgramFiles\Activation-Renewal", "$env:windir\System32\SppExtComObjHook.dll", "$env:windir\System32\SppExtComObjPatcher.exe" | Where-Object { Test-Path $_ })
    $tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -match 'KMS|Activation-Renewal' -and $_.TaskPath -notlike '\Microsoft\*' })
    $f += @($tasks | ForEach-Object { "task $($_.TaskName)" })
    foreach ($t in $tasks | Where-Object { "$($_.State)" -ne 'Disabled' }) {
        Offer "Turn off the scheduled task '$($t.TaskName)'" 'The unofficial activation script stops running by itself. Its files are not deleted.' "Enable-ScheduledTask -TaskName $(Quote $t.TaskName) -TaskPath $(Quote $t.TaskPath)" @{ TaskName = $t.TaskName; TaskPath = $t.TaskPath } { param($a) Disable-ScheduledTask @a | Out-Null } { param($a) "$((Get-ScheduledTask @a).State)" -eq 'Disabled' }
    }
    if ($f.Count) { Report 'FAIL' 'Unofficial activation tools' ($f -join '; ') 'Remove them' } else { Report 'PASS' 'Unofficial activation tools' 'none found' }
}

Check 'Core system files' {
    $files = 'ntoskrnl.exe', 'winload.efi', 'lsass.exe', 'winlogon.exe', 'services.exe', 'sppsvc.exe', 'sppobjs.dll', 'sppc.dll', 'slc.dll', 'userinit.exe'
    $bad = @($files | Where-Object { $s = Get-AuthenticodeSignature "$env:windir\System32\$_"; "$($s.Status)" -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation' })
    if ($bad.Count) { Report 'FAIL' 'Core system files' "not signed by Microsoft: $($bad -join ', ')" 'sfc /scannow (as administrator)' }
    else { Report 'PASS' 'Core system files' "$($files.Count) files signed by Microsoft" }
}

# ---------------------------------------------------------------- Apps
Section 'Apps and browser extensions'

Check 'Recently installed apps' {
    $cut = (Get-Date).AddDays(-14)
    $a = @(foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (Test-Path $k) { foreach ($i in Get-ChildItem $k) {
            $d = "$($i.GetValue('InstallDate'))"
            if ($i.GetValue('DisplayName') -and $d -match '^\d{8}$' -and [datetime]::ParseExact($d, 'yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) -ge $cut) { $i.GetValue('DisplayName') } } }
    })
    $a += @(Get-AppxPackage | Where-Object { "$($_.SignatureKind)" -ne 'System' -and -not $_.IsFramework -and $_.InstallLocation } | ForEach-Object {
        $f = Get-Item -LiteralPath $_.InstallLocation -ErrorAction SilentlyContinue; if ($f -and $f.CreationTime -ge $cut) { $_.Name } })
    Report 'INFO' 'Installed or updated in 14 days' $(if ($a.Count) { ($a | Sort-Object -Unique) -join ', ' } else { 'none' })
    if ((RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' 'SilentInstalledAppsEnabled') -eq 1) { Report 'INFO' 'Suggested apps' 'Windows may install suggested apps by itself' }
}

Check 'Browser extensions' {
    $wide = @(); $total = 0; $unread = 0
    $roots = @{ Chrome = "$env:LOCALAPPDATA\Google\Chrome\User Data"; Edge = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"; Brave = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" }
    foreach ($b in $roots.Keys) {
        foreach ($f in Get-ChildItem "$($roots[$b])\*\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue) {
            $total++
            try {
                $m = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
                $n = $m.name
                if ($n -match '^__MSG_(.+)__$') { $key = $matches[1]; $n = $f.Directory.Parent.Name
                    $l = Join-Path $f.DirectoryName "_locales\$($m.default_locale)\messages.json"
                    if (Test-Path -LiteralPath $l) { $t = (Get-Content -LiteralPath $l -Raw -Encoding UTF8 | ConvertFrom-Json).$key.message; if ($t) { $n = $t } } }
                if ((@($m.permissions) + @($m.host_permissions) + @($m.content_scripts | ForEach-Object { $_.matches })) -join ' ' -match '<all_urls>|\*://\*/|https?://\*/') { $wide += "$n ($b)" }
            } catch { $unread++ }
        }
    }
    foreach ($f in Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles\*\extensions.json" -ErrorAction SilentlyContinue) {
        foreach ($x in (Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).addons | Where-Object { $_.type -eq 'extension' -and $_.location -eq 'app-profile' -and $_.active }) {
            $total++
            if (@($x.userPermissions.origins) -join ' ' -match '<all_urls>|\*://\*/|https?://\*/') { $wide += "$($x.defaultLocale.name) (Firefox)" }
        }
    }
    $note = if ($unread) { "; $unread could not be read" }
    if ($wide.Count) { Report 'WARN' 'Extensions that can read every site' "$(($wide | Sort-Object -Unique) -join ', ')$note" 'Remove the ones you do not need, especially free VPNs' }
    else { Report 'PASS' 'Extensions that can read every site' "none of $total$note" }
}

# ---------------------------------------------------------------- Deep scan
if ($Deep) {
Write-Host "`nDeep scan: this part takes longer." -ForegroundColor White

# Groups that contain ordinary users: Everyone, Authenticated Users, Interactive, Users.
$ordinary = 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545'
# True when ordinary users can change this file, or add files to this folder.
function UsersCanWrite($path) {
    $mask = 0x2 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    if (Test-Path -LiteralPath $path -PathType Leaf) { $mask = $mask -bor 0x10000 }
    foreach ($r in (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ("$($r.AccessControlType)" -eq 'Allow' -and $r.IdentityReference.Value -in $ordinary -and -not ([int]$r.PropagationFlags -band 2) -and ([int64]$r.FileSystemRights -band $mask)) { return $true }
    }
    $false
}
# Turns driver-style paths into normal ones.
function DriverPath($p) {
    $p = "$p" -replace '^\\\?\?\\', '' -replace '(?i)^\\?SystemRoot\\', "$env:windir\" -replace '(?i)^system32\\', "$env:windir\System32\"
    if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { $p }
}
$scriptWords = '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|mshta|bitsadmin|certutil.+-(urlcache|decode)|regsvr32.+/i:http|https?://[^\s"]+\.(ps1|exe|hta|vbs|js)\b)'

# The file search runs in the background while the other checks run. Code library folders are skipped.
$searchCode = {
    param($dirs, $since, $limit)
    $out = [pscustomobject]@{ Bad = New-Object System.Collections.Generic.List[string]; Recent = New-Object System.Collections.Generic.List[string]; Files = 0; Complete = $true }
    $skip = 'node_modules', 'vendor', '.git', '.svn', '__pycache__', 'site-packages', 'Cache', 'Code Cache', 'GPUCache', 'CachedData', 'CachedExtensionVSIXs'
    $end = (Get-Date).AddSeconds($limit)
    $stack = New-Object System.Collections.Stack
    foreach ($d in $dirs) { $stack.Push(@($d, 0)) }
    while ($stack.Count) {
        if ((Get-Date) -gt $end) { $out.Complete = $false; break }
        $path, $depth = $stack.Pop()
        try {
            foreach ($i in (New-Object IO.DirectoryInfo $path).EnumerateFileSystemInfos()) {
                if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($i.Attributes -band [IO.FileAttributes]::Directory) { if ($depth -lt 6 -and $i.Name -notin $skip) { $stack.Push(@($i.FullName, ($depth + 1))) }; continue }
                $out.Files++
                $x = $i.Extension
                if ($x -notin '.exe', '.msi', '.dll', '.scr', '.pif', '.hta', '.com', '.bat', '.cmd', '.js', '.jse', '.vbs', '.vbe', '.wsf', '.ps1') { continue }
                if ($x -in '.scr', '.pif', '.hta' -or $i.Name -match '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|zip|rar|mp4)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1)$') { $out.Bad.Add($i.FullName) }
                elseif ($x -in '.exe', '.msi', '.dll' -and $i.CreationTime -ge $since) { $out.Recent.Add($i.FullName) }
            }
        } catch { }
    }
    $out
}
$searchDirs = @("$env:USERPROFILE\Downloads", [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyDocuments'), $env:TEMP, $env:PUBLIC, $env:APPDATA | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
$search = [PowerShell]::Create().AddScript($searchCode).AddArgument($searchDirs).AddArgument($since).AddArgument(150)
$searchHandle = $search.BeginInvoke()

Section 'Deep: Windows hardening'

Check 'Memory integrity' {
    $d = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
    if (2 -in $d.SecurityServicesRunning) { Report 'PASS' 'Memory integrity' 'on' }
    else { Report 'WARN' 'Memory integrity' 'off' 'Windows Security > Device security > Core isolation. Old drivers can prevent it' }
}
Check 'Password theft protection' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    if ((RegValue $lsa 'RunAsPPL') -in 1, 2) { Report 'PASS' 'LSA protection' 'on' }
    else { Report 'WARN' 'LSA protection' 'not set' 'Windows Security > Device security > Core isolation > Local Security Authority protection' }
    $wd = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    if ((RegValue $wd 'UseLogonCredential') -eq 1) {
        Report 'FAIL' 'Readable passwords in memory (WDigest)' 'on' 'Set UseLogonCredential to 0'
        Offer 'Stop Windows keeping readable passwords in memory' 'Works fully after you sign out and in again.' "Set-ItemProperty $(Quote $wd) UseLogonCredential 1" $wd { param($k) Set-ItemProperty $k -Name UseLogonCredential -Value 0 -Type DWord } { param($k) (RegValue $k 'UseLogonCredential') -eq 0 }
    } else { Report 'PASS' 'Readable passwords in memory (WDigest)' 'off' }
    $lm = RegValue $lsa 'LmCompatibilityLevel'
    if ($null -ne $lm -and $lm -lt 3) { Report 'FAIL' 'Old network sign-in (LM/NTLMv1)' "allowed (level $lm)" 'Set LmCompatibilityLevel to 5' }
    else { Report 'PASS' 'Old network sign-in (LM/NTLMv1)' 'not sent' }
}
Check 'Local name lookup (LLMNR)' {
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    if ((RegValue $k 'EnableMulticast') -eq 0) { Report 'PASS' 'Local name lookup (LLMNR)' 'off' }
    else {
        Report 'WARN' 'Local name lookup (LLMNR)' 'on: on a shared network, others can use it to trick this PC into sending sign-in data' 'Turn it off by policy'
        Offer 'Turn off LLMNR' 'Some old devices may no longer be found by name on your network. Websites are not affected.' "Remove-ItemProperty $(Quote $k) EnableMulticast" $k { param($k) if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }; Set-ItemProperty $k -Name EnableMulticast -Value 0 -Type DWord } { param($k) (RegValue $k 'EnableMulticast') -eq 0 }
    }
}
Check 'Remote Assistance' {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
    if ((RegValue $k 'fAllowToGetHelp') -eq 1) {
        Report 'WARN' 'Remote Assistance' 'on' 'Turn it off if you do not use it'
        Offer 'Turn off Remote Assistance' 'Other people can no longer be invited to help through this old Windows tool. Remote Desktop is not affected.' "Set-ItemProperty $(Quote $k) fAllowToGetHelp 1" $k { param($k) Set-ItemProperty $k -Name fAllowToGetHelp -Value 0 -Type DWord } { param($k) (RegValue $k 'fAllowToGetHelp') -eq 0 }
    } else { Report 'PASS' 'Remote Assistance' 'off' }
}
Check 'Defender extra protection' {
    if ((Get-MpComputerStatus).AMRunningMode -match 'Passive') { Report 'INFO' 'Defender extra protection' 'not used: another antivirus is in charge'; return }
    $p = Get-MpPreference
    if ([int]$p.PUAProtection -eq 1) { Report 'PASS' 'Unwanted app blocking' 'on' }
    else {
        Report 'WARN' 'Unwanted app blocking' 'off' 'Windows Security > App & browser control > Reputation-based protection'
        Offer 'Block potentially unwanted apps' 'Defender also blocks bundled adware.' "Set-MpPreference -PUAProtection $([int]$p.PUAProtection)" $null { Set-MpPreference -PUAProtection 1 } { [int](Get-MpPreference).PUAProtection -eq 1 }
    }
    if ([int]$p.EnableNetworkProtection -eq 1) { Report 'PASS' 'Dangerous website blocking for all programs' 'on' }
    else {
        Report 'WARN' 'Dangerous website blocking for all programs' 'off' 'Turn on Defender network protection'
        Offer 'Block dangerous websites in all programs' 'Defender checks the sites that every program connects to. It can rarely block a site you need.' "Set-MpPreference -EnableNetworkProtection $([int]$p.EnableNetworkProtection)" $null { Set-MpPreference -EnableNetworkProtection 1 } { [int](Get-MpPreference).EnableNetworkProtection -eq 1 }
    }
    if ([int]$p.MAPSReporting -gt 0) { Report 'PASS' 'Defender cloud protection' 'on' } else { Report 'WARN' 'Defender cloud protection' 'off' 'Windows Security > Virus & threat protection settings' }
    Report 'INFO' 'Ransomware folder protection' $(if ([int]$p.EnableControlledFolderAccess -eq 1) { 'on' } else { 'off (safer when on, but it often blocks development tools)' })
}

Section 'Deep: running programs, services and drivers'

Check 'Running programs' {
    $all = @(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -gt 4 })
    $paths = @($all | Where-Object ExecutablePath | ForEach-Object { $_.ExecutablePath -replace '^\\\\\?\\', '' } | Sort-Object -Unique)
    PreSign $paths
    $bad = @($paths | Where-Object { (SigStatus $_) -ne 'Valid' })
    if ($bad.Count) { Report 'WARN' 'Running programs without a valid signature' ($bad -join '; ') 'Check that you recognise each one. Developer tools are often unsigned' }
    else { Report 'PASS' 'Running programs without a valid signature' "none of $($paths.Count)" }
    $odd = @($paths | Where-Object { $_ -match '(?i)\\(Temp|Downloads|Users\\Public|\$Recycle\.Bin|Windows\\(Tasks|Fonts|Debug))\\' })
    $oddBad = @($odd | Where-Object { (SigStatus $_) -ne 'Valid' })
    if ($oddBad.Count) { Report 'WARN' 'Unsigned programs running from unusual folders' ($oddBad -join '; ') 'Malware often runs from these folders. Check each one' }
    elseif ($odd.Count) { Report 'INFO' 'Signed programs running from unusual folders' "$($odd -join '; ') (often an update in progress)" }
    else { Report 'PASS' 'Programs running from unusual folders' 'none' }
    $fake = @($paths | Where-Object { (Split-Path $_ -Leaf) -in 'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'wininit.exe', 'explorer.exe', 'spoolsv.exe', 'taskhostw.exe', 'dllhost.exe', 'conhost.exe' -and $_ -notmatch '(?i)^[a-z]:\\windows\\(system32\\|syswow64\\|explorer\.exe$)' })
    if ($fake.Count) { Report 'FAIL' 'Programs pretending to be Windows' ($fake -join '; ') 'Run a Defender offline scan now' }
    else { Report 'PASS' 'Programs pretending to be Windows' 'none' }
    $own = @(); $id = $PID
    while ($id -and $id -notin $own) { $own += $id; $id = ($all | Where-Object ProcessId -eq $id | Select-Object -First 1).ParentProcessId }
    $cmd = @($all | Where-Object { $_.ProcessId -notin $own -and $_.CommandLine -match $scriptWords } | ForEach-Object { "$($_.Name) ($($_.ProcessId))" })
    if ($cmd.Count) { Report 'WARN' 'Suspicious command lines' ($cmd -join ', ') 'Look at these in Task Manager > Details > Command line' }
    else { Report 'PASS' 'Suspicious command lines' 'none' }
    $hidden = @($all | Where-Object { -not $_.ExecutablePath }).Count
    if ($hidden) { Report 'INFO' 'Programs Windows did not give a path for' "$hidden of $($all.Count)" }
}
Check 'Windows services' {
    $names = @{}; $denied = 0
    foreach ($s in Get-CimInstance Win32_Service) {
        $p = ExePath $s.PathName
        if ($s.PathName -match '(?i)\\svchost\.exe') {
            $d = $null
            foreach ($k in "$($s.Name)\Parameters", $s.Name) { if (-not $d) { try { $d = RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$k" 'ServiceDll' } catch { $denied++ } } }
            if ($d) { $p = ExePath $d }
        }
        if ($p) { $names[$p] = "$($names[$p]) $($s.Name)".Trim() }
    }
    PreSign @($names.Keys)
    $bad = @($names.Keys | Where-Object { (SigStatus $_) -ne 'Valid' } | ForEach-Object { "$($names[$_]) ($_)" })
    if ($bad.Count) { Report 'WARN' 'Services without a valid signature' ($bad -join '; ') 'Check that you recognise each one' }
    else { Report 'PASS' 'Services without a valid signature' "none of $($names.Count) files" }
    if ($denied) { Report 'INFO' 'Services that could not be fully checked' "$denied need administrator" }
}
Check 'Drivers' {
    $p = @(Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' | ForEach-Object { DriverPath $_.PathName } | Sort-Object -Unique)
    PreSign $p
    $bad = @($p | Where-Object { (SigStatus $_) -ne 'Valid' })
    if ($bad.Count) { Report 'FAIL' 'Drivers without a valid signature' ($bad -join '; ') 'Update or remove the device or program they belong to' }
    else { Report 'PASS' 'Drivers without a valid signature' "none of $($p.Count)" }
}
Check 'Scheduled tasks' {
    $tasks = @(Get-ScheduledTask | Where-Object { "$($_.State)" -ne 'Disabled' })
    $cmd = @(foreach ($t in $tasks) { foreach ($a in $t.Actions) { if ("$($a.Execute) $($a.Arguments)" -match $scriptWords) { "$($t.TaskPath)$($t.TaskName)" } } })
    if ($cmd.Count) { Report 'WARN' 'Tasks with suspicious commands' (($cmd | Sort-Object -Unique) -join '; ') 'Open Task Scheduler and check the Actions tab' } else { Report 'PASS' 'Tasks with suspicious commands' 'none' }
    $map = @{}
    foreach ($t in $tasks | Where-Object { $_.TaskPath -like '\Microsoft\*' }) { foreach ($a in $t.Actions) { $p = ExePath $a.Execute; if ($p) { $map[$p] = "$($t.TaskPath)$($t.TaskName)" } } }
    PreSign @($map.Keys)
    $odd = @($map.Keys | Where-Object { (SigStatus $_) -ne 'Valid' -or (Signer $_) -notmatch 'O=Microsoft Corporation' } | ForEach-Object { "$($map[$_]) runs $_" })
    if ($odd.Count) { Report 'WARN' 'Tasks hidden among Windows tasks' ($odd -join '; ') 'These are not Microsoft programs. Check each one' } else { Report 'PASS' 'Tasks hidden among Windows tasks' 'none' }
}

Section 'Deep: weak permissions'

Check 'Programs others could replace' {
    $risk = @()
    foreach ($s in Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.StartMode -ne 'Disabled' }) {
        $p = ExePath $s.PathName
        if ($p -and ($p -match '(?i)^[a-z]:\\users\\' -or (UsersCanWrite $p))) { $risk += "service $($s.Name) ($p)" }
        if ($s.PathName -match '^[^"]' -and ($s.PathName -replace '(?i)\.exe.*$', '') -match '\s' -and $s.PathName -notmatch '(?i)^[a-z]:\\windows\\') { $risk += "service $($s.Name) has a path without quotes" }
    }
    foreach ($t in Get-ScheduledTask | Where-Object { "$($_.State)" -ne 'Disabled' -and ("$($_.Principal.RunLevel)" -eq 'Highest' -or $_.Principal.UserId -in 'SYSTEM', 'S-1-5-18') }) {
        foreach ($a in $t.Actions) { $p = ExePath $a.Execute; if ($p -and ($p -match '(?i)^[a-z]:\\users\\' -or (UsersCanWrite $p))) { $risk += "task $($t.TaskName) ($p)" } }
    }
    if ($risk.Count) { Report 'FAIL' 'High-privilege programs that ordinary users can replace' (($risk | Sort-Object -Unique) -join '; ') 'Move the program to Program Files or correct its permissions' }
    else { Report 'PASS' 'High-privilege programs that ordinary users can replace' 'none' }
}
Check 'Program search path' {
    $bad = @(); $gone = @()
    foreach ($d in ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_.Trim() } | Sort-Object -Unique)) {
        $d = [Environment]::ExpandEnvironmentVariables($d.Trim().Trim('"'))
        if (-not (Test-Path -LiteralPath $d)) { $gone += $d } elseif ($d -match '(?i)^[a-z]:\\users\\' -or (UsersCanWrite $d)) { $bad += $d }
    }
    if ($bad.Count) { Report 'WARN' 'Folders in the system PATH that ordinary users can change' ($bad -join '; ') 'Move them to your own user PATH, or correct their permissions' }
    else { Report 'PASS' 'Folders in the system PATH that ordinary users can change' 'none' }
    if ($gone.Count) { Report 'INFO' 'Folders in the system PATH that do not exist' ($gone -join '; ') }
}

Section 'Deep: places where malware hides'

Check 'Hidden startup settings' {
    $f = @()
    $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $boot = @((RegValue $sm 'BootExecute') | Where-Object { $_ -and $_ -notmatch '^autocheck autochk( /q /v)? \*$' }); if ($boot.Count) { $f += "BootExecute: $($boot -join ', ')" }
    if (Test-Path "$sm\AppCertDlls") { $k = Get-Item "$sm\AppCertDlls"; foreach ($n in $k.GetValueNames()) { $f += "AppCertDlls: $($k.GetValue($n))" } }
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    foreach ($n in 'Authentication Packages', 'Security Packages', 'Notification Packages') {
        $x = @((RegValue $lsa $n) | Where-Object { $_ -and $_ -notin '""', 'msv1_0', 'scecli', 'rassfm', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts' }); if ($x.Count) { $f += "LSA $n`: $($x -join ', ')" }
    }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKCU:\SOFTWARE\Microsoft\Command Processor') { $v = RegValue $k 'AutoRun'; if ($v) { $f += "cmd AutoRun: $v" } }
    $v = RegValue 'HKCU:\Environment' 'UserInitMprLogonScript'; if ($v) { $f += "logon script: $v" }
    foreach ($n in 'Load', 'Run') { $v = RegValue 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' $n; if ($v) { $f += "Windows $n`: $v" } }
    foreach ($h in 'HKLM', 'HKCU') { $p = "$h`:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"; if (Test-Path $p) { $k = Get-Item $p; foreach ($n in $k.GetValueNames()) { $f += "policy startup: $n = $($k.GetValue($n))" } } }
    $e = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path $e) { foreach ($k in Get-ChildItem $e) { $v = $k.GetValue('MonitorProcess'); if ($v) { $f += "SilentProcessExit $($k.PSChildName): $v" } } }
    if ($f.Count) { Report 'WARN' 'Hidden startup settings' ($f -join '; ') 'Look up each one. Some belong to normal software' } else { Report 'PASS' 'Hidden startup settings' 'none' }
}
Check 'Replaced Windows components' {
    $map = @{}
    if (Test-Path 'HKCU:\Software\Classes\CLSID') {
        foreach ($k in Get-ChildItem 'HKCU:\Software\Classes\CLSID') { $v = RegValue "HKCU:\Software\Classes\CLSID\$($k.PSChildName)\InprocServer32" ''; $p = ExePath $v; if ($p) { $map[$p] = $k.PSChildName } }
    }
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors') { $v = $k.GetValue('Driver'); if ($v) { $p = ExePath $(if ($v -match '\\') { $v } else { "$env:windir\System32\$v" }); if ($p) { $map[$p] = "printer monitor $($k.PSChildName)" } } }
    PreSign @($map.Keys)
    $bad = @($map.Keys | Where-Object { (SigStatus $_) -ne 'Valid' } | ForEach-Object { "$_ ($($map[$_]))" })
    if ($bad.Count) { Report 'WARN' 'Unsigned add-ons loaded into Windows' ($bad -join '; ') 'Check which program each file belongs to' } else { Report 'PASS' 'Unsigned add-ons loaded into Windows' "none of $($map.Count)" }
}
Check 'PowerShell profiles' {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $p = @("$PSHOME\profile.ps1", "$PSHOME\Microsoft.PowerShell_profile.ps1", "$docs\WindowsPowerShell\profile.ps1", "$docs\WindowsPowerShell\Microsoft.PowerShell_profile.ps1", "$docs\PowerShell\profile.ps1", "$docs\PowerShell\Microsoft.PowerShell_profile.ps1" | Where-Object { Test-Path -LiteralPath $_ })
    $bad = @($p | Where-Object { (Get-Content -LiteralPath $_ -Raw) -match $scriptWords })
    if ($bad.Count) { Report 'WARN' 'PowerShell profiles with suspicious commands' ($bad -join '; ') 'Open them in Notepad and check' }
    else { Report 'PASS' 'PowerShell profiles with suspicious commands' "none$(if ($p.Count) { ", but these run whenever PowerShell starts: $($p -join '; ')" })" }
}

Section 'Deep: files'

Check 'Disguised files' {
    $script:found = $search.EndInvoke($searchHandle)[0]
    $search.Dispose()
    $note = "$($found.Files) files searched$(if (-not $found.Complete) { '; stopped at the time limit, so not everything was searched' })"
    if ($found.Bad.Count) { Report 'FAIL' 'Files that hide what they are' "$($found.Bad.Count): $((@($found.Bad) | Select-Object -First 15) -join '; ')" 'Do not open them. Scan them with Defender, then delete them' }
    else { Report $(if ($found.Complete) { 'PASS' } else { 'INFO' }) 'Files that hide what they are' "none, $note" }
}
Check 'New programs in your folders' {
    if ($null -eq $script:found) { throw 'the file search did not finish' }
    $list = @($found.Recent | Sort-Object -Unique | Select-Object -First 400)
    PreSign $list
    $bad = @($list | Where-Object { (SigStatus $_) -ne 'Valid' })
    $note = if ($found.Recent.Count -gt 400) { " (checked the first 400 of $($found.Recent.Count))" }
    if ($bad.Count) { Report 'WARN' "Unsigned programs added in $Days days" "$($bad.Count)$note`: $(($bad | Select-Object -First 15) -join '; ')$(if ($bad.Count -gt 15) { '; and more' })" 'Delete the ones you do not need' }
    else { Report 'PASS' "Unsigned programs added in $Days days" "none of $($list.Count)$note" }
}

Section 'Deep: passwords and keys (contents are never shown)'

Check 'SSH keys' {
    $open = @(); $n = 0
    if (Test-Path "$env:USERPROFILE\.ssh") {
        foreach ($i in Get-ChildItem "$env:USERPROFILE\.ssh" -File -Force | Where-Object { $_.Length -lt 32KB -and $_.Extension -ne '.pub' }) {
            $t = Get-Content -LiteralPath $i.FullName -Raw
            if ($t -notmatch '-----BEGIN ([A-Z ]*)PRIVATE KEY-----') { continue }
            $n++
            if ($t -match 'BEGIN OPENSSH') {
                $b = [Convert]::FromBase64String((($t -split "`n" | Where-Object { $_ -notmatch '-----' }) -join '' -replace '\s', ''))
                if ([Text.Encoding]::ASCII.GetString($b, 19, 4) -eq 'none') { $open += $i.Name }
            } elseif ($t -notmatch 'ENCRYPTED') { $open += $i.Name }
        }
    }
    if ($open.Count) { Report 'WARN' 'SSH keys without a passphrase' ($open -join ', ') 'Add one: ssh-keygen -p -f <key file>' } else { Report 'PASS' 'SSH keys without a passphrase' "none of $n" }
}
Check 'Saved passwords in plain files' {
    $f = @()
    if (Test-Path "$env:USERPROFILE\.git-credentials") { $f += '.git-credentials (Git passwords)' }
    if (Test-Path "$env:USERPROFILE\.aws\credentials") { $f += '.aws\credentials (AWS keys)' }
    foreach ($x in @{ Path = '.npmrc'; Pattern = '_authToken|_password' }, @{ Path = '.docker\config.json'; Pattern = '"auth"\s*:\s*"[^"]+' }, @{ Path = '.pypirc'; Pattern = 'password' }, @{ Path = '_netrc'; Pattern = 'password' }, @{ Path = '.netrc'; Pattern = 'password' }) {
        $p = Join-Path $env:USERPROFILE $x.Path; if ((Test-Path -LiteralPath $p) -and (Select-String -LiteralPath $p -Pattern $x.Pattern -Quiet)) { $f += $x.Path }
    }
    if ($f.Count) { Report 'WARN' 'Saved passwords in plain files' ($f -join ', ') 'Use a password manager or the Windows credential store' } else { Report 'PASS' 'Saved passwords in plain files' 'none in the usual places' }
    $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (RegValue $w 'DefaultPassword') { Report 'FAIL' 'Windows password saved in the registry' 'yes' 'Turn off automatic sign-in, then change the password' } else { Report 'PASS' 'Windows password saved in the registry' 'no' }
    $h = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    $n = if (Test-Path $h) { @(Select-String -LiteralPath $h -Pattern '(?i)(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S{6,}|-p\S{6,}@').Count } else { 0 }
    if ($n) { Report 'WARN' 'Possible passwords in PowerShell history' "$n lines" "Open $h, remove those lines and change the passwords" } else { Report 'PASS' 'Possible passwords in PowerShell history' 'none' }
}

Section 'Deep: network exposure'

Check 'Sensitive services on the network' {
    $risky = @{ 21 = 'FTP'; 23 = 'Telnet'; 1433 = 'SQL Server'; 2375 = 'Docker without protection'; 3306 = 'MySQL'; 5432 = 'PostgreSQL'; 5900 = 'VNC'; 5984 = 'CouchDB'; 6379 = 'Redis'; 9200 = 'Elasticsearch'; 11211 = 'Memcached'; 11434 = 'Ollama'; 27017 = 'MongoDB' }
    $l = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' -and $risky.ContainsKey([int]$_.LocalPort) } | ForEach-Object { "$($risky[[int]$_.LocalPort]) on port $($_.LocalPort)" } | Sort-Object -Unique)
    if ($l.Count) { Report 'WARN' 'Databases and tools open to the network' "$($l -join ', ') (the firewall may still block these)" 'Set them to listen on 127.0.0.1 only' } else { Report 'PASS' 'Databases and tools open to the network' 'none' }
}
Check 'Programs using the internet' {
    $p = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1$)' } | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path } | Where-Object { $_ } | Sort-Object -Unique)
    PreSign $p
    $bad = @($p | Where-Object { (SigStatus $_) -ne 'Valid' })
    if ($bad.Count) { Report 'WARN' 'Unsigned programs connected to the network' ($bad -join '; ') 'Check that you recognise each one' } else { Report 'PASS' 'Unsigned programs connected to the network' "none of $($p.Count)" }
}
Check 'Old firewall permissions' {
    if ($null -eq $script:fwRules) { throw 'firewall rules could not be read' }
    $app = @($script:fwRules | Where-Object { $_.App -and $_.App -ne 'System' })
    $gone = @($app | Where-Object { -not $_.Policy -and $_.App -match '^([a-zA-Z]:\\|%)' -and -not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($_.App))) })
    if ($gone.Count) {
        Report 'WARN' 'Firewall permissions for programs that are gone' "$($gone.Count), such as $($gone[0].App)" 'Turn them off'
        $ids = @($gone | ForEach-Object { $_.Id })
        Offer "Turn off $($gone.Count) firewall permissions for programs that are gone" 'The rules are turned off, not deleted. A program you reinstall may ask for permission again.' "Set-NetFirewallRule -Enabled True -Name $(($ids | ForEach-Object { Quote $_ }) -join ',')" $ids { param($i) Set-NetFirewallRule -Name $i -Enabled False } { param($i) -not @(Get-NetFirewallRule -Name $i | Where-Object { "$($_.Enabled)" -eq 'True' }).Count }
    } else { Report 'PASS' 'Firewall permissions for programs that are gone' 'none' }
    $user = @($app | Where-Object { $_.App -match '(?i)\\(users|xampp|temp)\\' -and $_ -notin $gone -and (-not $_.Profile -or $_.Profile -eq 'Public') } | ForEach-Object { $_.App } | Sort-Object -Unique)
    if ($user.Count) { Report 'INFO' 'Programs in user folders allowed in on public networks' ($user -join '; ') }
}

Section 'Deep: event history'

Check 'Failed sign-ins' {
    if (-not $isAdmin) { throw 'needs administrator' }
    $first = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1).TimeCreated
    $span = if ($first -gt $since) { "since $first (older records are gone)" } else { "in $Days days" }
    $e = @(Events @{ LogName = 'Security'; Id = 4625; StartTime = $since } 2000 | ForEach-Object { $f = EventFields $_; "$($f['TargetUserName']) from $(if ($f['IpAddress'] -in $null, '-', '127.0.0.1', '::1') { 'this PC' } else { $f['IpAddress'] })" } | Group-Object | Sort-Object Count -Descending)
    $n = ($e | Measure-Object Count -Sum).Sum
    if ($n) { Report $(if ($n -ge 20 -or @($e | Where-Object Name -notmatch 'this PC$').Count) { 'WARN' } else { 'INFO' }) 'Failed sign-ins' "$n $span`: $(($e | Select-Object -First 8 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')" 'Check any address or name you do not recognise' }
    else { Report 'PASS' 'Failed sign-ins' "none $span" }
    $c = @(Events @{ LogName = 'Security'; Id = 4720, 4732, 4724; StartTime = $since } 100 | ForEach-Object { $f = EventFields $_; "$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm')) $(@{ 4720 = 'account created'; 4732 = 'added to group'; 4724 = 'password reset' }[$_.Id]) $($f['TargetUserName']) by $($f['SubjectUserName'])" })
    if ($c.Count) { Report 'WARN' 'Account changes' ($c -join '; ') 'Check that you made these changes' } else { Report 'PASS' 'Account changes' "none $span" }
}
Check 'Cleared logs' {
    $c = @(Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104; StartTime = $since } 20)
    if ($isAdmin) { $c += @(Events @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 1102; StartTime = $since } 20) }
    if ($c.Count) { Report 'WARN' 'Cleared event logs' "$($c.Count), last $(($c | Sort-Object TimeCreated -Descending)[0].TimeCreated)" 'Attackers clear logs, but so do cleaning tools' } else { Report 'PASS' 'Cleared event logs' 'none' }
}
Check 'New services' {
    $c = @(Events @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = $since } 200 | ForEach-Object {
        $f = EventFields $_; $p = ExePath $f['ImagePath']; if (-not $p) { $p = DriverPath $f['ImagePath'] }
        if (-not $p) { "$($_.TimeCreated.ToString('yyyy-MM-dd')) $($f['ServiceName']) (file is gone)" } elseif ((SigStatus $p) -ne 'Valid') { "$($_.TimeCreated.ToString('yyyy-MM-dd')) $($f['ServiceName']) (unsigned: $p)" } } | Sort-Object -Unique)
    if ($c.Count) { Report 'WARN' "Services added in $Days days to check" (($c | Select-Object -First 15) -join '; ') 'Updates often leave entries whose file is gone. Look closer at unsigned ones' } else { Report 'PASS' "Services added in $Days days to check" 'none' }
}
Check 'Protection turned off' {
    $c = @(Events @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 5010, 5012; StartTime = $since } 50)
    if ($c.Count) { Report 'WARN' 'Defender was turned off' "$($c.Count) times, last $($c[0].TimeCreated)" 'Check that you did this' } else { Report 'PASS' 'Defender was turned off' "not in $Days days" }
}

if ($isAdmin) {
    Offer 'Check and repair Windows system files' 'Runs Microsoft System File Checker (sfc /scannow). Takes 5 to 20 minutes and shows its progress here.' 'Nothing to undo: it only restores original Windows files' $null { & "$env:windir\System32\sfc.exe" /scannow | Out-Host; if ($LASTEXITCODE) { throw "sfc ended with code $LASTEXITCODE" } } $null
}
}

# ---------------------------------------------------------------- Summary
$count = @{}; 'PASS', 'WARN', 'FAIL', 'INFO', 'SKIP' | ForEach-Object { $s = $_; $count[$s] = @($results | Where-Object Status -eq $s).Count }
$summary = "PASS $($count.PASS) | WARN $($count.WARN) | FAIL $($count.FAIL) | INFO $($count.INFO) | SKIP $($count.SKIP)"
Write-Host "`n== Summary: $summary" -ForegroundColor White
$results | Where-Object Status -eq 'FAIL' | ForEach-Object { Write-Host "  Fix first: $($_.Check) - $($_.Detail)" -ForegroundColor Red }

if ($SaveReport) {
    $file = Join-Path $PSScriptRoot ("Security-Report-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $lines = @("Security audit of $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm') - administrator: $isAdmin", $summary)
    foreach ($g in $results | Group-Object Section) {
        $lines += '', "== $($g.Name)"
        foreach ($r in $g.Group) { $lines += "[$($r.Status)] $($r.Check): $($r.Detail)"; if ($r.Fix -and $r.Status -in 'WARN', 'FAIL') { $lines += "       Fix: $($r.Fix)" } }
    }
    $lines | Out-File -LiteralPath $file -Encoding utf8
    Write-Host "Report saved: $file"
}

# ---------------------------------------------------------------- Fixes
if ($Fix -and -not $isAdmin) {
    Write-Host "`nFixes need administrator rights. Run again with -Admin -Fix." -ForegroundColor Yellow
} elseif ($Fix -and -not $fixes.Count) {
    Write-Host "`nThere is nothing this tool can fix for you." -ForegroundColor Green
} elseif ($Fix) {
    Write-Host "`n== Fixes this tool can make" -ForegroundColor White
    for ($i = 0; $i -lt $fixes.Count; $i++) { Write-Host ('  {0,2}. {1}' -f ($i + 1), $fixes[$i].Title) }
    Write-Host 'Nothing changes until you answer Y to a fix. Other findings need you to fix them by hand.'
    try { $pick = "$(Read-Host 'Which ones? Numbers such as 1,3 - A = go through all - Enter = none')".Trim() } catch { $pick = '' }
    $chosen = if ($pick -match '^(a|all)$') { @(1..$fixes.Count) } else { @([regex]::Matches($pick, '\d+') | ForEach-Object { if ($_.Length -le 4) { [int]$_.Value } } | Where-Object { $_ -ge 1 -and $_ -le $fixes.Count } | Select-Object -Unique) }
    if (-not $chosen.Count) { Write-Host 'No fixes chosen. Nothing was changed.' }
    $log = Join-Path $PSScriptRoot ("Fix-Log-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $done = 0; $failed = 0
    foreach ($n in $chosen) {
        $f = $fixes[$n - 1]
        Write-Host "`n[$n] $($f.Title)" -ForegroundColor Cyan
        Write-Host "  What happens: $($f.Effect)"
        Write-Host "  To undo:      $($f.Undo)" -ForegroundColor DarkGray
        try { $answer = "$(Read-Host '  Apply this fix? Y = yes, N = no, Q = stop')".Trim() } catch { $answer = 'q' }
        if ($answer -match '^(q|quit)$') { Write-Host '  Stopped. The remaining fixes were not applied.'; break }
        if ($answer -notmatch '^(y|yes)$') { Write-Host '  Skipped.'; continue }
        # The way to undo is saved before the change is made.
        try { "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $($f.Title)`r`n    Undo (as administrator): $($f.Undo)" | Out-File -LiteralPath $log -Append -Encoding utf8 }
        catch { Write-Host '  Not applied: the undo log could not be saved.' -ForegroundColor Red; $failed++; continue }
        try {
            & $f.Do $f.Arg
            if (-not $f.Test) { $state = 'Done' }
            elseif (& $f.Test $f.Arg) { $state = 'Done and checked' }
            else { $state = 'NOT CONFIRMED: the setting did not change as expected' }
        } catch { $state = 'FAILED: ' + ($_.Exception.Message -replace '\s+', ' ') }
        if ($state -match '^(NOT|FAILED)') { $failed++; Write-Host "  $state" -ForegroundColor Red } else { $done++; Write-Host "  $state" -ForegroundColor Green }
        "    Result: $state" | Out-File -LiteralPath $log -Append -Encoding utf8
    }
    if ($chosen.Count) { Write-Host "`n== Fixes finished: $done applied, $failed failed" -ForegroundColor White }
    if (Test-Path -LiteralPath $log) { Write-Host "Log with undo steps: $log" }
    if ($done) { Write-Host 'Scan again to see the new results.' }
}

if ($count.FAIL) { exit 1 } else { exit 0 }
