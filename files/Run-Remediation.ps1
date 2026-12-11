<#
    NemesIIS (CVE-2026-142748) remediation for one Windows machine.
    Started by Patch-NemesIIS.cmd (double-click). Windows PowerShell 5.1+.

    Round 1: inventory -> install Security/Critical updates -> ASK before reboot
    Round 2: (runs by itself at your next logon after the reboot, or double-click again)
             confirm reboot -> verify -> final report

    Report (HTML + TXT): <kit>\Reports and your Desktop.
    Optional: put KB numbers in files\KBs.txt to install / verify only those.
#>
param([switch]$Resume)

$ErrorActionPreference = 'Stop'
$KitVersion = '1.3'
$Cve        = 'CVE-2026-142748 (NemesIIS) - .NET Framework / ASP.NET remote code execution'
$MsrcUrl    = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
$WorkDir    = Join-Path $env:ProgramData 'NemesIIS-Remediation'
$StateFile  = Join-Path $WorkDir 'state.json'
$ScriptCopy = Join-Path $WorkDir 'Run-Remediation.ps1'
$TaskName   = 'NemesIIS-Remediation-Resume'
$ThisScript = $MyInvocation.MyCommand.Path

# ----------------------------------------------------------------- helpers
function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }
function Step($msg) { Write-Host ""; Write-Host "==> $msg" -ForegroundColor Cyan }
function Pause-Exit($code) { Write-Host ""; [void](Read-Host 'Press Enter to close this window'); exit $code }

function Ask-YesNo($question) {
    while ($true) {
        $a = Read-Host "$question [Y/N]"
        if ($a -match '^(?i)\s*y(es)?\s*$') { return $true }
        if ($a -match '^(?i)\s*n(o)?\s*$')  { return $false }
        Say 'Please type Y or N.' 'Yellow'
    }
}

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LastBootUtc { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() }

function Test-RebootPending {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
}

function Get-NetFrameworkVersion {
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    if (-not $ndp) { return 'not installed' }
    $r = [int]$ndp.Release
    if ($r -ge 533320) { $v = '4.8.1' } elseif ($r -ge 528040) { $v = '4.8' } elseif ($r -ge 461808) { $v = '4.7.2' }
    elseif ($r -ge 461308) { $v = '4.7.1' } elseif ($r -ge 460798) { $v = '4.7' } elseif ($r -ge 394802) { $v = '4.6.2' }
    else { $v = 'older than 4.6.2' }
    return "$v (release $r, file version $($ndp.Version))"
}

function Get-Ec2Identity {
    $id = @{ InstanceId = ''; Region = ''; Account = ''; Name = '' }
    try {
        $tok = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' `
               -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '300' } -TimeoutSec 3
        $h = @{ 'X-aws-ec2-metadata-token' = $tok }
        $id.InstanceId = Invoke-RestMethod -Uri 'http://169.254.169.254/latest/meta-data/instance-id' -Headers $h -TimeoutSec 3
        $id.Region     = Invoke-RestMethod -Uri 'http://169.254.169.254/latest/meta-data/placement/region' -Headers $h -TimeoutSec 3
        try { $id.Account = (Invoke-RestMethod -Uri 'http://169.254.169.254/latest/dynamic/instance-identity/document' -Headers $h -TimeoutSec 3).accountId } catch { }
        try { $id.Name = Invoke-RestMethod -Uri 'http://169.254.169.254/latest/meta-data/tags/instance/Name' -Headers $h -TimeoutSec 3 } catch { }
    } catch { }
    return $id
}

function Get-MachineInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $iis = Get-Service W3SVC -ErrorAction SilentlyContinue
    $iisText = 'not installed'
    if ($iis) { $iisText = [string]$iis.Status }
    [ordered]@{
        'Computer name'  = $env:COMPUTERNAME
        'OS'             = $os.Caption
        'OS build'       = "$($os.Version).$($cv.UBR) $($cv.DisplayVersion)".Trim()
        '.NET Framework' = Get-NetFrameworkVersion
        'IIS (W3SVC)'    = $iisText
        'Last boot'      = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss') + ' (local)'
        'Reboot pending' = [string](Test-RebootPending)
    }
}

function Read-KbList {
    $f = Join-Path (Split-Path -Parent $ThisScript) 'KBs.txt'
    if (-not (Test-Path $f)) { return @() }
    @(Get-Content $f | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ } |
      ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ } | ForEach-Object { ($_ -replace '^(?i)KB', '') })
}

function Find-Updates($kbs) {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'NemesIIS-Remediation-Kit'
    $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0")
    $list = @()
    foreach ($u in $result.Updates) {
        $ids = @($u.KBArticleIDs)
        $cats = @($u.Categories | ForEach-Object { $_.Name })
        if ($kbs.Count -gt 0) { $take = [bool]($ids | Where-Object { $kbs -contains $_ }) }
        else { $take = [bool]($cats | Where-Object { $_ -eq 'Security Updates' -or $_ -eq 'Critical Updates' }) }
        if ($take) { $list += $u }
    }
    return ,@($list)
}

function Get-InstalledKbs {
    $have = @(Get-HotFix | ForEach-Object { ($_.HotFixID -replace '^(?i)KB', '').ToUpper() })
    try {
        $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n = $s.GetTotalHistoryCount()
        if ($n -gt 0) {
            foreach ($h in $s.QueryHistory(0, $n)) {
                if ($h.ResultCode -eq 2 -and $h.Title -match '\bKB(\d+)\b') { $have += $Matches[1] }
            }
        }
    } catch { }
    return $have
}

function Save-State($s) { $s | ConvertTo-Json -Depth 6 | Set-Content -Path $StateFile -Encoding UTF8 }
function Load-State { if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json } else { $null } }
function To-Hashtable($obj) {
    if ($obj -is [System.Collections.IDictionary]) { return $obj }
    $h = [ordered]@{}
    if ($obj) { $obj.PSObject.Properties | ForEach-Object { $h[$_.Name] = $_.Value } }
    return $h
}

# ------------------------------------------------------------------ report
function Get-Overall($s) {
    if ($s.Error) { return @('FAILED', 'An error stopped the remediation: ' + $s.Error) }
    if ($s.Phase -eq 'Done') {
        $why = @()
        if (-not $s.RebootConfirmed) { $why += 'reboot not confirmed' }
        if ($s.RebootPendingAfter) { $why += 'Windows still reports a pending reboot' }
        $remT = @($s.RemainingTitles | Where-Object { $_ })
        $blocking = @($remT | Where-Object { $_ -notmatch 'Recovery Environment|Safe OS' })
        $netPending = @($remT | Where-Object { $_ -match '\.NET Framework' })
        if ($netPending.Count -gt 0) { $why += '.NET Framework update (the NemesIIS fix) is NOT installed' }
        if ($blocking.Count -gt 0) { $why += "$($blocking.Count) update(s) still pending - double-click Patch-NemesIIS.cmd again" }
        elseif (-not ($s.RemainingUpdates -is [int]) -and $s.RemainingUpdates -and $remT.Count -eq 0 -and "$($s.RemainingUpdates)" -ne '0') { $why += "could not check for remaining updates: $($s.RemainingUpdates)" }
        if ($s.MissingKbs -and @($s.MissingKbs).Count -gt 0) { $why += 'missing KB(s): ' + (@($s.MissingKbs) -join ', ') }
        if ($why.Count -eq 0) {
            $note = 'Updates installed, reboot completed and verified.'
            if ($remT.Count -gt 0) { $note += ' Note: the Windows Recovery Environment (WinRE) update could not be installed - a known Windows issue (usually a too-small recovery partition), unrelated to NemesIIS.' }
            return @('COMPLETE', $note)
        }
        return @('NEEDS ATTENTION', ($why -join '; '))
    }
    if ($s.Phase -eq 'RebootRequested') { return @('IN PROGRESS', 'Reboot approved and started; verification runs after the reboot.') }
    return @('INCOMPLETE - REBOOT PENDING', 'Updates installed but the mandatory reboot has not been done. Double-click Patch-NemesIIS.cmd when you are ready to reboot.')
}

function Get-LogHtml($s) {
    $out = ''
    foreach ($f in @($s.LogFiles)) {
        if (-not $f) { continue }
        $text = '(log not available)'
        try {
            $fs = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $sr = New-Object IO.StreamReader($fs)
            $text = $sr.ReadToEnd(); $sr.Close()
        } catch { }
        $out += "<details><summary>$([System.Net.WebUtility]::HtmlEncode([IO.Path]::GetFileName([string]$f)))</summary><pre style=""white-space:pre-wrap;font-size:12px"">$([System.Net.WebUtility]::HtmlEncode($text))</pre></details>"
    }
    if (-not $out) { $out = '<p>No log captured.</p>' }
    return $out
}

function Write-Report($s) {
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $ov = Get-Overall $s
    $color = '#b26a00'
    if ($ov[0] -eq 'COMPLETE') { $color = '#1a7f37' } elseif ($ov[0] -eq 'FAILED') { $color = '#cf222e' }

    $summary = [ordered]@{
        'Instance name'   = $s.InstanceName
        'EC2 instance ID' = $s.InstanceId
        'AWS region'      = $s.Region
        'AWS account'     = $s.Account
        'Vulnerability'   = $Cve
        'Performed by'    = $s.Operator
        'Started'         = $s.StartedLocal
        'Reboot approved' = $s.RebootApprovedLocal
        'Boot time after reboot' = $s.BootAfterLocal
        'Reboot confirmed' = $s.RebootConfirmed
        'Verified'        = $s.VerifiedLocal
    }

    $rows = { param($h) ($h.GetEnumerator() | ForEach-Object { "<tr><th>$(& $enc $_.Key)</th><td>$(& $enc $_.Value)</td></tr>" }) -join "`n" }
    $upd = ''
    if ($s.Updates -and @($s.Updates).Count -gt 0) {
        $upd = (@($s.Updates) | ForEach-Object { "<tr><td>$(& $enc $_.Round)</td><td>$(& $enc $_.KB)</td><td>$(& $enc $_.Title)</td><td>$(& $enc $_.Result)</td><td>$(& $enc $_.Code)</td></tr>" }) -join "`n"
    } else { $upd = '<tr><td colspan="5">No applicable updates were pending (machine may already be patched).</td></tr>' }
    $kbLine = 'All pending Security and Critical updates'
    if ($s.KBs -and @($s.KBs).Count -gt 0) { $kbLine = 'Only KB' + (@($s.KBs) -join ', KB') }

    $html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>NemesIIS remediation - $(& $enc $s.InstanceName)</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#1f2328;max-width:980px}
h1{font-size:22px;margin-bottom:4px}h2{font-size:16px;margin-top:28px;border-bottom:1px solid #d0d7de;padding-bottom:4px}
.status{display:inline-block;padding:6px 14px;border-radius:6px;color:#fff;font-weight:600;background:$color}
table{border-collapse:collapse;width:100%;margin-top:8px}th,td{border:1px solid #d0d7de;padding:6px 10px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f6f8fa;width:230px}.muted{color:#656d76;font-size:12px}</style></head><body>
<h1>NemesIIS remediation report</h1>
<div class="muted">$(& $enc $Cve) &middot; generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')</div>
<p><span class="status">$(& $enc $ov[0])</span>&nbsp; $(& $enc $ov[1])</p>
<h2>Summary</h2><table>$(& $rows $summary)</table>
<h2>Updates installed</h2><div class="muted">Scope: $(& $enc $kbLine)</div>
<table><tr><th style="width:60px">Round</th><th style="width:100px">KB</th><th style="width:auto">Title</th><th style="width:130px">Result</th><th style="width:110px">Code</th></tr>$upd</table>
<h2>Machine before remediation</h2><table>$(& $rows (To-Hashtable $s.Before))</table>
<h2>Machine after reboot</h2><table>$(if ($s.After) { & $rows (To-Hashtable $s.After) } else { '<tr><td>Not yet verified (reboot pending or in progress).</td></tr>' })</table>
<h2>Verification</h2><table>
<tr><th>Reboot confirmed</th><td>$(& $enc $s.RebootConfirmed) (last boot is after the approved reboot time)</td></tr>
<tr><th>Reboot still pending</th><td>$(& $enc $s.RebootPendingAfter)</td></tr>
<tr><th>Security updates still pending</th><td>$(& $enc $s.RemainingUpdates) $(if (@($s.RemainingTitles).Count -gt 0) { '<br>' + ((@($s.RemainingTitles) | ForEach-Object { & $enc $_ }) -join '<br>') })</td></tr>
<tr><th>Required KBs missing</th><td>$(if ($s.MissingKbs) { & $enc (@($s.MissingKbs) -join ', ') } else { 'n/a' })</td></tr></table>
<h2>Full log</h2>$(Get-LogHtml $s)
<p class="muted">Remediation guidance: $MsrcUrl &middot; Kit v$KitVersion &middot; detailed log: $(& $enc $s.LogDir)</p>
</body></html>
"@
    $txt = @"
NemesIIS remediation - $($s.InstanceName) ($($s.InstanceId), $($s.Region))
CVE: CVE-2026-142748
STATUS: $($ov[0]) - $($ov[1])
Updates: $(if ($s.Updates) { (@($s.Updates) | ForEach-Object { "KB$($_.KB) [$($_.Result) $($_.Code)]" }) -join ', ' } else { 'none pending' })
Reboot approved: $($s.RebootApprovedLocal)   Boot after reboot: $($s.BootAfterLocal)   Confirmed: $($s.RebootConfirmed)
Pending reboot after: $($s.RebootPendingAfter)   Security updates still pending: $($s.RemainingUpdates)
Performed by: $($s.Operator)   Verified: $($s.VerifiedLocal)
"@
    $reportDir = Join-Path $s.KitDir 'Reports'
    $targets = @($reportDir, [Environment]::GetFolderPath('Desktop'))
    $written = @()
    foreach ($d in $targets) {
        try {
            if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
            $p = Join-Path $d ($s.ReportName + '.html')
            Set-Content -Path $p -Value $html -Encoding UTF8
            Set-Content -Path (Join-Path $d ($s.ReportName + '.txt')) -Value $txt -Encoding UTF8
            $written += $p
        } catch { }
    }
    return $written
}

# ------------------------------------------------------------------ rounds
function Invoke-UpdateRound($s, $round) {
    $script:RoundFailures = 0
    $kbs = @(); if ($s.KBs) { $kbs = @($s.KBs) }
    Step 'Searching Windows Update (this can take a few minutes)...'
    $updates = Find-Updates $kbs
    if ($updates.Count -eq 0) {
        Say '   No applicable updates are pending.' 'Green'
    } else {
        $totalMB = 0
        foreach ($u in $updates) {
            $totalMB += [double]$u.MaxDownloadSize / 1MB
            Say ("   + KB{0}  {1}  (~{2:N0} MB)" -f (@($u.KBArticleIDs) -join ',KB'), $u.Title, ([double]$u.MaxDownloadSize / 1MB))
        }
        $ids = @($updates | ForEach-Object { $_.Identity.UpdateID })
        $statusFile = Join-Path $WorkDir 'progress.txt'
        Set-Content -Path $statusFile -Value 'Starting...' -Encoding UTF8

        # Download + install run in a background PowerShell so this window can show progress.
        $job = Start-Job -ArgumentList $ids, $statusFile -ScriptBlock {
            param($ids, $statusFile)
            $ErrorActionPreference = 'Stop'
            function St($t) { Set-Content -Path $statusFile -Value $t -Encoding UTF8 }
            $names = @{ 0 = 'Not started'; 1 = 'In progress'; 2 = 'Succeeded'; 3 = 'Succeeded with errors'; 4 = 'Failed'; 5 = 'Aborted' }
            $session = New-Object -ComObject Microsoft.Update.Session
            $session.ClientApplicationID = 'NemesIIS-Remediation-Kit'
            $searcher = $session.CreateUpdateSearcher()
            $ups = @()
            foreach ($id in $ids) {
                $r = $searcher.Search("UpdateID='$id'")
                if ($r.Updates.Count -gt 0) { $ups += $r.Updates.Item(0) }
            }
            $n = $ups.Count
            for ($i = 0; $i -lt $n; $i++) {
                $u = $ups[$i]
                if (-not $u.EulaAccepted) { $u.AcceptEula() }
                if (-not $u.IsDownloaded) {
                    $tag = "{0}/{1}" -f ($i + 1), $n
                    St ("DOWNLOAD|$tag||" + $u.Title)
                    $c = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$c.Add($u)
                    $d = $session.CreateUpdateDownloader(); $d.Updates = $c
                    $aj = $null
                    try { $aj = $d.BeginDownload($null, $null, $null) } catch { $aj = $null }
                    if ($aj) {
                        while (-not $aj.IsCompleted) {
                            try { St ("DOWNLOAD|$tag|" + $aj.GetProgress().PercentComplete + "|" + $u.Title) } catch { }
                            Start-Sleep -Seconds 2
                        }
                        [void]$d.EndDownload($aj)
                    } else {
                        [void]$d.Download()
                    }
                }
            }
            $out = @()
            for ($i = 0; $i -lt $n; $i++) {
                $u = $ups[$i]
                $tag = "{0}/{1}" -f ($i + 1), $n
                St ("INSTALL|$tag||" + $u.Title)
                $c = New-Object -ComObject Microsoft.Update.UpdateColl; [void]$c.Add($u)
                $inst = $session.CreateUpdateInstaller(); $inst.Updates = $c
                $aj = $null
                try { $aj = $inst.BeginInstall($null, $null, $null) } catch { $aj = $null }
                if ($aj) {
                    while (-not $aj.IsCompleted) {
                        try { St ("INSTALL|$tag|" + $aj.GetProgress().PercentComplete + "|" + $u.Title) } catch { }
                        Start-Sleep -Seconds 2
                    }
                    $r = $inst.EndInstall($aj).GetUpdateResult(0)
                } else {
                    $r = $inst.Install().GetUpdateResult(0)
                }
                $out += [pscustomobject]@{ KB = (@($u.KBArticleIDs) -join ','); Title = $u.Title; Result = $names[[int]$r.ResultCode]; Code = ('0x{0:X8}' -f [int]$r.HResult) }
            }
            St 'DONE|||'
            $out
        }

        Step 'Downloading and installing (download size above; install can take 10-40 minutes)'
        Say '   Do not close this window. Progress refreshes every few seconds.'
        $dlDir = Join-Path $env:SystemRoot 'SoftwareDistribution\Download'
        $folderMB = { (Get-ChildItem $dlDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1MB }
        $baseMB = & $folderMB
        $t0 = Get-Date
        $lastPhase = ''
        while ($job.State -eq 'Running' -or $job.State -eq 'NotStarted') {
            $raw = ''
            try { $raw = (Get-Content $statusFile -Raw -ErrorAction Stop).Trim() } catch { }
            $parts = @($raw -split '\|', 4) + @('', '', '', '')
            $phase = $parts[0]; $tag = $parts[1]; $pctTxt = $parts[2]; $title = $parts[3]
            $el = (Get-Date) - $t0
            if ($phase -eq 'DOWNLOAD') {
                if ($pctTxt -ne '') {
                    $line = "{0:hh\:mm\:ss}  Downloading {1}  {2,3}%  {3}" -f $el, $tag, $pctTxt, $title
                } else {
                    $got = [math]::Max(0, (& $folderMB) - $baseMB)
                    $pct = 0; if ($totalMB -gt 0) { $pct = [math]::Min(99, [int](100 * $got / $totalMB)) }
                    $line = "{0:hh\:mm\:ss}  Downloading {1}  {2:N0} / ~{3:N0} MB ({4}%)  {5}" -f $el, $tag, $got, $totalMB, $pct, $title
                }
            } elseif ($phase -eq 'INSTALL') {
                $p2 = 'working...'; if ($pctTxt -ne '') { $p2 = ('{0,3}%' -f $pctTxt) }
                $line = "{0:hh\:mm\:ss}  Installing {1}  {2}  {3}" -f $el, $tag, $p2, $title
            } else {
                $line = "{0:hh\:mm\:ss}  Preparing..." -f $el
            }
            $key = $phase + $tag
            if ($key -ne $lastPhase -and $lastPhase) { [Console]::WriteLine() }
            $lastPhase = $key
            $w = 119
            try { $w = $Host.UI.RawUI.WindowSize.Width - 1 } catch { }
            if ($line.Length -gt $w) { $line = $line.Substring(0, $w) }
            # [Console] output stays out of the transcript/log, so the log isn't flooded
            [Console]::Write("`r" + $line.PadRight($w))
            Start-Sleep -Seconds 3
        }
        [Console]::WriteLine()
        $list = @(Receive-Job $job -ErrorAction Stop | Select-Object @{n='Round';e={$round}}, KB, Title, Result, Code)
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        foreach ($r in $list) {
            $c = 'Green'; if ($r.Result -eq 'Failed' -or $r.Result -eq 'Aborted') { $c = 'Red' }
            $code = ''; if ($r.Result -ne 'Succeeded') { $code = "  [$($r.Code)]" }
            Say ("   {0,-22} {1}{2}" -f $r.Result, $r.Title, $code) $c
        }
        $s.Updates = @(@($s.Updates) + $list)
        $script:RoundFailures = @($list | Where-Object { $_.Result -eq 'Failed' -or $_.Result -eq 'Aborted' }).Count
    }
}

function Start-Round1 {
    $ec2 = Get-Ec2Identity
    $name = $env:COMPUTERNAME
    if ($ec2.Name) { $name = [string]$ec2.Name }
    $kbs = @(Read-KbList)
    $safeName = ($name -replace '[^A-Za-z0-9._-]', '_')
    $s = [pscustomobject]@{
        Phase = 'Installing'; KitDir = (Split-Path -Parent (Split-Path -Parent $ThisScript))
        InstanceName = $name; InstanceId = $ec2.InstanceId; Region = $ec2.Region; Account = $ec2.Account
        Operator = "$env:USERDOMAIN\$env:USERNAME"; StartedLocal = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
        ReportName = "NemesIIS-Report_${safeName}_$(Get-Date -Format 'yyyyMMdd-HHmm')"
        KBs = $kbs; Before = (Get-MachineInfo); Updates = @(); Error = $null
        RebootApprovedLocal = ''; RebootRequestedUtcTicks = 0; BootAfterLocal = ''; RebootConfirmed = $false
        After = $null; RebootPendingAfter = ''; RemainingUpdates = ''; MissingKbs = @(); VerifiedLocal = ''
        LogDir = $WorkDir; LogFiles = @($script:TranscriptPath); Round = 1; RemainingTitles = @()
    }

    Step "Machine: $name  $($ec2.InstanceId)  $($ec2.Region)"
    $s.Before.GetEnumerator() | ForEach-Object { Say ("   {0,-16}: {1}" -f $_.Key, $_.Value) }
    if ($kbs.Count -gt 0) { Say ("   Scope           : only KB" + ($kbs -join ', KB')) 'Yellow' }
    else { Say  "   Scope           : all pending Security and Critical updates" }
    Save-State $s

    try { Invoke-UpdateRound $s 1 } catch { $s.Error = $_.Exception.Message }

    if ($s.Error) {
        Save-State $s
        $p = Write-Report $s
        Say "`nFAILED: $($s.Error)" 'Red'
        Say "Report: $($p -join ' | ')"
        Remove-Item $StateFile -Force -ErrorAction SilentlyContinue
        Pause-Exit 1
    }
    $s.Phase = 'Installed'
    Save-State $s
    Ask-Reboot $s
}

function Ask-Reboot($s) {
    Step 'Reboot'
    if ($script:RoundFailures -gt 0) {
        Say "   $($script:RoundFailures) update(s) failed. That is often because Windows needs a reboot first." 'Yellow'
        Say '   After the reboot the kit will offer to install them again.' 'Yellow'
    }
    Say '   A reboot is MANDATORY to complete the NemesIIS remediation.' 'Yellow'
    Say '   Save your work and make sure nobody else is using this machine.'
    if (-not (Ask-YesNo '   Reboot this machine now?')) {
        $p = Write-Report $s
        Say "`nNot rebooting. Status: INCOMPLETE - REBOOT PENDING." 'Yellow'
        Say 'Double-click Patch-NemesIIS.cmd again when you are ready; it will go straight to the reboot.'
        Say "Report: $($p -join ' | ')"
        Pause-Exit 0
    }
    $s.Phase = 'RebootRequested'
    $s.RebootApprovedLocal = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
    $s.RebootRequestedUtcTicks = (Get-Date).ToUniversalTime().Ticks
    Save-State $s
    [void](Write-Report $s)

    # resume automatically at next logon of this user
    try {
        if ($ThisScript -ne $ScriptCopy) { Copy-Item -Path $ThisScript -Destination $ScriptCopy -Force }
        $user = "$env:USERDOMAIN\$env:USERNAME"
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Normal -File `"$ScriptCopy`" -Resume"
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
        Say '   After the reboot, log back in: verification and the final report will start by themselves.' 'Green'
    } catch {
        Say '   (Could not schedule the automatic follow-up. After the reboot, double-click Patch-NemesIIS.cmd again.)' 'Yellow'
    }
    Say '   Rebooting in 10 seconds... (Remote Desktop will disconnect; reconnect in 3-10 minutes)' 'Yellow'
    try { Stop-Transcript | Out-Null } catch { }
    Start-Sleep -Seconds 10
    Restart-Computer -Force
    exit 0
}

function Start-Round2($s) {
    Step 'Verifying after reboot...'
    $boot = Get-LastBootUtc
    $s.BootAfterLocal = $boot.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' (local)'
    # 60s slack for clock differences
    $s.RebootConfirmed = ($boot.Ticks -ge ([long]$s.RebootRequestedUtcTicks - 600000000))
    $s.After = Get-MachineInfo
    $s.RebootPendingAfter = [string](Test-RebootPending)
    try {
        $kbs = @(); if ($s.KBs) { $kbs = @($s.KBs) }
        $rem = Find-Updates $kbs
        $s.RemainingUpdates = $rem.Count
        $s.RemainingTitles = @($rem | ForEach-Object { $_.Title })
        if ($kbs.Count -gt 0) {
            $have = Get-InstalledKbs
            $s.MissingKbs = @($kbs | Where-Object { $have -notcontains $_ } | ForEach-Object { "KB$_" })
        }
    } catch {
        $s.RemainingUpdates = "unknown ($($_.Exception.Message))"
    }
    $s.VerifiedLocal = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

    if (($s.RemainingUpdates -is [int]) -and $s.RemainingUpdates -gt 0 -and [int]$s.Round -lt 4) {
        Say ("   Reboot confirmed: {0}. {1} update(s) still pending:" -f $s.RebootConfirmed, $s.RemainingUpdates) 'Yellow'
        @($s.RemainingTitles) | ForEach-Object { Say "     - $_" }
        if (Ask-YesNo '   Install them now? (another reboot will be needed)') {
            $s.Round = [int]$s.Round + 1
            $s.Phase = 'Installing'
            Save-State $s
            try { Invoke-UpdateRound $s $s.Round } catch { $s.Error = $_.Exception.Message }
            if ($s.Error) {
                Save-State $s
                $p = Write-Report $s
                Say "`nFAILED: $($s.Error)" 'Red'
                Say "Report: $($p -join ' | ')"
                Remove-Item $StateFile -Force -ErrorAction SilentlyContinue
                Pause-Exit 1
            }
            $s.Phase = 'Installed'
            Save-State $s
            Ask-Reboot $s
        }
    }
    $s.Phase = 'Done'
    Save-State $s
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

    $ov = Get-Overall $s
    $p = Write-Report $s
    Say ("   Reboot confirmed      : {0}  (last boot {1})" -f $s.RebootConfirmed, $s.BootAfterLocal)
    Say ("   Reboot still pending  : {0}" -f $s.RebootPendingAfter)
    Say ("   Updates still pending : {0}" -f $s.RemainingUpdates)
    if (@($s.MissingKbs).Count -gt 0) { Say ("   Missing KBs           : {0}" -f (@($s.MissingKbs) -join ', ')) 'Red' }
    $c = 'Yellow'; if ($ov[0] -eq 'COMPLETE') { $c = 'Green' }
    Say "`nSTATUS: $($ov[0]) - $($ov[1])" $c
    $desk = @($p | Where-Object { $_ -like ([Environment]::GetFolderPath('Desktop') + '*') })
    Say "`nFull remediation report saved on your Desktop - attach it to the ticket:" 'Cyan'
    if ($desk.Count -gt 0) { Say ("   " + $desk[0]) 'White'; Say ("   " + ($desk[0] -replace '\.html$', '.txt')) 'White' }
    $p | Where-Object { $desk -notcontains $_ } | ForEach-Object { Say "   (copy) $_" }
    Move-Item $StateFile (Join-Path $WorkDir ("state-done-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) -Force -ErrorAction SilentlyContinue
    if ($p.Count -gt 0) { try { Invoke-Item $p[0] } catch { } }
    Pause-Exit 0
}

# -------------------------------------------------------------------- main
$Host.UI.RawUI.WindowTitle = 'NemesIIS remediation (CVE-2026-142748)'
Say "NemesIIS remediation kit v$KitVersion" 'Cyan'

if (-not (Test-Admin)) {
    Say 'This must run as Administrator. Close this window and double-click Patch-NemesIIS.cmd, then click Yes.' 'Red'
    Pause-Exit 1
}
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$script:TranscriptPath = Join-Path $WorkDir ("log-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
try { Start-Transcript -Path $script:TranscriptPath | Out-Null } catch { }

$state = $null
try { $state = Load-State } catch { $state = $null }
if ($state) {
    if (-not ($state.PSObject.Properties.Name -contains 'LogFiles')) { $state | Add-Member -NotePropertyName LogFiles -NotePropertyValue @() }
    $state.LogFiles = @(@($state.LogFiles) + $script:TranscriptPath)
    foreach ($pn in @('Round', 'RemainingTitles')) {
        if (-not ($state.PSObject.Properties.Name -contains $pn)) { $state | Add-Member -NotePropertyName $pn -NotePropertyValue $(if ($pn -eq 'Round') { 1 } else { @() }) }
    }
}

if ($state -and $state.Phase -eq 'RebootRequested') {
    if ((Get-LastBootUtc).Ticks -ge ([long]$state.RebootRequestedUtcTicks - 600000000)) {
        Start-Round2 $state
    } else {
        Say 'A reboot was approved earlier but has not happened yet.' 'Yellow'
        $state.Phase = 'Installed'
        Ask-Reboot $state
    }
} elseif ($state -and $state.Phase -eq 'Installed') {
    Say 'Updates were installed earlier; only the reboot is left.' 'Yellow'
    Ask-Reboot $state
} else {
    if ($Resume) { Say 'Nothing to resume.'; Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue; exit 0 }
    Start-Round1
}
