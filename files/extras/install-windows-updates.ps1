# Installs pending Windows Updates using the built-in Windows Update Agent (no extra modules).
#
# Parameters (pass with ec2run --param):
#   KBs       optional. Comma-separated KB numbers, e.g. "KB5049999,KB5050001".
#             When set, ONLY these updates are installed.
#   Category  "Security" (default) = Security Updates + Critical Updates
#             "All"                = every pending software update
#
# Exits 3010 if a reboot is needed (ec2run turns that into "reboot_required = yes"
# and reboots only if you passed --reboot if-required / always). Exits 1 on failure.
# Note: the instance must reach Windows Update (or your WSUS server).

if (-not (Get-Variable KBs -ErrorAction SilentlyContinue)) { $KBs = '' }
if (-not (Get-Variable Category -ErrorAction SilentlyContinue)) { $Category = 'Security' }
$ErrorActionPreference = 'Stop'
$wantKbs = @($KBs -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { ($_ -replace '^(?i)KB', '').Trim() })

$os = Get-CimInstance Win32_OperatingSystem
Write-Output ("Host: {0}  OS: {1} (build {2})" -f $env:COMPUTERNAME, $os.Caption, $os.BuildNumber)
Write-Output ("Filter: " + $(if ($wantKbs) { "KBs " + ($wantKbs -join ', ') } else { "Category=$Category" }))

$session  = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'ec2run'
$searcher = $session.CreateUpdateSearcher()
Write-Output "Searching for updates..."
$found = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates

$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $found) {
    $kbIds = @($u.KBArticleIDs)
    $cats  = @($u.Categories | ForEach-Object { $_.Name })
    $take = if ($wantKbs) {
        [bool]($kbIds | Where-Object { $wantKbs -contains $_ })
    } elseif ($Category -eq 'All') {
        $true
    } else {
        [bool]($cats | Where-Object { $_ -in @('Security Updates', 'Critical Updates') })
    }
    if ($take) {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$toInstall.Add($u)
        Write-Output ("  + KB{0}  {1}" -f ($kbIds -join ',KB'), $u.Title)
    }
}

if ($wantKbs) {
    $missing = $wantKbs | Where-Object { $k = $_; -not ($toInstall | Where-Object { @($_.KBArticleIDs) -contains $k }) }
    $installed = Get-HotFix | ForEach-Object { $_.HotFixID -replace '^KB', '' }
    foreach ($k in $missing) {
        if ($installed -contains $k) { Write-Output "  = KB$k already installed" }
        else { Write-Output "  ! KB$k not offered by Windows Update on this machine (not applicable, or superseded?)" }
    }
}

if ($toInstall.Count -eq 0) {
    Write-Output "Nothing to install."
    $pending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    if ($pending) { Write-Output "A reboot is already pending from an earlier install."; exit 3010 }
    exit 0
}

Write-Output ("Downloading {0} update(s)..." -f $toInstall.Count)
$dl = $session.CreateUpdateDownloader()
$dl.Updates = $toInstall
[void]$dl.Download()

Write-Output "Installing..."
$inst = $session.CreateUpdateInstaller()
$inst.Updates = $toInstall
$res = $inst.Install()

$codes = @{0='NotStarted';1='InProgress';2='Succeeded';3='SucceededWithErrors';4='Failed';5='Aborted'}
$failed = 0
for ($i = 0; $i -lt $toInstall.Count; $i++) {
    $r = $res.GetUpdateResult($i)
    if ($r.ResultCode -ge 4) { $failed++ }
    Write-Output ("  {0,-20} {1}" -f $codes[[int]$r.ResultCode], $toInstall.Item($i).Title)
}
Write-Output ("Overall: {0}; reboot required: {1}" -f $codes[[int]$res.ResultCode], $res.RebootRequired)

if ($failed -gt 0) { exit 1 }
if ($res.RebootRequired) { exit 3010 }
exit 0
