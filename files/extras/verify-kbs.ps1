# Verifies that the given KBs are installed and no reboot is pending.
#   KBs  required. Comma-separated, e.g. "KB5049999,KB5050001"
#   Any  optional. "true" = pass if ANY one of the KBs is present (use when the
#        right KB differs per OS version and you list all of them).
# Exit 0 = remediated, 1 = not.

if (-not (Get-Variable KBs -ErrorAction SilentlyContinue) -or -not $KBs) { Write-Output "KBs parameter is required"; exit 2 }
if (-not (Get-Variable Any -ErrorAction SilentlyContinue)) { $Any = 'false' }
$want = @($KBs -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { 'KB' + ($_ -replace '^(?i)KB', '') })

# Get-HotFix plus Windows Update history (some .NET updates only show up in the latter)
$have = @(Get-HotFix | ForEach-Object { $_.HotFixID.ToUpper() })
try {
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $n = $s.GetTotalHistoryCount()
    if ($n -gt 0) {
        $s.QueryHistory(0, $n) | Where-Object { $_.ResultCode -eq 2 } | ForEach-Object {
            if ($_.Title -match '\b(KB\d+)\b') { $have += $Matches[1].ToUpper() }
        }
    }
} catch { Write-Output "(Windows Update history unavailable: $($_.Exception.Message))" }

$present = @($want | Where-Object { $have -contains $_ })
foreach ($k in $want) { Write-Output ("{0}  {1}" -f $(if ($have -contains $k) { 'INSTALLED' } else { 'MISSING  ' }), $k) }

$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
Write-Output "Last boot: $boot   Reboot pending: $pending"

$ok = if ($Any -eq 'true') { $present.Count -ge 1 } else { $present.Count -eq $want.Count }
if ($ok -and -not $pending) { Write-Output "RESULT: REMEDIATED"; exit 0 }
Write-Output "RESULT: NOT REMEDIATED"
exit 1
