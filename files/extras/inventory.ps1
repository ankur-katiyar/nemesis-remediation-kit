# Read-only. Reports what you need to pick the right patch from the Microsoft
# Security Update Guide: Windows version/build, .NET Framework version,
# recent hotfixes, last boot and whether a reboot is pending.

$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$rel = [int]$ndp.Release
$net = switch ($rel) {
    { $_ -ge 533320 } { '4.8.1'; break }
    { $_ -ge 528040 } { '4.8'; break }
    { $_ -ge 461808 } { '4.7.2'; break }
    { $_ -ge 461308 } { '4.7.1'; break }
    { $_ -ge 460798 } { '4.7'; break }
    { $_ -ge 394802 } { '4.6.2'; break }
    default { if ($rel) { "older than 4.6.2 ($rel)" } else { 'not installed' } }
}
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')

Write-Output "Computer      : $env:COMPUTERNAME"
Write-Output "OS            : $($os.Caption)"
Write-Output "Version/Build : $($cv.DisplayVersion) $($os.Version).$($cv.UBR)"
Write-Output ".NET Framework: $net (Release $rel, $($ndp.Version))"
$core = Get-ChildItem "$env:ProgramFiles\dotnet\shared\Microsoft.NETCore.App" -ErrorAction SilentlyContinue | ForEach-Object Name
if ($core) { Write-Output ".NET runtimes : $($core -join ', ')" }
$iis = Get-Service W3SVC -ErrorAction SilentlyContinue
Write-Output "IIS (W3SVC)   : $(if ($iis) { $iis.Status } else { 'not installed' })"
Write-Output "Last boot     : $($os.LastBootUpTime)"
Write-Output "Reboot pending: $pending"
Write-Output ""
Write-Output "Hotfixes installed in the last 90 days:"
Get-HotFix | Where-Object { $_.InstalledOn -and $_.InstalledOn -gt (Get-Date).AddDays(-90) } |
    Sort-Object InstalledOn -Descending |
    ForEach-Object { Write-Output ("  {0,-10} {1:yyyy-MM-dd}  {2}" -f $_.HotFixID, $_.InstalledOn, $_.Description) }
