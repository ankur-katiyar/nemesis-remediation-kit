# Installs one offline update package (.msu or .cab), e.g. downloaded from the
# Microsoft Update Catalog link in the Security Update Guide.
#   Url   http(s) URL of the package (the instance must be able to reach it; an
#         S3 pre-signed URL works well), OR
#   Path  a path already on the instance.
# Exits 3010 when a reboot is needed, 0 when installed / already installed, 1 on failure.

if (-not (Get-Variable Url -ErrorAction SilentlyContinue)) { $Url = '' }
if (-not (Get-Variable Path -ErrorAction SilentlyContinue)) { $Path = '' }
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($Url) {
    $name = [IO.Path]::GetFileName(([Uri]$Url).AbsolutePath)
    if (-not $name) { $name = 'update.msu' }
    $Path = Join-Path $env:TEMP $name
    Write-Output "Downloading $Url"
    (New-Object Net.WebClient).DownloadFile($Url, $Path)
}
if (-not $Path -or -not (Test-Path $Path)) { Write-Output "Give -Url or -Path"; exit 1 }

Write-Output "Installing $Path"
if ($Path -like '*.msu') {
    $p = Start-Process wusa.exe -ArgumentList "`"$Path`" /quiet /norestart" -Wait -PassThru
} else {
    $p = Start-Process dism.exe -ArgumentList "/online /add-package /packagepath:`"$Path`" /quiet /norestart" -Wait -PassThru
}
$code = $p.ExitCode
switch ($code) {
    0          { Write-Output "Installed."; exit 0 }
    3010       { Write-Output "Installed; reboot required."; exit 3010 }
    2359302    { Write-Output "Already installed."; exit 0 }      # WU_S_ALREADY_INSTALLED
    -2145124329 { Write-Output "Not applicable to this OS."; exit 1 } # WU_E_NOT_APPLICABLE
    default    { Write-Output "Installer exit code $code"; exit 1 }
}
