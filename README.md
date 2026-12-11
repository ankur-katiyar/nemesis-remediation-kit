# NemesIIS remediation kit (CVE-2026-142748)

A double-click kit that patches a Windows machine for **CVE-2026-142748 ("NemesIIS")**, a critical
remote code execution flaw in ASP.NET on .NET Framework, reachable through IIS. It also produces a report
you can attach to a ticket or change record.

Reference: [Microsoft Security Update Guide – CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)

## What it does

1. Records the machine's details: OS and build, .NET Framework version, IIS status, last boot.
2. Installs all pending Windows **Security and Critical** updates through Windows Update or your WSUS server.
   If you list KB numbers in `files/KBs.txt`, it installs only those.
3. **Asks before rebooting.** Nothing restarts unless you type `Y`.
4. After the reboot, when you log back in as the same user, it finishes by itself:
   it confirms the reboot happened, checks that no reboot is still pending, re-checks for remaining
   updates, and confirms any listed KBs are present.
5. Writes a report (`.html` + `.txt`) to `Reports` and to your Desktop. On EC2 it also records the
   instance ID, Name tag, region and account, read from that instance's own metadata.

## Quick start: one command

Open a **Command Prompt** on the machine (no admin needed to start) and paste:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol='Tls12'; $u='https://raw.githubusercontent.com/ankur-katiyar/nemesis-remediation-kit/b8f93c49649c00bc23280fe70f2ddc0ad7e7112f/release/NemesIIS-Remediation-Kit.zip'; $h='DCF8A2D77E0E286748146E28F58F11482AB6E3D84F366BA04732BFE3AC17209F'; $d=Join-Path ([Environment]::GetFolderPath('Desktop')) 'NemesIIS-Kit'; $z=Join-Path $env:TEMP 'NemesIIS-Remediation-Kit.zip'; Write-Host 'Downloading kit...'; Invoke-WebRequest -UseBasicParsing -Uri $u -OutFile $z; if ((Get-FileHash $z -Algorithm SHA256).Hash -ne $h) { throw 'Checksum mismatch - not running the download.' }; if (Test-Path $d) { Remove-Item $d -Recurse -Force }; Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($z, $d); Get-ChildItem $d -Recurse | Unblock-File; Write-Host ('Kit saved to ' + $d); Start-Process -FilePath (Join-Path $d 'NemesIIS-Remediation-Kit\Patch-NemesIIS.cmd') -Verb RunAs"
```

The command downloads the v1.1 kit pinned to a fixed commit, **checks its SHA-256 checksum**, extracts it to
`Desktop\NemesIIS-Kit` and starts it. Click **Yes** on the administrator prompt.

## Manual use

Download [`release/NemesIIS-Remediation-Kit.zip`](release/NemesIIS-Remediation-Kit.zip), extract it, and double-click
`Patch-NemesIIS.cmd`.

## Requirements

- Windows Server 2012 R2 or later, or Windows 10/11, with Windows PowerShell 5.1.
- A local administrator account.
- Access to Windows Update or WSUS.

## Notes

- **Logs and state** are kept in `C:\ProgramData\NemesIIS-Remediation`.
- **Resuming after reboot:** a one-time logon task (`NemesIIS-Remediation-Resume`) runs verification after the reboot and then removes itself.
- **"Updates still pending":** some updates only show up after a first reboot. Run the kit again for another round.
- `files/extras/` holds standalone scripts: inventory, install, verify, and offline `.msu` install.

SHA-256 of `release/NemesIIS-Remediation-Kit.zip` (v1.1): `DCF8A2D77E0E286748146E28F58F11482AB6E3D84F366BA04732BFE3AC17209F`

Provided as-is, without warranty. Test on a non-critical machine first.
