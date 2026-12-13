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
5. Shows live progress (percentage while downloading and installing each update).
6. Saves the full remediation report (`.html` + `.txt`) on your **Desktop**: before/after state, every update, reboot proof, verification and the complete log. A copy also goes to `Reports`. On EC2 it also records the
   instance ID, Name tag, region and account, read from that instance's own metadata.

## Quick start: one command

Open a **Command Prompt** on the machine (no admin needed to start) and paste:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol='Tls12'; $u='https://raw.githubusercontent.com/ankur-katiyar/nemesis-remediation-kit/7520d790ae0b58a446c8beae9045b856dc7c35e2/release/NemesIIS-Remediation-Kit.zip'; $h='8D942418FFE292AF0ABBABDDDC1BF4FCC52715B5FA9F7DE980724D30792654D6'; $d=Join-Path ([Environment]::GetFolderPath('Desktop')) 'NemesIIS-Kit'; $z=Join-Path $env:TEMP 'NemesIIS-Remediation-Kit.zip'; Write-Host 'Downloading kit...'; Invoke-WebRequest -UseBasicParsing -Uri $u -OutFile $z; if ((Get-FileHash $z -Algorithm SHA256).Hash -ne $h) { throw 'Checksum mismatch - not running the download.' }; if (Test-Path $d) { Remove-Item $d -Recurse -Force }; Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($z, $d); Get-ChildItem $d -Recurse | Unblock-File; Write-Host ('Kit saved to ' + $d); Start-Process -FilePath (Join-Path $d 'NemesIIS-Remediation-Kit\Patch-NemesIIS.cmd') -Verb RunAs"
```

The command downloads the v1.3 kit pinned to a fixed commit, **checks its SHA-256 checksum**, extracts it to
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
- **Failed or extra updates:** some updates fail until Windows has rebooted, and some only appear after a reboot. After the reboot, the kit lists what is still pending and offers to install it (up to 4 rounds). Each failure is recorded with its error code.
- **Windows Recovery Environment (WinRE) updates** often fail because of a too-small recovery partition. That doesn't block a COMPLETE status, because it's unrelated to NemesIIS. The report still notes it.
- `files/extras/` holds standalone scripts: inventory, install, verify, and offline `.msu` install.

SHA-256 of `release/NemesIIS-Remediation-Kit.zip` (v1.3): `8D942418FFE292AF0ABBABDDDC1BF4FCC52715B5FA9F7DE980724D30792654D6`

Provided as-is, without warranty. Test on a non-critical machine first.
