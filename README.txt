NemesIIS (CVE-2026-142748) remediation kit
==========================================

WHAT IT DOES
  1. Records the machine's details (OS, .NET Framework, IIS, last boot).
  2. Installs all pending Windows Security and Critical updates
     (or only the KBs listed in files\KBs.txt, if you add any).
  3. ASKS you before rebooting. Nothing reboots unless you type Y.
  4. After the reboot, when you log back in, it verifies by itself:
     reboot really happened, nothing still pending, KBs present.
  5. Writes a report to attach to the ticket:
        Reports\NemesIIS-Report_<instance>_<date>.html  (and .txt)
     A copy also goes on your Desktop, and it opens automatically at the end.

HOW TO USE
  1. Remote Desktop into your EC2 instance as an administrator.
  2. Copy this whole folder onto the instance (e.g. to the Desktop).
     If you copied the .zip, right-click it > Properties > tick "Unblock" > OK, then extract.
  3. Double-click  Patch-NemesIIS.cmd  and click Yes on the admin prompt.
  4. Wait for the install (10-40 min). Answer Y when you're ready to reboot.
  5. Reconnect after 3-10 minutes and log in with the SAME user.
     The verification window opens by itself and shows the final status.
  6. Attach the HTML report to your ticket / change record.

IF SOMETHING GOES WRONG
  * Said N to the reboot?  Double-click Patch-NemesIIS.cmd again later; it goes
    straight to the reboot question.
  * Verification didn't open after logging back in?  Double-click Patch-NemesIIS.cmd.
  * STATUS "NEEDS ATTENTION - updates still pending"?  Some updates only appear after
    a first reboot. Double-click again to run another round.
  * STATUS "FAILED"?  Usually the machine can't reach Windows Update. The report and
    the log in C:\ProgramData\NemesIIS-Remediation\ show the error.
  * Windows says "Windows protected your PC"?  Click "More info" > "Run anyway"
    (this happens because the file came from another computer).
