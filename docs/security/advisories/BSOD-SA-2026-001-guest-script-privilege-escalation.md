# Security advisory: guest scripts could be run as SYSTEM by a local Windows user

**Advisory:** BSOD-SA-2026-001
**Published:** December 23, 2026
**Affected:** `cnv-qga-fleet-collect.sh` and `cnv-windows-exporter-fleet-install.sh`
in all versions before `v0.31.0`.
**Fixed in:** `v0.31.0`
**Impact:** A standard user on a Windows VM could gain SYSTEM rights on that VM.
**Needed to exploit:** An account on the VM that can create files there, and an
administrator running one of these tools against that VM.

We are not aware of this having been exploited.

## What was wrong

The tools ran PowerShell scripts as SYSTEM from folders such as `C:\DebugInfo`
and `C:\Temp`. By default, standard Windows users can create folders and files
there. Before running, the collector reset the folder's permissions, but it
kept any permission a user had added for their own account, and its check
looked only for a few group names. The tool then reported success and ran its
script as SYSTEM from a file that user could still change.

We confirmed this on Windows Server 2022 with `cnv-qga-fleet-collect.sh --stage`.

The issue is limited to the Windows VM. We found no path from it to the
OpenShift cluster.

## What to do

1. Update to `v0.31.0`. Stop using older copies of both scripts.
2. If you placed the collector in `C:\DebugInfo` yourself, delete it. Use
   `C:\Program Files\bsod-detection\` instead, as described under
   "Manual collection" in `docs/admin-runbook.md`.
3. If you installed the metrics exporter with an older version, run the new
   installer again. It replaces the scripts its scheduled task runs.
4. On VMs where standard users can sign in, check `C:\DebugInfo`, `C:\Temp` and
   `C:\ProgramData\windows_exporter` for files you do not recognize. If you find
   any, treat the VM as possibly compromised.

If you cannot update yet, do not run either script against VMs where standard
users can sign in.

## Behavior changes in the fixed version

- The collector is uploaded for each run, to a new folder that only SYSTEM and
  Administrators can use, and is checked before it runs. The folder is deleted
  afterwards unless it holds data you still need.
- If your guest agent blocks uploads or commands, the tool respects that and
  prints the manual steps.

This framework and its images are not officially supported by Red Hat.
