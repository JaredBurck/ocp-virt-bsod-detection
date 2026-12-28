# Guest collection

Some risks are visible only inside Windows, for example the version of the virtio drivers. This page describes
how to collect these files, how to fix some Windows settings, and how to undo that.

## Install the guest agent

The QEMU guest agent is a Windows service. The automatic collection needs it, and so do consistent snapshots of a
running VM. This lists the running VMs whose agent does not report:

```bash
oc get vmi -A -o json | jq -r '.items[]
  | select(any(.status.conditions[]?; .type == "AgentConnected" and .status == "True") | not)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

First check in Windows whether the service **QEMU Guest Agent** is there but stopped. Then start it and set it to
**Automatic**. If it is missing, install it:

1. In the web console, open the VM, go to **Configuration > Storage** and select **Mount Windows drivers disk**. If
   the disk does not appear in Windows, restart the VM.
2. In Windows, open the CD drive `virtio-win` and run one of these installers:

   | Installer | Installs |
   |-----------|----------|
   | `guest-agent\qemu-ga-x86_64.msi` | Only the guest agent |
   | `virtio-win-guest-tools.exe` | The guest agent and the virtio drivers. Restart Windows afterwards |

   `virtio-win-gt-x64.msi` contains only the drivers, not the agent (checked with virtio-win 1.9.62).
3. Check that the service runs. In PowerShell:

   ```powershell
   Get-Service QEMU-GA
   ```

4. Run the `oc` command above again. The VM is no longer in the list.

Red Hat's documentation:
[Install the QEMU guest agent on a Windows VM](https://docs.redhat.com/en/documentation/red_hat_openshift_virtualization/latest/administer-virt_installing_qemu_guest_agent_on_windows_vm).

If you cannot install it, use the [manual collection](#manual-collection).

## Collect automatically

`cnv-qga-fleet-collect.sh` uses the [QEMU guest agent](#install-the-guest-agent). You need no Remote Desktop.

```bash
# One VM
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --vm <vm-name>

# All Windows VMs of a namespace
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows
```

The files go to `./bsod-qga-collect`, where the audit finds them. Run the audit again afterwards.

After a migration with MTV, wait about 10 minutes first. MTV restarts Windows several times, and a restart
interrupts the collection. It is done when the service `firstboot` no longer exists in Windows.

| Option | Effect |
|--------|--------|
| `--output <path>` | Another folder. Then also set `BSOD_GUEST_EVIDENCE_DIR` for the audit |
| `--timeout <seconds>` | Time limit for each command in Windows (300) |
| `--dry-run` | Shows what it would do |
| `--start-halted --confirm-start-halted` | Starts stopped VMs for the collection and stops them again |
| `--include-sensitive-data`, `--max-dump-mb <MB>` | Also the memory dump, see [Memory dumps](after-a-crash.md#memory-dumps) |
| `--remediate`, `--confirm-remediate`, `--export <format>` | See [Fix Windows settings](#fix-windows-settings) |

### What it does in Windows

The guest agent runs commands as **LocalSystem**, so the script runs only a file that it can prove to be its
own. The commands that the guest agent allows decide how:

| Guest agent allows | What happens |
|---|---|
| Uploads, reads and commands | The script uploads a fresh copy, checks it and runs it. This is the default. `--stage` is still accepted and does nothing extra |
| Reads and commands, but no uploads | It uses the copy that you placed in `C:\Program Files\bsod-detection\`, if its SHA-256 checksum matches this release |
| No commands or no reads | It runs nothing, reports the VM as "blocked by guest-agent policy" and prints the manual steps |

Many sites block file transfers of the guest agent, for good reasons. The script never works around that. The
manual way is just as good.

Every copy goes through the same checks:

1. The script creates a new folder, `C:\Program Files\bsod-run-<random>`, that only `SYSTEM` and
   `Administrators` can use. Standard users cannot create folders there, so nobody can prepare it in advance.
2. It reads the owner and the permissions back. If any other account has access, it stops for this VM. It
   compares account IDs, so the language of Windows does not matter.
3. Every file must match the SHA-256 checksum of your local copy. No file may be missing or added.
4. It runs the collector, copies the results and deletes the folder.

It keeps the folder and prints its path if it contains something that you may need: backups of changed settings,
a memory dump that was not copied, or a run that took too long. Delete it when you are done.

Releases before v0.31.0 ran these files from folders that standard users can write to, see
[BSOD-SA-2026-001](security/advisories/BSOD-SA-2026-001-guest-script-privilege-escalation.md).

## Manual collection

Use this if the guest agent blocks uploads or commands.

1. With your own tools (SCCM, Group Policy, Ansible), copy these files to
   `C:\Program Files\bsod-detection\`. Keep the folder `lib`:

   ```text
   collect-windows-guest-info.ps1
   virtio-win-thresholds.json              (from shared/)
   lib\Get-StreamDriverVerdict.ps1
   lib\Export-RemediationArtifact.ps1
   ```

2. If the guest agent allows commands, run `cnv-qga-fleet-collect.sh` as usual. It finds this copy, and you are
   done.
3. Otherwise run the collector in Windows, in PowerShell as Administrator. Set your OpenShift version, for
   example `4.20`. Without it, the script cannot tell which driver version is too old:

   ```powershell
   cd 'C:\Program Files\bsod-detection'
   Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope Process -Force
   .\collect-windows-guest-info.ps1 -OutDir 'C:\Program Files\bsod-detection\out' -OCPVersion <x.y>
   ```

4. Copy the contents of `out` to `bsod-qga-collect/pre-flight/vms/<namespace>/<vm-name>/guest/` on your
   workstation, then run the audit.

> **Do not run the collector from `C:\DebugInfo`.** Standard users can create and fill that folder. Delete any
> copy there.

| Parameter | Effect |
|-----------|--------|
| `-OCPVersion <x.y>` | Your OpenShift version |
| `-OutDir <path>` | Folder for the results (`C:\DebugInfo`) |
| `-VirtioDrive <letter>` | Drive with the virtio-win CD-ROM, if the script does not find it itself. It contains Red Hat's `CollectSystemInfo.ps1` |
| `-IncludeSensitiveData` | Also the memory dump. Off by default |
| `-Remediate`, `-Export <format>` | See [Fix Windows settings](#fix-windows-settings) |

## What is collected

1. Version of the virtio drivers, compared with the limits for your OCP release, and whether a driver waits for
   a restart
2. WSL, Hyper-V and the Virtual Machine Platform
3. Display adapter ([KCS-7141988](https://access.redhat.com/solutions/7141988))
4. Leftovers from VMware: running drivers, old devices and old network cards
5. `IoTimeoutValue` of the disk drivers `viostor` and `vioscsi`
6. Disk speed, from the Windows performance counters
7. MTV's log of the first boot, for driver errors
8. Settings for crash dumps, and the size of the pagefile
9. Windows version and installed updates
10. State of the guest agent service
11. Red Hat's `CollectSystemInfo.ps1`, if the virtio-win CD-ROM is attached

Exit codes of `collect-windows-guest-info.ps1`:

| Code | Meaning |
|------|---------|
| 0 | No findings |
| 10 | Findings, nothing was changed |
| 11 | Some findings were fixed, others remain |
| 12 | At least one fix failed |

Windows Server 2008 cannot run this script. Use `collect-win2k8-kb-probe.cmd` there, see
[virtio-win drivers](virtio-win.md#windows-server-2008).

## Fix Windows settings

The collector can fix four settings. **Take a snapshot or clone of the VMs first.**

| Setting | Before | After | Active | Risk |
|---------|--------|-------|--------|------|
| `IoTimeoutValue` of `viostor` and `vioscsi` | 60 seconds | 300 seconds | After a restart of Windows | Low. Windows waits longer for slow storage |
| `CrashDumpEnabled` | 0 (off) | 7 (automatic) | After a restart of Windows | Low |
| Guest agent service | Manual or stopped | Automatic and running | At once | Low |
| Old VMware devices | There | Removed | At once | **Medium. Cannot be undone** |

```bash
# All Windows VMs of a namespace. Both options are needed
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows --remediate --confirm-remediate
```

```powershell
# One VM, inside Windows as Administrator
.\collect-windows-guest-info.ps1 -Remediate
```

If the script prints `*** REBOOT REQUIRED ***`, restart Windows in your next maintenance window. Until then the
risk remains, although the script says `REMEDIATED`. A live migration is not enough. Afterwards, collect again
to confirm the result.

If the guest agent service stops again and again, find the reason before you run this again.

`remediation.log` in the output folder lists every change with the value before and after it.

### Let another team make the changes

If your rules do not allow a diagnostic tool to change Windows, write the changes to a file instead:

```bash
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows --remediate --export both
```

```powershell
.\collect-windows-guest-info.ps1 -Remediate -Export reg      # remediation-export.reg
.\collect-windows-guest-info.ps1 -Remediate -Export ansible  # remediation-playbook.yml
.\collect-windows-guest-info.ps1 -Remediate -Export both     # both files
```

This changes nothing in Windows, so it does not need `--confirm-remediate`. The files are next to the other
results: `<output>/pre-flight/vms/<namespace>/<vm>/guest/`, or the folder of `-OutDir`.

| Setting | `.reg` file | Ansible playbook |
|---------|-------------|------------------|
| `IoTimeoutValue` | Yes | Yes, `ansible.windows.win_regedit` |
| `CrashDumpEnabled` | Yes | Yes, `ansible.windows.win_regedit` |
| Guest agent service | Only as a comment with the commands | Yes, `ansible.windows.win_service` |
| Old VMware devices | Only as a comment, because it cannot be undone | Only as a comment with a `pnputil` example |

Review the files before you use them. They show the state of Windows when they were written, so create them again
if something has changed since.

### Undo the changes

The backups are in `<OutDir>\remediation-backup-<time>\`. After an automatic run, `<OutDir>` is the folder
`C:\Program Files\bsod-run-<id>\out` that the script printed. After a manual run, it is the folder of `-OutDir`.

1. **`IoTimeoutValue`:**

   ```cmd
   reg import "<OutDir>\remediation-backup-20260612-103000\viostor-params.reg"
   ```

   If there is no `viostor-params.reg`, the registry key did not exist before. The log then shows
   `before=absent(no-parameters-key)`. Delete the key:

   ```cmd
   reg delete "HKLM\SYSTEM\CurrentControlSet\Services\viostor\Parameters" /f
   ```

   Windows then uses 60 seconds again, which the audit reports as a risk
   ([KCS-7132512](https://access.redhat.com/solutions/7132512)). For `vioscsi`, do the same with its name.

2. **`CrashDumpEnabled`:**

   ```cmd
   reg import "<OutDir>\remediation-backup-20260612-103000\CrashControl.reg"
   ```

3. **Guest agent service:**

   ```powershell
   Stop-Service QEMU-GA; Set-Service QEMU-GA -StartupType Manual
   ```

4. **Old VMware devices:** cannot be restored completely. If you need one, install its driver again with Device
   Manager or `pnputil /add-driver`. The backup folder has a list of the devices.
