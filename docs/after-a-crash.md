# After a crash

What to do when a Windows VM shows a blue screen, or restarted without a reason.

## 1. Save the evidence

Do this before you restart or change anything. KubeVirt deletes the log of a VM's pod together with the pod.

```bash
# Log of the VM
oc logs -n <namespace> <virt-launcher pod> -c compute > compute.log
grep -i "GUEST_PANICKED\|GUEST_CRASHLOADED" compute.log

# Events. With a panic device, "GuestPanicked" shows the stop code
oc get events -n <namespace> --sort-by=.lastTimestamp > events.txt

# Settings of the VM
oc get vm,vmi <vm-name> -n <namespace> -o yaml > vm.yaml

# All checks, with full messages
./scripts/cnv-win-bsod-audit.sh --verbose <namespace> <vm-name> > audit.txt
./scripts/cnv-win-bsod-audit.sh --json <namespace> <vm-name> > audit.json
```

When Windows runs again, collect the files from inside:

```bash
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --vm <vm-name>
```

This does not include the memory dump. Support usually needs it, see [Memory dumps](#memory-dumps). If Windows
does not start or the guest agent is blocked, see
[Manual collection](guest-collection.md#manual-collection).

## 2. Look for the cause

If you know the stop code, run only the checks that belong to it:

```bash
./scripts/cnv-win-bsod-audit.sh --stop-code 0x7B <namespace> <vm-name>
```

| Stop code | Common cause | Gates |
|-----------|--------------|-------|
| INACCESSIBLE_BOOT_DEVICE (0x7B) | Boot disk switched to VirtIO without a loaded driver, or a VM that is too large | [1](gate-reference.md#gate-1-boot-disk-bus), [2](gate-reference.md#gate-2-machine-type), [14](gate-reference.md#gate-14-cpu-and-memory-size), [21](gate-reference.md#gate-21-source-of-the-virtio-drivers), [23](gate-reference.md#gate-23-first-boot-after-a-migration) |
| MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | Slow or stalled storage; for 0x1A also an old disk driver | [10](gate-reference.md#gate-10-multiqueue-and-the-disk-driver), [11](gate-reference.md#gate-11-storage-latency), [25](gate-reference.md#gate-25-disks-on-the-sata-bus), [26](gate-reference.md#gate-26-stalled-storage) |
| CLOCK_WATCHDOG_TIMEOUT (0x101), MACHINE_CHECK_EXCEPTION (0x9C) | Live migration between different CPUs, or an overloaded node | [4](gate-reference.md#gate-4-cpu-model), [12](gate-reference.md#gate-12-tsc-frequency-of-the-nodes) |
| HYPERVISOR_ERROR (0x20001) | Leftover VMware driver, or nested virtualization | [7](gate-reference.md#gate-7-wsl-and-nested-virtualization), [16](gate-reference.md#gate-16-leftovers-from-vmware) |
| DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) | Network card model e1000 or e1000e, or leftovers from VMware | [3](gate-reference.md#gate-3-network-card-model), [16](gate-reference.md#gate-16-leftovers-from-vmware) |
| UNSUPPORTED_PROCESSOR (0x5D) | `arch-capabilities` on AMD nodes | [9](gate-reference.md#gate-9-arch-capabilities-on-amd) |
| PFN_LIST_CORRUPT (0x4E) | AMD microcode, or a kernel bug on AMD nodes | [8](gate-reference.md#gate-8-amd-microcode), [24](gate-reference.md#gate-24-kernel-fix-on-amd-nodes) |
| SYSTEM_SERVICE_EXCEPTION (0x3B), 0xA, 0x19 | Kernel bug on AMD nodes | [24](gate-reference.md#gate-24-kernel-fix-on-amd-nodes) |

The [master list of known Windows crashes](https://access.redhat.com/articles/7141237) has more.

## 3. Contact support

Always open **both** a Red Hat case and a Microsoft case, and name each case number in the other one. What
changed last decides whom to contact first ([KCS-7129390](https://access.redhat.com/solutions/7129390)):

| Last change | Contact first |
|-------------|---------------|
| Migration from VMware | Red Hat |
| New virtio-win driver | Red Hat |
| Upgrade of OpenShift or OpenShift Virtualization | Red Hat |
| Windows update | Microsoft |
| Change of the Windows configuration | Microsoft |
| None, a single crash | Microsoft |
| Not known | Both at the same time |

Attach to the case:

1. The files from step 1.
2. From the guest files at least `virtio_version.txt`, `vmware_drv_list.csv` and `PhantomDevices.csv`.
   [KCS-7128506](https://access.redhat.com/solutions/7128506) lists what support needs from Windows.
3. The release of this framework that you used (the Git tag).
4. The memory dump, if support asks for it.

## Collect everything with must-gather

Our must-gather image collects the data of all Windows VMs, runs the checks and writes a report. It needs
`cluster-admin`:

```bash
oc adm must-gather --image=quay.io/jburck/bsod-must-gather:v0.40.0
```

- Read `bsod/report/bsod-risk-report.txt` in the result first. **If there is a file `BSOD-ANALYSIS-FAILED.txt`, the
  report is not valid.** This does not mean that there are no risks: send the archive to support.
- For general data about nodes, storage and network, add the image for the Technical Supportability Review to the
  same command: `--image=quay.io/pg.next/pg-must-gather`. Each image gets its own subfolder.
- With the Support Log Gather operator, each image needs its own run and gives its own archive. Attach all of them.
- Up to v0.38.0, our image was called `pg-must-gather-bsod`. It gets no new versions, and its tags stay available
  until 2027-06-30.
- The image collects only what the must-gather images of OpenShift Virtualization and MTV do not contain. For a
  support case, collect those too.
- Memory dumps are not included.
- The image is not a supported Red Hat product, and it does not replace the must-gather that support asks for.

## Memory dumps

A memory dump shows best why Windows crashed. It also contains whatever was in memory, such as passwords and
business data. So the scripts leave it out unless you ask for it:

```bash
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --vm <vm-name> --include-sensitive-data
```

```powershell
# Or inside Windows, as Administrator
.\collect-windows-guest-info.ps1 -VirtioDrive D -IncludeSensitiveData
```

This adds `MEMORY.DMP`, the small dumps in `%SystemRoot%\Minidump\`, registry exports and driver lists, all in
one file `SystemInfo_<time>.zip`.

- **Up to 200 MB,** the script copies it to
  `<output>/pre-flight/vms/<namespace>/<vm>/guest/SystemInfo.zip`. Change the limit with `--max-dump-mb`. The
  guest agent copies slowly and in memory, so do not use it for dumps of several GB.
- **Larger files** stay in Windows, and the script prints where. Copy them over Remote Desktop or a network
  share. `oc cp` cannot reach them, because they are on the disk of Windows.

### Protect the data

1. Treat all collected files as confidential.
2. Encrypt them before you send them, for example with `7z` and AES-256.
3. Attach them only to your Red Hat and Microsoft cases.
4. When the cases are closed, delete the copies on your workstation and in Windows: `SystemInfo_*.zip`,
   folders `C:\Program Files\bsod-run-*` and the contents of `C:\DebugInfo\`.
5. Do not commit them to Git.

## Be ready for the next crash

- Check that Windows writes a crash dump: `BSODRisk_CrashDumpDisabled`, or
  [guest collection](guest-collection.md).
- Check that a panic device does not prevent it: [Gate 27](gate-reference.md#gate-27-panic-device).
- With virtio-win older than 1.9.57 and the VirtIO VGA adapter, Windows may not be able to write the dump
  ([KCS-7141988](https://access.redhat.com/solutions/7141988)). `virtio` is not the default video device.
