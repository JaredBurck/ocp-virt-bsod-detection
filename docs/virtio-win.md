# virtio-win drivers

Windows needs the virtio drivers for its disks and network cards on OpenShift Virtualization. Old versions have
known problems that crash Windows ([KCS-7141291](https://access.redhat.com/solutions/7141291)).

**In short:** have virtio-win 1.9.57 or later in Windows, on every OCP release. An OpenShift update does not
change the driver inside Windows.

## Which version

Each OCP release brings its own virtio-win image. The checks judge the driver by the release, because older
releases had nothing newer. The exact limits are in
[`shared/virtio-win-thresholds.json`](../shared/virtio-win-thresholds.json).

| OCP | RHEL | virtio-win in its images | What older images lack |
|-----|------|--------------------------|------------------------|
| 5.0 | 9 or 10 | **1.9.61** or later | Nothing |
| 4.22 | 10.1 | **1.9.57** or later (first images: 1.9.53) | Nothing |
| 4.19 to 4.21 | 9.6 | **1.9.57** or later | Nothing |
| 4.16 to 4.18 | 9.4 | Before August 2026: **1.9.46** to 1.9.50. Later: 1.9.57 or later | Multiqueue fix (1.9.53), VGA dump fix (1.9.57) |
| 4.13 to 4.15 | 9.2 | Before August 2026: **1.9.34**. Later: 1.9.57 or later | All important fixes |
| 4.12 | 8.6 | **1.9.24** | All important fixes |

The versions come from Red Hat's container catalog, checked on 2026-12-25. For a release that is not in the
table, the checks use the limits of the closest older one, and the reports say so.

Community (Fedora) drivers have versions such as 0.1.285. They cannot be compared with Red Hat's 1.9.x, so the
checks report them as "not from Red Hat".

## Install a newer driver

This works on all OCP 4.x releases ([KCS-7142138](https://access.redhat.com/solutions/7142138)):

1. Download the virtio-win ISO from [Red Hat](https://access.redhat.com/downloads/content/virtio-win). Take the
   highest version. The page lists only recent versions and not 1.9.57, but every later one has the fixes too.
2. Compare the SHA-256 checksum.
3. In the web console, open the VM and go to **Configuration > Storage > Add > CD-ROM**. Under **Select ISO**,
   choose to upload a new ISO file. Other VMs can use the same disk later.
4. Restart the VM.
5. In Windows, run `virtio-win-gt-x64.msi` from the CD-ROM. It contains only the drivers. To also install the
   [guest agent](guest-collection.md#install-the-guest-agent), run `virtio-win-guest-tools.exe` instead.
6. Restart Windows. **Until then, Windows still runs the old disk driver**, although Device Manager shows the
   new version.
7. Collect the guest files and run the audit again. Gate 15 passes with 1.9.57 or later on every OCP release.

Until you can update, raise `IoTimeoutValue` ([Fix Windows settings](guest-collection.md#fix-windows-settings))
and do not use the VirtIO VGA adapter. You cannot turn off multiqueue in the settings of the VM.

## Moving a boot disk to VirtIO

**Do not just change the bus from SATA or SCSI to VirtIO.** Windows then stops with INACCESSIBLE_BOOT_DEVICE
(0x7B).

**Why:** at boot, Windows loads only the disk drivers of hardware that it has seen before. If the driver was
installed while the VM booted from SATA or SCSI, Windows has never seen a VirtIO disk. After the switch it needs
the driver to read the boot disk, but does not load it. Both methods below show Windows a VirtIO disk first.

First install the driver as described above. Then use one method. Do not mix their steps:

| Method | When |
|--------|------|
| [A: Safe Boot](#method-a-safe-boot) | Try this first. It is faster and needs no extra disk |
| [B: Second disk](#method-b-second-disk) | If A does not work, or for a VM that was already switched and does not boot |

These methods are not for a change of the machine type from `i440fx` to `q35`. For that, see
[KCS-7060331](https://access.redhat.com/solutions/7060331), and do not use its recovery steps (`drvload`, `dism`,
`bcdboot`) for a change of the disk bus.

### Method A: Safe Boot

From [KCS-7025407](https://access.redhat.com/solutions/7025407), Resolution 1:

1. If the disk was already switched, set it back to the bus with which Windows was installed.
2. Start the VM and log in as Administrator.
3. Open PowerShell as Administrator and turn on Safe Boot:

   ```text
   bcdedit /set "{current}" safeboot minimal
   ```

4. Stop the VM.
5. Change the bus of the boot disk to VirtIO (see [the command](#change-the-bus-of-the-boot-disk)).
6. Start the VM and log in.
7. Open PowerShell as Administrator and turn off Safe Boot:

   ```text
   bcdedit /deletevalue "{current}" safeboot
   ```

8. Stop and start the VM.

### Method B: Second disk

From [KCS-7025407](https://access.redhat.com/solutions/7025407), Resolution 2, and
[KCS-7144828](https://access.redhat.com/solutions/7144828):

1. Stop the VM. Set the boot disk back to SATA, or to SCSI if Windows last booted from that.
2. Add a small second disk (1 GB) on VirtIO.
3. Start the VM. Check in Disk Management (`diskmgmt.msc`) that Windows shows the second disk. Now Windows loads
   the driver at boot. **Do not go on if the disk is missing.**
4. Stop the VM.
5. Set the boot disk to VirtIO.
6. Start the VM.
7. If Windows boots, stop the VM, remove the second disk and start it again.

### Change the bus of the boot disk

`disks/0` is the first disk of the VM. Check first that it is the boot disk:

```bash
oc get vm <vm-name> -n <namespace> -o json \
  | jq '.spec.template.spec.domain.devices.disks | to_entries[] | {number: .key, name: .value.name, bus: .value.disk.bus, bootOrder: .value.bootOrder}'
```

For SATA use `sata`, for VirtIO `virtio`:

```bash
oc patch vm <vm-name> -n <namespace> --type=json -p='[
  { "op": "replace", "path": "/spec/template/spec/domain/devices/disks/0/disk/bus", "value": "virtio" }
]'
```

## Windows Server 2008

Windows Server 2008 cannot load the virtio drivers without Microsoft update KB4474419, and does not boot after a
migration ([KCS-7149435](https://access.redhat.com/solutions/7149435)). It also needs the old virtio-win 1.9.12
ISO.

1. Run `scripts/collect-win2k8-kb-probe.cmd` in Windows. It checks whether the update is installed.
2. On the source VM, before the migration, install KB4474419 if it is missing.
3. Add the drivers from the 1.9.12 ISO and prepare the first boot as the article describes.

Red Hat's download page did not list the 1.9.12 ISO in December 2026. If you cannot find it, ask Red Hat Support
before you migrate. Windows Server 2008 is not a
[certified guest](https://access.redhat.com/articles/4234591).
