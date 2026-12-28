# Gate reference

The audit has 27 checks, called gates. Gates 8, 12, 17, 18, 19 and 20 check the cluster, and the others check
each VM. Gates 9 and 20 do both. There is no Gate 22: it is a part of Gate 15.

How to run them, and what `[FAIL]`, `[WARN]` and `[UNKN]` mean: [Running the audit](running-the-audit.md).

| Gate | Check | Windows stop code | Source |
|------|-------|-------------------|--------|
| 1 | [Boot disk bus](#gate-1-boot-disk-bus) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407) |
| 2 | [Machine type](#gate-2-machine-type) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7060331](https://access.redhat.com/solutions/7060331), [6999469](https://access.redhat.com/solutions/6999469) |
| 3 | [Network card model](#gate-3-network-card-model) | DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) | General knowledge |
| 4 | [CPU model](#gate-4-cpu-model) | CLOCK_WATCHDOG_TIMEOUT (0x101), MACHINE_CHECK_EXCEPTION (0x9C) | General knowledge |
| 5 | [Hyper-V settings](#gate-5-hyper-v-settings) | Different timing-related crashes | General knowledge |
| 6 | [Behavior during a node drain](#gate-6-behavior-during-a-node-drain) | None: Windows may be stopped without a clean shutdown | General knowledge |
| 7 | [WSL and nested virtualization](#gate-7-wsl-and-nested-virtualization) | HYPERVISOR_ERROR (0x20001) | [7132519](https://access.redhat.com/solutions/7132519), [7129650](https://access.redhat.com/solutions/7129650) |
| 8 | [AMD microcode](#gate-8-amd-microcode) | PFN_LIST_CORRUPT (0x4E) | [7132511](https://access.redhat.com/solutions/7132511) |
| 9 | [arch-capabilities on AMD](#gate-9-arch-capabilities-on-amd) | UNSUPPORTED_PROCESSOR (0x5D) | [7125237](https://access.redhat.com/solutions/7125237) |
| 10 | [Multiqueue and the disk driver](#gate-10-multiqueue-and-the-disk-driver) | MEMORY_MANAGEMENT (0x1A) | [7136486](https://access.redhat.com/solutions/7136486) |
| 11 | [Storage latency](#gate-11-storage-latency) | MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [7132512](https://access.redhat.com/solutions/7132512) |
| 12 | [TSC frequency of the nodes](#gate-12-tsc-frequency-of-the-nodes) | CLOCK_WATCHDOG_TIMEOUT (0x101) | General knowledge |
| 13 | [Guest agent](#gate-13-guest-agent) | None | General knowledge |
| 14 | [CPU and memory size](#gate-14-cpu-and-memory-size) | INACCESSIBLE_BOOT_DEVICE (0x7B), or Windows 11 does not boot | [7150614](https://access.redhat.com/solutions/7150614), [7150086](https://access.redhat.com/solutions/7150086) |
| 15 | [Driver version](#gate-15-driver-version) | Several, depending on the driver; INACCESSIBLE_BOOT_DEVICE (0x7B) on Server 2008 | [7141291](https://access.redhat.com/solutions/7141291), [7149435](https://access.redhat.com/solutions/7149435) |
| 16 | [Leftovers from VMware](#gate-16-leftovers-from-vmware) | HYPERVISOR_ERROR (0x20001), DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) | [7132519](https://access.redhat.com/solutions/7132519), general knowledge |
| 17 | [Windows templates](#gate-17-windows-templates) | HYPERVISOR_ERROR (0x20001), INACCESSIBLE_BOOT_DEVICE (0x7B) | [7132519](https://access.redhat.com/solutions/7132519), [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407) |
| 18 | [Instance types](#gate-18-instance-types) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7150614](https://access.redhat.com/solutions/7150614) |
| 19 | [Windows preferences](#gate-19-windows-preferences) | HYPERVISOR_ERROR (0x20001), INACCESSIBLE_BOOT_DEVICE (0x7B), UNSUPPORTED_PROCESSOR (0x5D) | [7132519](https://access.redhat.com/solutions/7132519), [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407), [7125237](https://access.redhat.com/solutions/7125237) |
| 20 | [Alert coverage](#gate-20-alert-coverage) | None | General knowledge |
| 21 | [Source of the virtio drivers](#gate-21-source-of-the-virtio-drivers) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7141291](https://access.redhat.com/solutions/7141291), [7118237](https://access.redhat.com/solutions/7118237) |
| 23 | [First boot after a migration](#gate-23-first-boot-after-a-migration) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7143678](https://access.redhat.com/solutions/7143678) |
| 24 | [Kernel fix on AMD nodes](#gate-24-kernel-fix-on-amd-nodes) | SYSTEM_SERVICE_EXCEPTION (0x3B), IRQL_NOT_LESS_OR_EQUAL (0xA), BAD_POOL_HEADER (0x19), PFN_LIST_CORRUPT (0x4E) | [7147022](https://access.redhat.com/solutions/7147022) |
| 25 | [Disks on the SATA bus](#gate-25-disks-on-the-sata-bus) | KERNEL_DATA_INPAGE_ERROR (0x7A), MEMORY_MANAGEMENT (0x1A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [7144736](https://access.redhat.com/solutions/7144736) |
| 26 | [Stalled storage](#gate-26-stalled-storage) | As a result of the stall: 0x7A, 0x1A, 0x50, 0xEF | [7140879](https://access.redhat.com/solutions/7140879) |
| 27 | [Panic device](#gate-27-panic-device) | None: it can cost you the crash dump | [7149179](https://access.redhat.com/solutions/7149179) |
| 28 | [Ceph disks](#gate-28-ceph-disks) | None: slower storage and more network load | General knowledge |

**Where the settings come from:** for a running VM, the gates read what the VM really uses. A VM that uses an
instance type or a preference has only part of its settings in its own definition. While it is stopped, the
gates add the rest from the instance type and the preference.

**After you change a VM:** most settings take effect only after a full stop and start, for example with
`virtctl restart <vm-name> -n <namespace>`. A restart inside Windows or a live migration is not enough.

## Gate 1: Boot disk bus

**Why:** Windows loads a disk driver at boot only if it knew the disk controller before. If the boot disk is
switched to VirtIO without that, Windows does not boot.

- `[WARN]`: the boot disk is not on VirtIO, or the boot disk could not be identified.
- `[ OK ]`: the boot disk is on VirtIO.

**Fix:** do not just switch the bus. Follow
[Moving a boot disk to VirtIO](virtio-win.md#moving-a-boot-disk-to-virtio). If the boot disk is not known, set
`bootOrder: 1` on it.

## Gate 2: Machine type

**Why:** OpenShift Virtualization does not support `i440fx`. When you change to `q35`, Windows does not boot if
the virtio driver is missing.

- `[WARN]`: `i440fx`, or an unknown machine type.

**Fix:** install the virtio driver and write down static IP settings first, because Windows can see the network
card as new. Then change the machine type to `q35`, which has no IDE disks. If Windows does not boot after the
change, follow [KCS-7060331](https://access.redhat.com/solutions/7060331).

**Versions:** from OCP 4.18 on, the cluster does not accept `i440fx`. There the gate can only find it in
definitions from elsewhere.

## Gate 3: Network card model

**Why:** `e1000` is an emulated card. It is slower than VirtIO and uses more CPU on the node.

- `[WARN]`: a network card uses `e1000` or `e1000e`.

**Fix:** unless you want it that way, install the VirtIO network driver (NetKVM), then change the model to
`virtio`. Write down static IP settings first.

## Gate 4: CPU model

**Why:** a VM keeps the CPU of the node on which it started. If no other node offers that CPU, it cannot
live-migrate. Moving Windows between different CPUs can crash it.

- `[WARN]`: the VM cannot live-migrate from every node, only one node or none supports its CPU model, or it
  uses `host-passthrough`. Also if the node labels are missing.
- `[ OK ]`: another node can take the VM from each node, or only one node runs VMs.

**Fix:** set a CPU model that all your nodes support, then restart the VM. This lists them:

```bash
oc get nodes -l node-role.kubernetes.io/worker -o json | jq -r '
  [.items[].metadata.labels | [keys[] | select(startswith("cpu-model.node.kubevirt.io/")) | split("/")[1]]]
  | . as $all | .[0][] | select(. as $m | all($all[]; index($m)))'
```

**How it decides:** with KubeVirt's own rules, from the node labels.

| VM | It can live-migrate if |
|----|------------------------|
| `host-model` or no model | another node has the label `cpu-model-migration.node.kubevirt.io/<CPU model of its node>`, and a `cpu-feature` label for each `host-model-required-features` label of its node |
| Named CPU model | another node has the label `cpu-model.node.kubevirt.io/<model>` |

It checks every node on which the VM can start. The cluster's default CPU model (`spec.configuration.cpuModel`
of the KubeVirt object) and the VM's `nodeSelector` count. Affinity rules, taints and free memory do not.

**Limit:** no label shows whether two nodes have identical CPUs, which `host-passthrough` needs. So the gate
always warns about it, even if your nodes are the same.

## Gate 5: Hyper-V settings

**Why:** Windows needs the `hyperv` features for stable timing. Without them it can be slow or crash.

- `[WARN]`: the VM has no `hyperv` features, or one of these is missing or disabled: `relaxed`, `vapic`, `spinlocks`,
  `vpindex`, `synic`, `synictimer`.

**Fix:** copy them from a Red Hat Windows template to `spec.template.spec.domain.features`.

## Gate 6: Behavior during a node drain

**Why:** during maintenance and upgrades, nodes are drained. A VM that is stopped by force can look as if it had
crashed. A VM that cannot move blocks the drain.

- `[FAIL]`: `evictionStrategy` is `None`, on the VM or as the cluster default. The VM is shut down instead of
  live-migrated.
- `[WARN]`: the VM should live-migrate but cannot. A `[FAIL]` with `--strict`.
- `[ OK ]`: `LiveMigrate` and it can move, or `LiveMigrateIfPossible`.

**Fix:** set `evictionStrategy` to `LiveMigrate`. If the VM cannot live-migrate, solve the reason that the gate
names, or use `LiveMigrateIfPossible`: then a drain shuts the VM down cleanly.

**How it decides:** `LiveMigratable=True` on the VM is not enough, because KubeVirt does not look at the other
nodes for it. On OCP 4.20, such a VM failed to migrate with `NoSuitableNodesForHostModelMigration`. So the gate
also checks whether another node can take the VM, as in [Gate 4](#gate-4-cpu-model), from the node where it
runs now.

## Gate 7: WSL and nested virtualization

**Why:** WSL, Hyper-V or memory integrity (VBS) inside Windows can crash it together with leftover VMware
drivers or on Intel Sapphire Rapids nodes.

- `[FAIL]`: a migrated VM with signs of nested virtualization. Or signs of it on any VM, if the cluster has Sapphire
  Rapids nodes and the VM uses their CPU (`host-model`, `host-passthrough`, no CPU model or `SapphireRapids`). Then
  Windows may not boot.
- `[WARN]`: signs of it on a VM that was not migrated. A `[FAIL]` with `--strict`.
- `[UNKN]`: such a VM on a cluster with Sapphire Rapids nodes, without files from inside Windows.

Signs are an annotation of the VM and, in the files from inside Windows, the enabled features, the setting
`hypervisorlaunchtype` and the VBS status. If these files show a Windows build with the update that fixes the problem
on Sapphire Rapids, the check for these nodes passes.

**Fix:** remove a leftover VMware VMMemCtl driver. On Sapphire Rapids nodes, install current Windows updates or
use a lower CPU model ([KCS-7129650](https://access.redhat.com/solutions/7129650)). Turning on nested
virtualization on the host is not a supported fix.

## Gate 8: AMD microcode

**Why:** AMD CPUs of family 1Ah (EPYC 9005) with old microcode can corrupt memory lists in Windows.

- `[FAIL]`: the microcode is older than `0xb002151`.
- `[UNKN]`: the version is not known. If the check was turned off with `BSOD_SKIP_MICROCODE_PROBE=1`, or if the
  node labels do not show the CPU family, this never blocks. If reading it failed, it blocks with
  `--fail-on-unknown`.

**Fix:** ask your hardware vendor for a firmware or BIOS update. Red Hat updates do not contain this microcode.

Reading the version needs `oc debug node` and `cluster-admin`.

## Gate 9: arch-capabilities on AMD

**Why:** on AMD nodes, Windows Server 2025 and Windows 11 can stop at boot after the June 2025 updates.

- `[WARN]`: AMD nodes, an affected or unknown Windows version, and the VM does not turn off
  `arch-capabilities`. A `[FAIL]` with `--strict`.
- `[ OK ]`: it is turned off, the CPU model is `EPYC`, there are no AMD nodes, or it is another Windows version.

**Fix:** install Microsoft update KB5060829 or a later cumulative update. If you cannot, turn the feature off
for now, because this can slow the VM down:

```yaml
spec:
  template:
    spec:
      domain:
        cpu:
          features:
            - name: arch-capabilities
              policy: disable
```

## Gate 10: Multiqueue and the disk driver

**Why:** on very fast storage, virtio-win versions before 1.9.53 can crash Windows and corrupt data on VMs with
more than one CPU. Such VMs use one disk queue per CPU, and `blockMultiQueue: false` does not change that
(CNV-76705).

- `[WARN]`: the driver is older than 1.9.53, or a new driver waits for a restart of Windows. For `virtio-blk`, a
  `[FAIL]` with `--strict`. On `virtio-scsi` the crash is rarer, so it stays a precaution.
- `[UNKN]`: the driver version is not known.
- `[ OK ]`: 1.9.53 or later, one CPU, a machine type with only one queue, or no VirtIO disks.

**Fix:** [install virtio-win 1.9.57 or later](virtio-win.md#install-a-newer-driver), then restart Windows.

To see the number of queues of a running VM. No output means one queue per CPU, unless the machine type is
older than `pc-q35-rhel8.4.0`:

```bash
oc exec -n <namespace> <virt-launcher pod> -c compute -- virsh dumpxml 1 | grep queues=
```

## Gate 11: Storage latency

**Why:** if a single disk request takes more than 60 seconds, the virtio driver gives up and Windows can crash.
High average latency is an early sign.

- `[FAIL]`: 1 second or more on average over the last hour, for reads or writes of one disk.
- `[WARN]`: 0.5 seconds or more.
- `[UNKN]`: Prometheus could not be reached or has no data.

**Fix:** check the storage behind the disks. See [Storage](storage.md). Raising `IoTimeoutValue` in Windows only
buys time.

**Good to know:** from virtio-win 1.9.49 on, the same problem shows the stop code `0xEF` instead of `0x1A`. The
new driver does not solve it.

The gate uses the same numbers as the `BSODRisk_StorageLatency*` alerts. Without the recording rules it
calculates them itself.

## Gate 12: TSC frequency of the nodes

**Why:** Windows uses the time stamp counter (TSC) of the CPU. A live migration between nodes with different
frequencies can crash it.

- `[WARN]`: the nodes have different frequencies, or they report none and Windows VMs use Hyper-V
  reenlightenment. Those VMs cannot live-migrate.

**Fix:** limit the VMs to nodes with the same frequency, for example with a `nodeSelector`. The same CPU type is
not enough. See the node label `cpu-timer.node.kubevirt.io/tsc-frequency`. If the nodes report none, check that
their BIOS and CPU offer an invariant TSC. Otherwise set `evictionStrategy` to `LiveMigrateIfPossible`.

## Gate 13: Guest agent

**Why:** without the QEMU guest agent, snapshots of a running VM may not be consistent, OpenShift does not see
details of Windows, and guest files cannot be collected automatically.

- `[WARN]`: the VM runs, but its guest agent does not report.

**Fix:** [install the guest agent](guest-collection.md#install-the-guest-agent), or start its service in Windows.

## Gate 14: CPU and memory size

**Why:** for hotplug, OpenShift Virtualization reserves 4 times the CPUs and memory that you set. Windows can
fail to boot because of this reserved size:

- **Above 255 vCPUs**, Windows may not find its boot disk
  ([KCS-7150614](https://access.redhat.com/solutions/7150614)). By default, 64 vCPUs are enough for that.
- **From about 1 TiB memory**, Windows 11 on AMD stops during boot or installation
  ([KCS-7150086](https://access.redhat.com/solutions/7150086)). By default, 256 GiB are enough for that.

The gate also checks the sockets: Windows 10 and 11 use at most 2, and ignore the CPUs in other sockets.

- `[WARN]`: one of the three. The vCPU limit is a `[FAIL]` with `--strict`.
- `[ OK ]`: also for a VM above a limit whose guest agent reports, because Windows has booted with it.

**Fix:** set limits on the VM.

1. See the limits of a running VM:

   ```bash
   oc get vmi <vm-name> -n <namespace> -o json | jq '.spec.domain | {cpu, memory}'
   ```

2. Set limits under `spec.template.spec.domain`. `maxSockets` x `cores` x `threads` must be less than 255:

   ```yaml
   cpu:
     sockets: 2
     cores: 32
     threads: 1
     maxSockets: 2      # same as sockets: no CPU hotplug
   memory:
     guest: 384Gi
     maxGuest: 384Gi    # same as guest: no memory hotplug
   ```

3. Run `virtctl restart <vm-name> -n <namespace>`.

A VM that already has 255 or more vCPUs needs fewer. For Windows 11, if the installation failed before, install
it again.

**Versions:** hotplug is on by default from OCP 4.20 on. The gate reads the cluster's setting.

## Gate 15: Driver version

**Why:** old virtio drivers have known problems that crash Windows. Which version is too old depends on the OCP
release, see [virtio-win drivers](virtio-win.md#which-version).

- `[FAIL]`: the driver is too old, and the images of this OCP release had a better one.
- `[WARN]`: the driver lacks some fixes, needs a restart of Windows, is a community build, or has no readable
  version. Also if the Windows version is not certified for OpenShift Virtualization.
- `[UNKN]`: no guest files were collected, or they do not say whether a driver waits for a restart. On Windows
  Server 2008, also if the check for the update KB4474419 did not run.

**Fix:** [install virtio-win 1.9.57 or later](virtio-win.md#install-a-newer-driver), then restart Windows. An
OpenShift update does not change the driver inside Windows.

**How it decides:** it prefers the package version from the Windows registry (`virtio_version.txt`, for example
`1.9.57`). Drivers that MTV installed have no package version, only build numbers such as `100.103.104.29700`.
The gate then compares the builds of the storage drivers with those in Red Hat's virtio-win packages, and the result
says so. If it does not know the builds, it warns.

**Windows versions:** [Windows 10, 11 and Server 2016 to 2025 are
certified](https://access.redhat.com/articles/4234591). For older versions the gate warns, and no driver update
changes that.

**Windows Server 2008** needs the update KB4474419 before its migration, see
[virtio-win drivers](virtio-win.md#windows-server-2008).

## Gate 16: Leftovers from VMware

**Why:** a VMware driver that still runs in Windows can crash it.

- `[FAIL]`: a VMware driver runs in Windows. An article confirms the crash only for VMMemCtl; the others are a
  precaution.
- `[WARN]`: devices or network cards from VMware that no longer exist. They are not known to crash Windows, but
  old IP settings can conflict with the new card.
- `[UNKN]`: no guest files, or files from an old collector without `vmware_drv_list.csv`.

**Fix:** uninstall VMware Tools, then restart Windows. If the uninstaller does not work outside VMware, remove
the drivers by hand. For old devices, open Device Manager, turn on **View > Show hidden devices** and remove
them.

If the guest files are there but `PhantomDevices.csv` or `PhantomNICConfig.csv` is missing, Windows has no such
devices.

## Gate 17: Windows templates

**Why:** new VMs take over the problems of their template.

- `[WARN]`: a Windows template lacks required Hyper-V settings, or its boot disk is not on VirtIO.

**Fix:** change a copy of the template. The cluster manages the built-in templates and undoes your changes.
Existing VMs do not change.

## Gate 18: Instance types

**Why:** as in [Gate 14](#gate-14-cpu-and-memory-size), a VM that can grow above 255 vCPUs may not boot.

- `[WARN]`: an instance type can give a VM more than 255 vCPUs, hotplug included.

**Fix:** use a smaller one for Windows. Or set `maxSockets` in a copy, so that `maxSockets` x `cores` x
`threads` is less than 255. The VM's preference decides how many of the CPUs are sockets.

**Versions:** skipped on OCP older than 4.14.

## Gate 19: Windows preferences

**Why:** new VMs take over the problems of their preference.

- `[FAIL]`: a Windows preference lacks required Hyper-V settings.
- `[WARN]`: it does not use VirtIO disks, or on clusters with AMD nodes it does not turn off
  `arch-capabilities`.

**Fix:** change a copy of the preference. The cluster manages the built-in ones and undoes your changes. For new
VMs, use the preferences that end in `.virtio`, for example `windows.2k22.virtio`. Existing VMs do not change.

`cnv-mtv-plan-gate.sh` counts only the preferences that MTV can give to imported VMs.

## Gate 20: Alert coverage

**Why:** this gate does not look for crash risks. It checks whether the alerts can see your VMs.

- `[WARN]`: the alerts `BSODRisk_MemoryPressure` and `BSODRisk_EvictionBlocked` cannot tell that a VM runs
  Windows. Or the OCP release is older than 4.14 and does not give the node labels to Prometheus.

**Fix:** see [How alerts find Windows VMs](alert-response.md#how-alerts-find-windows-vms).
`--suggest-annotate` prints the command for each VM. This finding has a low weight and never changes the
risk level of a VM by itself.

## Gate 21: Source of the virtio drivers

**Why:** Windows has no VirtIO disk driver of its own. If the boot disk is on VirtIO, the driver must be
installed, or a disk with the driver must be attached.

- `[WARN]`: neither is confirmed. For a running VM this only means that nothing shows which driver it has.
- `[WARN]`: the attached virtio-win image is known to be broken for Windows Server 2025
  ([KCS-7118237](https://access.redhat.com/solutions/7118237)). Also if the Windows version is not known.
- `[ OK ]`: a driver disk is attached, the guest files show an installed driver, or the boot disk does not need
  one.

**Fix:** attach the virtio-win disk, or collect the guest files if the driver is already installed. For the
broken image, change `windows-driver-disk` to the image that the gate names.

The gate recognizes the broken image only by its digest. An image with a tag such as `:latest` never matches.

## Gate 23: First boot after a migration

**Why:** a migrated VM can already be on VirtIO with the driver disk attached, and still not boot, because
Windows has never started this way.

- `[WARN]`: a migrated VM on a VirtIO boot disk, and nothing shows that Windows has booted like this. It must be
  running now to show it; old guest files of a stopped VM do not count.

**Fix:** start the VM and check that Windows boots and the guest agent reports. If it does not boot, switch the
boot disk back to SATA, start Windows, then
[move it to VirtIO in steps](virtio-win.md#moving-a-boot-disk-to-virtio). More driver disks do not help. The
recovery steps in KCS-7060331 are for a change from `i440fx` to `q35`, not for this.

## Gate 24: Kernel fix on AMD nodes

**Why:** older host kernels have a bug on AMD nodes. With the Hyper-V setting `tlbflush`, which is normal for
Windows, the VM can crash at random.

- `[WARN]`: the VM runs on an AMD node with a kernel or OCP release before the fix.
- `[UNKN]`: no fixed version is known for this release.
- `[ OK ]`: Intel node, fixed kernel, `tlbflush` turned off, or the VM is stopped.

**Fix:** update OpenShift. Only for a VM that crashes now, set
`spec.template.spec.domain.features.hyperv.tlbflush.enabled` to `false`, and remove that after the update. Do
not do this for all VMs, because it slows them down.

**How it decides:** by the kernel of the node, then by the OCP release if no fixed kernel is known for it. For
`tlbflush`, the running VM counts, not its definition.

The stop code 0x4E can also come from old [AMD microcode](#gate-8-amd-microcode). The two causes are not
related.

## Gate 25: Disks on the SATA bus

**Why:** SATA is emulated. Under heavy load, the added delay can crash Windows. Data disks count too, for example
those that MTV copied without converting the VM.

- `[WARN]`: at least one disk is on SATA. CD-ROMs do not count.

**Fix:** [move the disks to VirtIO in steps](virtio-win.md#moving-a-boot-disk-to-virtio). A boot disk on SATA
gets this finding and the one of Gate 1.

The article is still in progress, so this is general knowledge.

## Gate 26: Stalled storage

**Why:** if a storage system stops answering, the node waits forever. A disk then shows a flat line at almost
100% busy. Windows VMs on that node can crash as a result.

- `[WARN]`: a disk of the VM's node was at least 95% busy, with less than 1% variation, for 15 minutes. The
  message names the disks.
- `[UNKN]`: Prometheus could not be reached, has no data, or the VM has no node.

**Fix:** check the storage network and the storage system, not Windows. Crashes at that time are probably a
result of the stall.

**How sure is this?** The article describes the flat line. The limits, and that the disk must also be busy, are
our own estimate and were never tested with a real stall. An idle disk has a flat line too, so without the
second condition it would be reported.

## Gate 27: Panic device

**Why:** a panic device reports a Windows crash to OpenShift, with model `hyperv` including the stop code. But
before KubeVirt 1.9.1 it also ends the VM within a second, so Windows writes no crash dump. We measured this on
OCP 4.22 (KubeVirt 1.8.4): without the device, the same crash left a full dump. From
[KubeVirt 1.9.1](https://github.com/kubevirt/kubevirt/pull/19346) on (OCP Virt 5.0.2), the VM keeps running and
Windows writes the dump. The article describes only that newer behavior.

- `[WARN]`: the VM has a panic device that costs the crash dump, from its own definition or a preference. The
  models `isa` and `pvpanic` do so in every version.
- `[UNKN]`: the KubeVirt version is not known.

**Fix:** remove `panicDevices` from `spec.template.spec.domain.devices`, or `preferredPanicDeviceModel` from the
preference. The gate never asks you to add one.

**Limit:** the gate decides by the KubeVirt version. An older version that got the fix later gets a warning that
it does not need. To check a running VM:

```bash
oc exec -n <namespace> <virt-launcher pod> -c compute -- virsh dumpxml 1 | grep on_crash
```

With `preserve-running`, Windows can write its crash dump. With `destroy`, it cannot.

## Gate 28: Ceph disks

**Why:** Windows can change a memory page while it is being written to the disk. On Ceph RBD, the checksum of
the data is then wrong, and the data is sent again. This makes the storage slower and loads the network
([KubeVirt runbook](https://kubevirt.io/monitoring/runbooks/VMStorageClassWarning.html)). The option
`krbd:rxbounce` prevents it. Storage classes for virtualization set it; the general one for Ceph RBD does not.

- `[WARN]`: a disk is a block volume on Ceph RBD without `krbd:rxbounce`. The finding names the disk, its storage
  class, and a better storage class if the cluster has one.
- `[SKIP]`: the disk has no volume yet, or the VM has not been migrated yet.
- `[UNKN]`: the list of persistent volumes could not be read. This never blocks a migration.

**Fix:** move the disk to a storage class with this option:
[Ceph disks for Windows](storage.md#ceph-disks-for-windows).

**How sure is this?** The effect on the storage is documented, but no KCS article links it directly to a crash. So
this finding does not change the risk level of the VM.
