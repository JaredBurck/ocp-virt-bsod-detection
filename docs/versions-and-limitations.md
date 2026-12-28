# Versions and limitations

## Tested OpenShift releases

| OCP release | Tested on a live cluster |
|-------------|--------------------------|
| 5.0 | Yes, on 5.0.6 with Intel nodes: the gates that apply there, guest file collection from Windows 11 and Server 2016 to 2025, must-gather with `oc adm must-gather` and with the Support Log Gather operator, alerts, dashboards, the RHACM policy, the Tekton gate, a Windows crash with a panic device, and MTV hooks with MTV 5.0. Not tested: AMD nodes |
| 4.23 | No. The reports say so, and the checks use the driver limits of 4.22 |
| 4.22 | Yes, with Intel nodes: the gates that apply there, guest file collection from Windows 11 and Server 2016 to 2025, must-gather, alerts, the Perses dashboard, a Windows crash with and without a panic device, and MTV hooks with VMware and OpenShift sources and MTV 2.11, 2.12 (VMware only) and MTV 5.0. Not tested: AMD nodes, the Tekton gate, and a complete migration from VMware with MTV 5.0 (only its PreHook) |
| 4.21 | Yes, with Intel nodes: the gates that apply there, guest file collection from Windows 11 and Server 2016 to 2025, also during a live migration, must-gather, alerts, dashboards, the fleet exporter, and MTV hooks with a VMware source and MTV 2.11 and 2.12. With AMD nodes: alerts, node checks and storage latency. Not tested: the Tekton gate, and a migration with VDDK |
| 4.20 | Yes, on Azure Red Hat OpenShift with Intel nodes: the gates that apply there, guest file collection from Windows 11 and Server 2016 to 2025, must-gather, alerts, the Tekton gate, and MTV hooks with MTV 2.11 and 2.12. Not tested: AMD nodes, physical nodes and VMware as the source |
| 4.19, 4.18 | Yes |
| 4.12, 4.14, 4.16 | Limited or no testing. These releases are in Extended Update Support. The checks run, but use the results with care |

The reports name a release that was not tested. For support dates, see Red Hat's
[life cycle page](https://access.redhat.com/support/policy/updates/openshift).

The checks for RHACM and the Cluster Observability Operator depend on their own versions: see
[`acm/README.md`](../acm/README.md#rhacm-versions) and
[`coo/README.md`](../coo/README.md#version-dependency-matrix).

## What works from which version

Not every feature is added to older releases later.

| Feature | From (OCP release, unless another product is named) |
|---------|------|
| Alerts from the cluster, audit | 4.12 (tested from 4.18) |
| Alerts for AMD nodes and different CPUs without extra settings | 4.14. For older releases, see [Installation](install.md#node-labels-on-ocp-older-than-414) |
| [Gate 18](gate-reference.md#gate-18-instance-types) (instance types) | 4.14 |
| The cluster rejects machine type `i440fx`, so [Gate 2](gate-reference.md#gate-2-machine-type) finds nothing | 4.18 |
| CPU and memory hotplug is on by default, which [Gate 14](gate-reference.md#gate-14-cpu-and-memory-size) checks | 4.20 |
| A VM can choose its video device, for example VirtIO VGA | 4.21 |
| Alert [`BSODRisk_GuestCrash`](alert-response.md#bsodrisk_guestcrash), for VMs with a panic device | OpenShift Virtualization 4.22.19. Not in 4.21.13 and older |
| Crash dump **and** panic device together ([Gate 27](gate-reference.md#gate-27-panic-device)) | OpenShift Virtualization 5.0.2 (KubeVirt 1.9.1) |
| MTV hooks for VMs from another OpenShift cluster | MTV 2.10 |

The driver versions of each release are in [virtio-win drivers](virtio-win.md#which-version).

The checks follow the release of your cluster. An old driver can be a `[FAIL]` on one release and a `[WARN]` on
another, because the images of that other release had nothing better.

## Known limitations

### Exit code 0 does not mean that a migration is safe

The audit exits with 0 if nothing failed. Warnings and unknown results do not change that, unless you use
`--strict`, `--fail-on-unknown` or `--require-guest-evidence`. Always read them before a migration.

### The audit sees only settings and collected files

It cannot look into Windows by itself. Without [guest files](guest-collection.md), the driver version and VMware
leftovers are `UNKNOWN`. It also does not replace a test of the VM under real load.

### `host-passthrough` always gives a warning

No node label shows whether two nodes have identical CPUs. If yours do, you can ignore this warning of
[Gate 4](gate-reference.md#gate-4-cpu-model). Gates 4 and 6 look at CPU labels and the VM's `nodeSelector`, but
not at affinity rules, taints or free memory.

### Some alerts must know that a VM runs Windows

`BSODRisk_MemoryPressure` and `BSODRisk_EvictionBlocked` cannot fire for a VM that has neither the OS annotation
nor a running guest agent. See [How alerts find Windows VMs](alert-response.md#how-alerts-find-windows-vms).

### `BSODRisk_DriverVersionOutdated` is less exact with an old collector

With the current collector in Windows, the alert uses the limits of your OCP release. With an old one it uses a
single limit (1.9.41) for all releases. `BSODRisk_LegacyDriverCollectorFallback` shows these VMs. Run the
`windows_exporter` installer again there, or use Gate 15.

### Storage limits are only partly tested

See [Check the limits with your storage](storage.md#check-the-limits-with-your-storage). The limits for
[stalled storage](gate-reference.md#gate-26-stalled-storage) are an estimate. An offline report from must-gather
data has no result for stalled storage, memory pressure of the VM and CPU load of the nodes, because must-gather
does not collect these metrics.

### Gate 27 decides by the KubeVirt version

If a fix was added to an older version later, the gate still warns.
[Gate 27](gate-reference.md#gate-27-panic-device) shows how to check a running VM.

### No gate checks NFS settings

The articles call the NFS values for NetApp Trident starting points, not right or wrong. So there is nothing to
pass or fail. Use [NFS with NetApp Trident](storage.md#nfs-with-netapp-trident) if your Windows VMs are on such
storage.

### Memory dumps above 200 MB are not copied automatically

See [Memory dumps](after-a-crash.md#memory-dumps).
