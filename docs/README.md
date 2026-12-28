# Documentation

Start with your question:

| I want to... | Read |
|--------------|------|
| Migrate Windows VMs: from VMware, between clusters, or between nodes | [Checking a migration](checking-a-migration.md) |
| Check my Windows VMs for crash risks | [Running the audit](running-the-audit.md) |
| Understand or fix a finding of a gate | [Gate reference](gate-reference.md) |
| Know what to do about an alert | [Alert response](alert-response.md) |
| Know what to do after a VM crashed | [After a crash](after-a-crash.md) |
| Install alerts, dashboards and permissions | [Installation](install.md) |
| Install the guest agent, collect files from inside Windows, or fix Windows settings | [Guest collection](guest-collection.md) |
| Update the virtio drivers, or move a boot disk to VirtIO | [virtio-win drivers](virtio-win.md) |
| Look into slow storage | [Storage](storage.md) |
| Know which OpenShift releases were tested, and what does not work | [Versions and limitations](versions-and-limitations.md) |

## Guides for single components

| Component | Guide |
|-----------|-------|
| Alerts and recording rules | [`alerts/README.md`](../alerts/README.md) |
| Dashboards | [`dashboards/README.md`](../dashboards/README.md) |
| Metrics from inside Windows (`windows_exporter`) | [`windows-exporter/README.md`](../windows-exporter/README.md) |
| Audit results as metrics (fleet exporter) | [`exporter/README.md`](../exporter/README.md) |
| Tekton pipelines and MTV hooks | [`tekton/README.md`](../tekton/README.md) |
| Many clusters with RHACM | [`acm/README.md`](../acm/README.md) |
| Cluster Observability Operator | [`coo/README.md`](../coo/README.md) |
| All scripts | [`scripts/README.md`](../scripts/README.md) |

## How sure is a statement?

| Tag | Meaning |
|-----|---------|
| **[KCS-VALIDATED]** | A Red Hat Knowledgebase article confirms it |
| **[GENERAL-KNOWLEDGE]** | Common practice, but no article confirms it for current OpenShift Virtualization |
| **[UNVALIDATED]** | A reasoned estimate. Treat it as a hint |

## Red Hat Knowledgebase articles

The checks are based on these articles. Some need a Red Hat subscription.

| Article | Title |
|-----|-------|
| [Certified-Hypervisors](https://access.redhat.com/articles/certified-hypervisors) | Certified Hypervisors and Guest Operating Systems in Red Hat OpenStack Platform, Red Hat Virtualization, Red Hat OpenShift Virtualization and Red Hat Enterprise Linux with KVM |
| [4234591](https://access.redhat.com/articles/4234591) | Certified Guest Operating Systems in OpenShift Virtualization |
| [7141237](https://access.redhat.com/articles/7141237) | List of known Windows BSOD issues (master catalog) |
| [7141291](https://access.redhat.com/solutions/7141291) | [Master] Windows VMs are failing with BSOD error code frequently (duplicate) |
| [7129390](https://access.redhat.com/solutions/7129390) | Vendor routing: Red Hat vs Microsoft first-contact |
| [7132512](https://access.redhat.com/solutions/7132512) | MEMORY_MANAGEMENT (0x1A) / storage I/O latency |
| [7136486](https://access.redhat.com/solutions/7136486) | MEMORY_MANAGEMENT (0x1A) on low-latency storage (multiqueue bug) |
| [7132511](https://access.redhat.com/solutions/7132511) | PFN_LIST_CORRUPT (0x4E) / AMD microcode |
| [7125237](https://access.redhat.com/solutions/7125237) | UNSUPPORTED_PROCESSOR (0x5D) / arch-capabilities |
| [7129650](https://access.redhat.com/solutions/7129650) | Sapphire Rapids boot failure |
| [7132519](https://access.redhat.com/solutions/7132519) | HYPERVISOR_ERROR (0x20001) / VMware VMMemCtl |
| [7142138](https://access.redhat.com/solutions/7142138) | Download and use the latest VirtIO Windows drivers (from the ISO, when the cluster image is older) |
| [7141988](https://access.redhat.com/solutions/7141988) | VirtIO VGA dump failure |
| [7128506](https://access.redhat.com/solutions/7128506) | Windows guest data collection (CollectSystemInfo.ps1) |
| [263043](https://access.redhat.com/solutions/263043) | RHEV + RDP virtio NIC BSOD |
| [7144828](https://access.redhat.com/solutions/7144828) | Windows Server Virtual Machine crashes with INACCESSIBLE_BOOT_DEVICE after changing disk bus type from SCSI or SATA to VirtIO |
| [7149179](https://access.redhat.com/solutions/7149179) | How to add a panic device (pvpanic) to an existing VirtualMachine in OpenShift Virtualization for crash detection |
| [7149435](https://access.redhat.com/solutions/7149435) | Windows Server 2008 VM fails to boot with Blue Screen (BSOD) after migration to OpenShift Virtualization |
| [7140879](https://access.redhat.com/solutions/7140879) | Identifying Storage Fabric Instability as the Root Cause of Guest OS Restarts |
| [7147022](https://access.redhat.com/solutions/7147022) | Windows guest VMs randomly BSOD on AMD EPYC OpenShift Virtualization hosts |
| [7144736](https://access.redhat.com/solutions/7144736) | OpenShift Virtualization: Windows VM crashes with Blue Screen (BSOD) due to storage latency |
| [7144746](https://access.redhat.com/solutions/7144746) | Suggested NFS mount optimizations with NetApp Trident storage on OpenShift |
| [7025407](https://access.redhat.com/solutions/7025407) | Windows Server Guest can't boot after changing the boot drive interface type |
| [7143678](https://access.redhat.com/solutions/7143678) | Windows VM with virtio disk fails to boot with INACCESSIBLE_BOOT_DEVICE after migration to OpenShift Virtualization |
| [7141593](https://access.redhat.com/solutions/7141593) | Windows VM crash on OpenShift Virtualization: Memory dump configuration and recommendations |
| [7118237](https://access.redhat.com/solutions/7118237) | Windows 2025 VMs fail to install virtio-win drivers |
| [7150614](https://access.redhat.com/solutions/7150614) | Windows VMs that can grow above 255 vCPUs fail to boot (in progress) |
| [7150086](https://access.redhat.com/solutions/7150086) | Windows 11 VMs with much memory crash during installation on AMD |
| [7134344](https://access.redhat.com/solutions/7134344) | Virtual machine failed to start after changing the machine type to pc-q35-*, showing the error: unsupported configuration: IDE controllers are unsupported for this QEMU binary or machine type |
| [7060331](https://access.redhat.com/solutions/7060331) | Windows Virtual Machine fails to boot with "INACCESSIBLE BOOT DEVICE" after change from i440FX to Q35 Machine type |
| [7081365](https://access.redhat.com/solutions/7081365) | Can I change the machine type of a VM already created? |
| [6999469](https://access.redhat.com/solutions/6999469) | Some virtual machines that used to work are invalid with RHEL 9 and newer hypervisors |
