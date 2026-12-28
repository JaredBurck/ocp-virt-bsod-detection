# Alert response

What to do when an alert of this framework fires. Installation: [Installation](install.md#alerts). Rules, limits
and tests: [`alerts/README.md`](../alerts/README.md).

**No alert does not mean no risk.** The alerts see only what Prometheus measures. They do not see, for example,
`evictionStrategy: None`, leftover VMware drivers, multiqueue or `arch-capabilities`. For these, run
[the audit](running-the-audit.md).

## Alerts from the cluster

| Alert | Severity | Meaning | What to do |
|-------|----------|---------|------------|
| `BSODRisk_GuestCrash` | Critical | Windows crashed. The alert names the VM and the stop code | Follow [After a crash](after-a-crash.md). See also [this note](#bsodrisk_guestcrash) |
| `BSODRisk_StorageLatencyElevated` | Warning | A disk took 0.5 seconds or more per request, on average over an hour | An early sign. [Check the storage](storage.md#when-storage-is-slow) before it gets worse |
| `BSODRisk_StorageLatencyHigh` | Critical | The same with 1 second or more. Single requests can take more than 60 seconds, which can crash Windows | [Check the storage](storage.md#when-storage-is-slow) now. Check whether the volume uses the right storage class |
| `BSODRisk_StorageLatencyBurst` | Critical | 5 seconds or more per request for 5 minutes within the last hour. The hourly average can look normal | Look for short interruptions or a controller failover in the storage system |
| `BSODRisk_StorageLatencyTrending` | Warning | 0.5 seconds or more, and 50% above the average of the last 24 hours | Look for a storage problem that is growing |
| `BSODRisk_StorageFabricStall` | Warning | A disk of the node has been almost 100% busy without change for 15 minutes. The storage may not answer | Check the storage network and storage system, not Windows. Crashes on that node are probably a result. The limits are an estimate, see [Gate 26](gate-reference.md#gate-26-stalled-storage) |
| `BSODRisk_MemoryPressure` | Warning | A Windows VM used more than 85% of its memory for 30 minutes | Give the VM more memory, or reduce the load in Windows |
| `BSODRisk_EvictionBlocked` | Warning | A Windows VM should live-migrate but cannot, so it blocks node drains and upgrades | Run the audit; Gate 6 names the reason, for example a persistent TPM, missing TSC labels or `host-passthrough`. Solve it, or set `evictionStrategy: LiveMigrateIfPossible` |
| `BSODRisk_HeterogeneousCPUMigration` | Warning | A VM was live-migrated, and the nodes have different CPUs: AMD and Intel, or different generations of one vendor | Run the audit for that VM. Set a [CPU model that all nodes support](gate-reference.md#gate-4-cpu-model) |
| `BSODRisk_AMDNodeRequiresMicrocodeVerification` | Info | The node has an AMD CPU. Prometheus cannot see its microcode | [Check the microcode](#bsodrisk_amdnoderequiresmicrocodeverification) once per node |
| `BSODRisk_HostCPUContention` | Warning | On average, at least 1 task waits for each CPU of a node. Windows can crash if it gets the CPU too late (0x101, 0x9C) | Move VMs away from the node, or raise their CPU requests |
| `BSODRisk_VirtLauncherCPUThrottled` | Warning | VM pods reach their own CPU limit at least 25% of the time. This says nothing about the load of the node | Raise or remove the CPU limit of the VMs. Without a CPU limit, the alert has no data |
| `BSODRisk_FleetEvidenceIncomplete` | Warning | Less than 80% of the audit's checks have a result. This is a gap in monitoring, not a crash risk | [Find the VMs](#bsodrisk_fleetevidenceincomplete), and get their guest agent or guest files |
| `BSODRisk_ExporterCollectionFailing` | Warning | The fleet exporter runs, but its audit has failed for 15 minutes, or none has ended for more than 2 hours | See `oc -n openshift-cnv logs deploy/bsod-fleet-exporter`, for example for missing permissions |

## Alerts from inside Windows

These need [`windows_exporter`](../windows-exporter/README.md) in the VM.

| Alert | Severity | Meaning | What to do |
|-------|----------|---------|------------|
| `BSODRisk_GuestDiskLatencyHigh` | Critical | Windows itself measures 1 second or more per read | [Check the storage](storage.md#when-storage-is-slow) |
| `BSODRisk_GuestUnexpectedRestart` | Warning | `windows_exporter` stopped answering, and the VM started again within the last 10 minutes | Check whether the restart was planned. If not, follow [After a crash](after-a-crash.md) |
| `BSODRisk_DriverVersionOutdated` | Warning | The virtio driver is too old for this OCP release | [Install virtio-win 1.9.57 or later](virtio-win.md#install-a-newer-driver), then restart Windows |
| `BSODRisk_DriverRestartPending` | Warning | A new driver is installed, but Windows still runs the old one | Restart Windows |
| `BSODRisk_GuestMetricsStale` | Warning | Our collector in Windows has written nothing for more than an hour, so its values may be out of date | In Task Scheduler, check the task `BSOD-TextfileCollector`. If it is missing or fails, run the [`windows_exporter` installer](../windows-exporter/README.md) again. If it is **Queued**, finish the first setup of Windows (set the administrator password): scheduled tasks wait for it |
| `BSODRisk_LegacyDriverCollectorFallback` | Info | The VM has an old version of our collector, which cannot judge the driver by OCP release | Run the [`windows_exporter` installer](../windows-exporter/README.md) again in the VM. Until then, use Gate 15 |
| `BSODRisk_CrashDumpDisabled` | Warning | Windows writes no crash dump | [Turn it on](guest-collection.md#fix-windows-settings), or in Windows under **System Properties > Startup and Recovery** |
| `BSODRisk_QGAServiceDown` | Warning | The guest agent does not run in Windows | Start the service **QEMU Guest Agent** and set it to **Automatic**, or [install it](guest-collection.md#install-the-guest-agent) |
| `BSODRisk_PagefilePressure` | Warning | The pagefile is more than 90% full. A crash dump may then not fit | Make the pagefile larger, or use less memory |
| `BSODRisk_GuestCPUSaturation` | Warning | Windows used more than 90% of its CPU for 15 minutes | Look for the cause in Windows. If `BSODRisk_HostCPUContention` fires for the same node, start there |
| `BSODRisk_GuestMemorySaturation` | Warning | Windows used more than 90% of its memory for 15 minutes | Look for the cause in Windows, and compare with `BSODRisk_PagefilePressure` and `BSODRisk_MemoryPressure` |

## Known false alarms

| Alert | When | What to do |
|-------|------|------------|
| `BSODRisk_GuestUnexpectedRestart` | A planned restart, for example for Windows updates | Compare with your maintenance window |
| `BSODRisk_AMDNodeRequiresMicrocodeVerification` | The node already has the new microcode | [Mark the node](#bsodrisk_amdnoderequiresmicrocodeverification) |
| `BSODRisk_EvictionBlocked` | A VM with a persistent TPM on a cluster whose nodes do not report their TSC frequency | See [Gate 12](gate-reference.md#gate-12-tsc-frequency-of-the-nodes), or use `LiveMigrateIfPossible` |

Short peaks, for example during a backup, do not raise `BSODRisk_StorageLatencyHigh`: it uses the average of an
hour and waits 10 minutes.

## Notes on single alerts

### BSODRisk_GuestCrash

It works from OpenShift Virtualization 4.22.19 on, and only for VMs with a panic device. The Windows preferences of
OpenShift Virtualization 5.0 add that device; VMs from templates and older VMs may not have it. Without it, or on
older releases, a crash raises no alert. Look into the log of the VM's pod instead:

```bash
oc logs -n <namespace> <virt-launcher pod> -c compute | grep -i "GUEST_PANICKED\|GUEST_CRASHLOADED"
```

Before you add a panic device yourself, read [Gate 27](gate-reference.md#gate-27-panic-device): on older versions
it costs you the crash dump.

KubeVirt has its own alert for VMs that crash again and again, `VMNonRecoverableOSPanic`.
[`alerts/README.md`](../alerts/README.md#upstream-deconfliction-bsodrisk_guestcrash-vs-vmnonrecoverableospanic)
shows how to get only one of them.

### BSODRisk_AMDNodeRequiresMicrocodeVerification

1. Read the version:

   ```bash
   oc debug node/<node> -- grep -m1 microcode /proc/cpuinfo
   ```

2. Only CPUs of family 1Ah (EPYC 9005) are affected. They need `0xb002151` or later. If yours is older, ask your
   hardware vendor for a firmware update.
3. When the node is fine, set a label. The alert then stops for this node:

   ```bash
   oc label node <node> bsod-microcode-verified=true
   ```

### BSODRisk_FleetEvidenceIncomplete

This lists the VMs with the fewest results first:

```bash
./scripts/cnv-win-bsod-audit.sh --all-namespaces --json \
  | jq -r '.vms | sort_by(.evidence_completeness)[] | "\(.evidence_completeness)%  \(.namespace)/\(.name)"'
```

The limit of 80% is an estimate.

## How alerts find Windows VMs

`BSODRisk_MemoryPressure` and `BSODRisk_EvictionBlocked` select a VM by one of two labels of the metric
`kubevirt_vmi_info`:

| Label | Source | Value for Windows |
|-------|--------|---------------|
| `os` | The annotation `vm.kubevirt.io/os` in `spec.template.metadata.annotations` | `windows` or `win...`, for example `win2k22` |
| `guest_os_name` | The guest agent | `Microsoft Windows` |

For a VM with neither, these alerts never fire, and Prometheus shows no error. That is common for VMs from
plain YAML files, Terraform, Ansible or MTV while no guest agent runs.

**Check:** Gate 20 of the audit lists these VMs. For one VM, run:

```bash
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 'kubevirt_vmi_info{name="<vm-name>",namespace="<namespace>"}'
```

**Fix:** [get the guest agent running](guest-collection.md#install-the-guest-agent). Or add the annotation, then stop and start the VM (a live migration is not
enough):

```bash
oc patch vm <vm-name> -n <namespace> --type=merge \
  -p '{"spec":{"template":{"metadata":{"annotations":{"vm.kubevirt.io/os":"win2k22"}}}}}'
```

Use the real version if you know it, for example `win10`, `win2k22` or `win2k25`. Otherwise use `windows`. The
annotation also covers the time when the guest agent does not run, for example after a crash.

If `BSODRisk_MemoryPressure` fires for a Linux VM, its annotation names Windows. Correct it.
