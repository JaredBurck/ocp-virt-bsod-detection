# PrometheusRule Alerts Deployment Guide for BSOD Detection

## Overview

This guide covers deploying the Prometheus alerting and recording rules that detect BSOD (Blue Screen of Death) risk conditions on Windows VMs running on OpenShift Virtualization. Deploy the rules as `PrometheusRule` Custom Resources (CRs) in the `openshift-cnv` namespace.

Three PrometheusRule CRs work together:

1. **Hypervisor alerts** -- 14 alerting rules based on KubeVirt metrics (hypervisor-side)
2. **Recording rules** -- 11 recording rules (storage latency averages for read, write and worst-direction, per-VM risk factor count, CPU model/vendor group count, cluster risk summary, driver compliance ratio, fleet evidence completeness ratio)
3. **Guest alerts** -- 11 alerting rules based on `windows_exporter` metrics (guest-side)

Arch-capabilities (KCS-7125237) is not a Prometheus alert; use Gate 9.

## Components

| File | Kind | Name | Purpose |
|------|------|------|---------|
| `bsod-risk-prometheusrules.yaml` | PrometheusRule | `bsod-risk-alerts` | 14 hypervisor-side alerting rules |
| `bsod-risk-recording-rules.yaml` | PrometheusRule | `bsod-risk-recording-rules` | 11 recording rules (storage latency averages for read, write and worst-direction, per-VM risk factor count, CPU model count, cluster risk summary, driver compliance, fleet evidence completeness ratio) |
| `bsod-risk-guest-alerts.yaml` | PrometheusRule | `bsod-risk-guest-alerts` | 11 guest-side alerting rules (requires `windows_exporter`) |
| `tests.yaml` | promtool test | -- | Tests for all rules, where an alert must fire and where it must stay silent |

## Prerequisites

Before deploying, confirm:

- OCP 4.18 to 5.0 with OpenShift Virtualization. 4.12, 4.14 and 4.16 are in Extended Update Support and had limited or no testing
- `oc` CLI with permissions to create `PrometheusRule` in `openshift-cnv`
- `promtool` installed locally (for running tests -- optional)
- For guest alerts: `windows_exporter` deployed in Windows VMs (see `windows-exporter/README.md`)
- For AMD microcode alert on OCP < 4.14: kube-state-metrics label allowlist configured (see below)
- For `BSODRisk_MemoryPressure`/`BSODRisk_EvictionBlocked`: the guest agent runs, or the VM has a `vm.kubevirt.io/os` annotation that names Windows (see "How the Alerts Find Windows VMs" below)

## Alert Reference

### Hypervisor Alerts (`bsod-risk-prometheusrules.yaml`)

| Alert | Severity | For | Domain | KCS | BSOD Stop Codes | Confidence |
|-------|----------|-----|--------|-----|-----------------|------------|
| `BSODRisk_StorageLatencyElevated` | warning | 15m | storage | 7132512 | MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [KCS-VALIDATED] -- thresholds calibration PARTIAL, see below |
| `BSODRisk_StorageLatencyHigh` | critical | 10m | storage | 7132512 | MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [KCS-VALIDATED] -- thresholds calibration PARTIAL, see below |
| `BSODRisk_StorageLatencyBurst` | critical | 0m | storage | 7132512 | MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [KCS-VALIDATED] -- tail-latency approximation, thresholds calibration PARTIAL |
| `BSODRisk_StorageLatencyTrending` | warning | 30m | storage | 7132512 | MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [KCS-VALIDATED] |
| `BSODRisk_StorageFabricStall` | warning | 5m | storage | 7140879 | downstream only: MEMORY_MANAGEMENT (0x1A), KERNEL_DATA_INPAGE_ERROR (0x7A), PAGE_FAULT_IN_NONPAGED_AREA (0x50), CRITICAL_PROCESS_DIED (0xEF) | [GENERAL-KNOWLEDGE] flatline concept / [UNVALIDATED] window+thresholds, see below |
| `BSODRisk_MemoryPressure` | warning | 30m | resource | 7132512 | MEMORY_MANAGEMENT (0x1A) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_GuestCrash` | critical | 0m | crash | 7141291 | from the metric | [GENERAL-KNOWLEDGE] -- from OpenShift Virtualization 4.22.19 on, for VMs with a panic device (see note below) |
| `BSODRisk_HeterogeneousCPUMigration` | warning | 0m | cpu | 7125237 | CLOCK_WATCHDOG_TIMEOUT (0x101), MACHINE_CHECK_EXCEPTION (0x9C) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_AMDNodeRequiresMicrocodeVerification` | info | 30m | cpu | 7132511 | PFN_LIST_CORRUPT (0x4E) | [KCS-VALIDATED] |
| `BSODRisk_EvictionBlocked` | warning | 5m | config | 7132512 | N/A (dirty shutdown) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_HostCPUContention` | warning | 10m | cpu | 7132511 | CLOCK_WATCHDOG_TIMEOUT (0x101), MACHINE_CHECK_EXCEPTION (0x9C) | [GENERAL-KNOWLEDGE] -- threshold PARTIALLY calibrated, see below |
| `BSODRisk_VirtLauncherCPUThrottled` | warning | 10m | cpu | 7132511 | CLOCK_WATCHDOG_TIMEOUT (0x101), MACHINE_CHECK_EXCEPTION (0x9C) | [GENERAL-KNOWLEDGE] -- has data only for VMs with CPU limits |
| `BSODRisk_FleetEvidenceIncomplete` | warning | 30m | coverage | N/A | N/A (observability signal, not a BSOD-trigger claim) | [UNVALIDATED] -- threshold UNCALIBRATED, see below |
| `BSODRisk_ExporterCollectionFailing` | warning | 15m | coverage | N/A | N/A (dead-man's-switch for the exporter itself) | [UNVALIDATED] |

> **Storage latency limits are only partially calibrated.** The alerts use `shared/storage-latency-thresholds.json`: 0.5 s
> average as a warning, 1.0 s as critical, 5 s for a burst. On 15 Windows VMs with ODF/Ceph storage, the highest
> value in 24 hours was 0.17 s. That does not prove that the limits fit production load on your storage. Check them
> with `scripts/cnv-storage-latency-calibrate.sh`, see
> [Check the limits with your storage](../docs/storage.md#check-the-limits-with-your-storage). All measurements:
> `_calibration_status` in the same file.

> **`BSODRisk_StorageFabricStall` has unvalidated limits.** No real storage stall has tested this alert yet.
>
> - The idea comes from KCS-7140879: normal I/O goes up and down, but a flat line in
>   `rate(node_disk_io_time_seconds_total[5m])` means that the kernel waits for an answer that never comes.
> - The limits are our starting points: 15 minutes, at least 95% busy, at most 1% standard deviation. The 95% is our
>   addition. Without it, an idle disk would look like a stalled one.
> - Each disk is judged on its own, and one alert per node says how many are stalled.
> - Gate 26 asks for the same numbers during an audit. Our must-gather image saves them for its report.

> **`BSODRisk_GuestCrash` needs the metric `kubevirt_vmi_guest_os_panic_total`.** OpenShift Virtualization
> 4.22.19 and 5.0.2 have it, with the stop code, for VMs with a panic device; 4.21.13 and older do not. The alert
> itself was tested with real crashes on 5.0.2.
>
> The VM also needs a panic device (`panicDevices` with model `hyperv`). The Windows preferences of
> OCP Virt 5.0 add it; VMs from templates or older VMs may not have it. **Without the device, a crash
> does not raise this alert.** Look for `GUEST_PANICKED` in the virt-launcher log instead, and attach
> it to the support case together with the report of `cnv-win-bsod-audit.sh --json`.

> **`BSODRisk_HostCPUContention` and `BSODRisk_VirtLauncherCPUThrottled`:** two different signals.
>
> - `BSODRisk_HostCPUContention` measures the node: how many tasks wait for a CPU
>   (`node_schedstat_waiting_seconds_total`). It fires at an average of 1 waiting task per CPU. The limit is
>   **partially calibrated**: on a lightly loaded OCP 4.18 cluster the highest value in 24 hours was 0.43.
> - `BSODRisk_VirtLauncherCPUThrottled` measures how often VM pods reach their own CPU limit
>   (`container_cpu_cfs_throttled_periods_total`, 25% of the time). It has data only for VMs with a CPU limit,
>   which KubeVirt does not set by default. The limit is **not calibrated**.
>
> Both use metrics that OpenShift already collects. Details: `_calibration_status` in
> `shared/host-contention-thresholds.json`.

> **`BSODRisk_FleetEvidenceIncomplete` and `BSODRisk_ExporterCollectionFailing`** do not report a crash risk. They
> report that the audit cannot see enough. Both need the [fleet exporter](../exporter/README.md), which runs the audit
> regularly.
>
> - `BSODRisk_FleetEvidenceIncomplete` fires if fewer than 80% of all checks had a result for 30 minutes
>   (`bsod:fleet_evidence_completeness:ratio`). The 80% in `shared/evidence-completeness-thresholds.json` is
>   **not calibrated**.
> - `BSODRisk_ExporterCollectionFailing` fires if the exporter runs but every audit fails for 15 minutes, or if none
>   has ended for more than 2 hours. The usual `up` metric does not show that.

### Recording Rules (`bsod-risk-recording-rules.yaml`)

| Record | Expression | Purpose |
|--------|-----------|---------|
| `bsod:vmi_disk_latency:avg_1h` | `sum by(name,namespace,drive)(rate(read_times[1h])) / sum by(...)(rate(iops_read[1h]))` | 1-hour average disk read latency per VM |
| `bsod:vmi_disk_latency:avg_24h` | Same formula with `[24h]` window | 24-hour baseline for trend detection |
| `bsod:vmi_disk_write_latency:avg_1h` / `avg_24h` | The same for writes | Average disk write latency per VM |
| `bsod:vmi_disk_latency:worst_1h` / `worst_24h` | The higher of the read and write averages | Used by the storage latency alerts and Gate 11 |
| `bsod:vm_risk_factor_count:gauge` | Sums three guest-sourced risk booleans (outdated driver, low `IoTimeoutValue`, crash dump disabled) per VM | Pre-computed pre-crash risk context (0-3); consumed by `BSODRisk_GuestCrash`'s annotations and `bsod:cluster_risk_summary:gauge` |
| `bsod:cluster_cpu_model_count:gauge` | Counts distinct CPU capability groups (vendor + feature-signature) from `kube_node_labels` | Drives `BSODRisk_HeterogeneousCPUMigration` (> 1 = heterogeneous) |
| `bsod:cluster_risk_summary:gauge` | Aggregates `bsod:vm_risk_factor_count:gauge` across all VMs | Fleet-wide total active risk factors |
| `bsod:cluster_driver_compliance:ratio` | Share of VMs with a current virtio-win driver, of the VMs whose package version or driver build numbers are known | Fleet driver compliance fraction (0.0–1.0) |
| `bsod:fleet_evidence_completeness:ratio` | `sum(bsod_vm_checks_assessed) / sum(bsod_vm_checks_total)` | Checks-weighted fleet-wide evidence completeness (0.0–1.0); drives `BSODRisk_FleetEvidenceIncomplete`. Requires the `bsod-fleet-exporter` Deployment (`exporter/`), not `windows_exporter` |

The storage latency recording rules use `sum by()` aggregation to handle label churn from virt-handler restarts and VM rescheduling. A denominator guard (`> 0`) prevents NaN/Inf series on idle disks.

**Dependency:** `BSODRisk_StorageLatencyElevated`, `BSODRisk_StorageLatencyHigh`, and `BSODRisk_StorageLatencyTrending` depend on the `bsod:vmi_disk_latency:worst_1h`/`worst_24h` recording rules and never fire without them. `BSODRisk_StorageLatencyBurst` is the one exception -- it evaluates raw `kubevirt_vmi_storage_*` counters directly (via `max_over_time`) so it can fire even if the recording rules are not deployed.

**Latency scale:** Prometheus hypervisor/guest latency alerts use a **seconds** scale near the ~60s VirtIO `IoTimeoutValue` (KCS-7132512). The Python analyzer and guest PowerShell collector use a separate **milliseconds** early-warning scale (WARN >= 50 ms / FAIL >= 500 ms). These thresholds are intentional and not interchangeable.

**Recording rule prerequisites:**

- `bsod:cluster_cpu_model_count:gauge` requires kube-state-metrics to expose KubeVirt CPU-vendor node labels (`cpu-vendor.node.kubevirt.io/*`). On OCP 4.14+, these are exposed by default (`nodes=[*]` allowlist). On older versions, configure the kube-state-metrics label allowlist manually (see "kube-state-metrics Label Allowlist" below). Without the labels, the rule produces no series and `BSODRisk_HeterogeneousCPUMigration` never fires.
- `bsod:vm_risk_factor_count:gauge`, `bsod:cluster_risk_summary:gauge`, and `bsod:cluster_driver_compliance:ratio` require `windows_exporter` with `bsod-textfile-collector.ps1` deployed inside Windows VMs. Without guest metrics, these rules produce no series.

**Renamed alert:** `BSODRisk_RecentVMMigrationDetected` (info severity, fired on any migration) has been replaced by `BSODRisk_HeterogeneousCPUMigration` (warning severity). The new alert fires only when a VM migrates AND the worker nodes have different CPU features: AMD and Intel, or different generations of one vendor, such as EPYC Rome and Milan. It does not fire when all nodes have the same CPU features, or when Prometheus does not have the node labels (OCP older than 4.14 without the allowlist).

**Cardinality guard:** A label with unlimited values in a `by()` clause would create too many series. `scripts/ci/validate-recording-rule-cardinality.py` prevents that in CI: every label in every `by()`/`count by()` clause above must be on that script's reviewed `ALLOWED_BY_LABELS` allowlist (`name`, `namespace`, `drive`, `vm_name`, and the five `label_cpu_feature_node_kubevirt_io_*` node-scoped feature labels, each bounded by VM count, disk count, or worker-node count respectively). Adding a new label to a `by()` clause requires a matching allowlist entry with a cardinality justification in the same change, or CI fails.

### Guest Alerts (`bsod-risk-guest-alerts.yaml`)

| Alert | Severity | For | Domain | KCS | Metric Source | Confidence |
|-------|----------|-----|--------|-----|---------------|------------|
| `BSODRisk_GuestDiskLatencyHigh` | critical | 10m | storage | 7132512 | `windows_logical_disk_*` (built-in) | [KCS-VALIDATED] -- thresholds calibration PARTIAL, see storage latency calibration note above |
| `BSODRisk_QGAServiceDown` | warning | 15m | config | 7128506 | `bsod_qga_service_running` (textfile) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_PagefilePressure` | warning | 15m | resource | 7132512 | `windows_pagefile_*` (built-in) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_DriverVersionOutdated` | warning | 0m | driver | 7141291 | `bsod_virtio_package_version` (textfile) | [KCS-VALIDATED] |
| `BSODRisk_DriverRestartPending` | warning | 1h | driver | 7141291 | `bsod_virtio_restart_pending` (textfile) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_GuestMetricsStale` | warning | 10m | coverage | 7128506 | `windows_textfile_mtime_seconds` (built-in) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_LegacyDriverCollectorFallback` | info | 0m | driver | 7141291 | `bsod_virtio_package_version` / `bsod_virtio_driver_outdated` (textfile) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_CrashDumpDisabled` | warning | 0m | config | 7128506 | `bsod_crashdump_enabled` (textfile) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_GuestUnexpectedRestart` | warning | 2m | crash | 7141291 | `up{job=~"bsod-windows-exporter.*"}` + `kubevirt_vm_running_status_last_transition_timestamp_seconds` (virt-controller) | [GENERAL-KNOWLEDGE] -- proxy detection, known false positives on planned reboots within the 10m recency window |
| `BSODRisk_GuestCPUSaturation` | warning | 15m | cpu | 7132511 | `windows_cpu_time_total` (built-in) | [GENERAL-KNOWLEDGE] |
| `BSODRisk_GuestMemorySaturation` | warning | 15m | resource | 7132512 | `windows_memory_physical_free_bytes` / `windows_memory_physical_total_bytes` (built-in) | [GENERAL-KNOWLEDGE] |

Guest alerts show "no data" until `windows_exporter` with the BSOD textfile collector is deployed inside Windows VMs. `BSODRisk_GuestUnexpectedRestart` additionally requires the ServiceMonitor scraping the exporter itself (not just the textfile collector) since it keys off exporter `up`/`down` transitions, not a textfile metric. As of v0.17.0 it also requires `kubevirt_vm_running_status_last_transition_timestamp_seconds` to distinguish a genuine recent restart from an exporter that is merely unreachable (firewall, service stopped) -- this is a native virt-controller metric already scraped by the standard OCP Virt monitoring stack, not an additional guest-side dependency. `BSODRisk_GuestCPUSaturation`/`BSODRisk_GuestMemorySaturation` (R-46, Wave 7) use `windows_exporter`'s built-in `cpu`/`memory` collectors (enabled by default -- see `windows-exporter/install-windows-exporter.ps1`), not the BSOD textfile collector, so they only require the base exporter + ServiceMonitor, no additional guest-side script.

## Deployment

### Step 1: Deploy Recording Rules

Deploy recording rules **first** because the storage latency alerts depend on the series they produce.

```bash
oc apply -f alerts/bsod-risk-recording-rules.yaml
```

### Step 2: Deploy Hypervisor Alerts

```bash
oc apply -f alerts/bsod-risk-prometheusrules.yaml
```

### Step 3: Deploy Guest Alerts (Optional)

Deploy only if `windows_exporter` is installed in Windows VMs:

```bash
oc apply -f alerts/bsod-risk-guest-alerts.yaml
```

See `windows-exporter/README.md` for installation instructions.

### Step 4: Verify

```bash
# Confirm all three PrometheusRules are created
oc get prometheusrule -n openshift-cnv -l app.kubernetes.io/component=bsod-detection

# Verify recording rules are producing data (requires running VMs with I/O)
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 'bsod:vmi_disk_latency:avg_1h'

# Check for any firing alerts
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 'ALERTS{alertname=~"BSODRisk_.*"}'
```

## Testing

`tests.yaml` covers all alerting and recording rules. Tests include both positive (alert fires) and negative (alert does not fire) scenarios.

### Run Tests Locally

`promtool` requires a standalone rules file (not a full `PrometheusRule` CR). Extract the rules first, then run tests:

```bash
cd alerts

# Extract rule groups from all three CRs into a single file
python3 -c "
import yaml, sys
groups = []
for f in ['bsod-risk-prometheusrules.yaml', 'bsod-risk-recording-rules.yaml', 'bsod-risk-guest-alerts.yaml']:
    with open(f) as fh:
        doc = yaml.safe_load(fh)
        groups.extend(doc['spec']['groups'])
yaml.dump({'groups': groups}, open('_rules_only.yaml', 'w'), default_flow_style=False)
"

# Run tests
promtool test rules tests.yaml

# Clean up
rm _rules_only.yaml
```

### Test Coverage

Every alert has at least one test where it fires and one where it stays silent, for example for a Linux VM or
before its waiting time is over. Every recording rule has tests with and without data. Count the test points
with:

```bash
grep -c 'alertname:' tests.yaml              # alert tests
grep -c '^    promql_expr_test:' tests.yaml  # test groups for recording rules
```

### CI Integration

Tests run automatically in CI as the `validate-alerts` job. The CI pipeline also validates YAML syntax via `python3 -c "import yaml; yaml.safe_load(open(...))"`.

## Platform-Specific Notes

### OCP Version Requirements

| Feature | Minimum OCP | Notes |
|---------|-------------|-------|
| All hypervisor alerts | 4.12 | Base KubeVirt metrics available |
| `BSODRisk_GuestCrash` | 4.22 | Needs OpenShift Virtualization 4.22.19 or later and a VM with a panic device |
| `BSODRisk_AMDNodeRequiresMicrocodeVerification` | 4.14 (auto) | OCP < 4.14 requires manual kube-state-metrics label allowlist |
| `BSODRisk_StorageLatencyTrending` | 4.12 | Requires 24h of recording rule data for baseline |
| Guest alerts | 4.12 | Requires `windows_exporter` deployed in guest |

### kube-state-metrics Label Allowlist (OCP < 4.14)

The AMD microcode alert queries `kube_node_labels` for KubeVirt CPU-vendor labels. On OCP 4.14+, these are exposed by default (`nodes=[*]` allowlist). On older versions, configure manually:

```bash
oc -n openshift-monitoring edit configmap cluster-monitoring-config
```

Add under `data.config.yaml`:

```yaml
kubeStateMetrics:
  metricLabelsAllowlist:
    nodes:
      - cpu-vendor.node.kubevirt.io/*
      - cpu-family.node.kubevirt.io/*
      - cpu-model.node.kubevirt.io/*
```

### How the Alerts Find Windows VMs

`BSODRisk_MemoryPressure` and `BSODRisk_EvictionBlocked` select a VM if its `vm.kubevirt.io/os` annotation names Windows (the `os` label of `kubevirt_vmi_info`), or if its guest agent reports Windows (`guest_os_name="Microsoft Windows"`). For a VM with neither they never fire, and Prometheus shows no error.

Gate 20 of `cnv-win-bsod-audit.sh` lists these VMs. For the fix, see [Gate 20](../docs/gate-reference.md).

### Limitations

- **No guest driver version in hypervisor metrics**: Cluster-side Prometheus cannot see VirtIO driver versions inside the guest. The `BSODRisk_DriverVersionOutdated` alert requires `windows_exporter` with the BSOD textfile collector.
- **`BSODRisk_MemoryPressure`/`BSODRisk_EvictionBlocked` skip a VM without the OS annotation while its guest agent is not running**: See "How the Alerts Find Windows VMs" above.
- **`evictionStrategy=None` not detectable from Prometheus**: The `evictable` label reports `true` for both `LiveMigrateIfPossible` and `None`. Use the BSOD audit script (Gate 6).
- **No histogram metrics**: KubeVirt exposes `_total` counters, not `_bucket` histograms. The recording rules derive averages from counter ratios.
- **`BSODRisk_DriverVersionOutdated` fallback path is a universal floor, not stream-aware**: The alert's *preferred* path uses `bsod_virtio_driver_outdated` from the textfile collector (a gauge computed in-guest from `virtio-win-thresholds.json` + OCP version) and is correctly stream-aware. The *fallback* path (used only when that gauge is absent with older/legacy textfile collectors) evaluates a single universal floor that cannot distinguish between streams. This is intentional: a genuinely stream-aware fallback would require an OCP-version/stream label on every legacy metric series. **Mitigation:** Deploy the current `bsod-textfile-collector.ps1` fleet-wide; treat any VM whose alert fires only via the legacy fallback as needing a collector upgrade. Gate 15 remains authoritative for full stream verdicts.

## Updating Rules

When modifying alert rules:

1. Edit the canonical source file in `alerts/`
2. Run `promtool test rules tests.yaml` locally
3. If the alert is embedded in the ACM policy, regenerate:
   ```bash
   python3 scripts/ci/validate-acm-policy.py --update
   ```
4. Apply changes: `oc apply -f alerts/<modified-file>.yaml`

Do not hand-edit PromQL inside the ACM policy -- always regenerate from canonical sources.

## Multi-Cluster Deployment

With RHACM, the policy in `acm/bsod-risk-policy.yaml` distributes all three files. It only reports differences until you set it to `enforce`. See [`acm/README.md`](../acm/README.md).

## Upstream Deconfliction (BSODRisk_GuestCrash vs VMNonRecoverableOSPanic)

KubeVirt has its own alert for crashes, `VMNonRecoverableOSPanic`
([kubevirt/kubevirt#18004](https://github.com/kubevirt/kubevirt/pull/18004)). It uses the same metric. On OpenShift
Virtualization 5.0 (seen with OCP 5.0.6), it fires only after more than 5 crashes of a VM in 24 hours. Ours fires
for each crash, so both can fire for a VM that crashes again and again.

**Recommended approach:** Use AlertManager `inhibit_rules` to suppress the
upstream alert when the BSOD-enriched alert is available (it provides
actionable remediation steps and pre-crash risk context):

```yaml
# alertmanager.yaml snippet
inhibit_rules:
  - source_matchers:
      - alertname = "BSODRisk_GuestCrash"
    target_matchers:
      - alertname = "VMNonRecoverableOSPanic"
    equal: ["name", "namespace"]
```

This suppresses `VMNonRecoverableOSPanic` for any VMI where
`BSODRisk_GuestCrash` is also firing, since the BSOD alert includes the same
information plus risk context and remediation actions.

The same rule is in `alerts/bsod-alertmanager-inhibit-rules.yaml`, with instructions. We do not apply it
for you: it belongs into your cluster's Alertmanager configuration.

Before OpenShift Virtualization 4.22.19, `BSODRisk_GuestCrash` cannot fire. There, `BSODRisk_GuestUnexpectedRestart` finds crashes
of VMs with `windows_exporter`.

## Troubleshooting

| Issue | Resolution |
|-------|-----------|
| Alerts not firing | Verify PrometheusRules exist: `oc get prometheusrule -n openshift-cnv`. Check that metrics are populated via Thanos/Prometheus UI. |
| Storage latency alerts never fire | Deploy recording rules (`bsod-risk-recording-rules.yaml`). `BSODRisk_StorageLatencyTrending` requires 24h of baseline data. |
| `BSODRisk_GuestCrash` never fires | Expected before OpenShift Virtualization 4.22.19, and for VMs without a panic device. Look for `GUEST_PANICKED` in the virt-launcher log and attach it to the support case. |
| `BSODRisk_GuestUnexpectedRestart` never fires | Requires `windows_exporter` deployed with ServiceMonitor (job=`bsod-windows-exporter`). Verify `up` metric exists for the target. |
| `BSODRisk_AMDNodeRequiresMicrocodeVerification` never fires | On OCP < 4.14, configure the kube-state-metrics label allowlist (see above). |
| `BSODRisk_MemoryPressure`/`BSODRisk_EvictionBlocked` never fire for a known-Windows VM | The VM has no Windows annotation, and its guest agent does not report. See "How the Alerts Find Windows VMs" above. |
| Guest alerts show "no data" | Deploy `windows_exporter` with the BSOD textfile collector. See `windows-exporter/README.md`. |
| `BSODRisk_MemoryPressure` fires on Linux VMs | Its `vm.kubevirt.io/os` annotation names Windows, or its guest agent reports Windows. Correct the annotation. |
| Recording rule produces NaN | Fixed -- the denominator guard (`> 0`) filters idle disks. Verify you have the latest `bsod-risk-recording-rules.yaml`. |
| `bsod:vm_risk_factor_count:gauge` shows no data | Requires `bsod-textfile-collector.ps1` deployed in guest VMs. The recording rule only emits series for VMs with the collector. |
| `promtool test rules` fails | Ensure `_rules_only.yaml` contains rule groups from all three CR files (hypervisor + recording + guest). |
| Alert annotation shows `{{ $labels.name }}` literally | The ACM policy requires `hub-templates: raw` and `disable-templates: true` annotations. See `acm/README.md`. |
