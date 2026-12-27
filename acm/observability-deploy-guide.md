# Multi-Cluster BSOD Risk Aggregation -- ACM Observability Deployment Guide

## Overview

This guide covers deploying the ACM Observability custom metrics allowlist to enable fleet-wide BSOD risk visibility across all managed OpenShift clusters. By forwarding BSOD detection recording rules and guest-level metrics from each managed cluster to the hub's Thanos instance, operators gain a single pane of glass for monitoring Windows VM BSOD risk posture across the entire fleet.

ACM Observability uses a Thanos-based metric federation architecture: each managed cluster runs a metrics collector sidecar that selectively forwards allowed metrics to the hub's Thanos Receive endpoint. The custom allowlist ConfigMap (`observability-metrics-custom-allowlist`) tells those collectors which additional metrics to include beyond the default platform set.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        ACM Hub Cluster                          │
│  ┌────────────────────────────────────────────────────────┐    │
│  │  Multicluster Observability Operator                    │    │
│  │  ┌──────────────┐  ┌────────────────┐  ┌───────────┐  │    │
│  │  │ Thanos       │  │ Observatorium  │  │ Grafana   │  │    │
│  │  │ Querier      │◄─┤ API            │◄─┤ Dashboard │  │    │
│  │  └──────┬───────┘  └────────────────┘  └───────────┘  │    │
│  └─────────┼──────────────────────────────────────────────┘    │
│            │ Thanos Receive                                     │
│  ┌─────────┼──────────────────────────────────────────────┐    │
│  │         ▼                                               │    │
│  │  observability-metrics-custom-allowlist (ConfigMap)      │    │
│  └─────────────────────────────────────────────────────────┘    │
└────────────┬────────────────────────────┬──────────────────────┘
             │                            │
    ┌────────▼────────┐         ┌────────▼────────┐
    │ Managed Cluster 1│         │ Managed Cluster 2│
    │ ┌──────────────┐ │         │ ┌──────────────┐ │
    │ │ Metrics      │ │         │ │ Metrics      │ │
    │ │ Collector    │ │         │ │ Collector    │ │
    │ ├──────────────┤ │         │ ├──────────────┤ │
    │ │ Prometheus   │ │         │ │ Prometheus   │ │
    │ │ Recording    │ │         │ │ Recording    │ │
    │ │ Rules        │ │         │ │ Rules        │ │
    │ ├──────────────┤ │         │ ├──────────────┤ │
    │ │ Windows VMs  │ │         │ │ Windows VMs  │ │
    │ │ (exporter)   │ │         │ │ (exporter)   │ │
    │ └──────────────┘ │         │ └──────────────┘ │
    └──────────────────┘         └──────────────────┘
```

The metrics collector on each managed cluster reads the allowlist from the hub and forwards matching series. The `cluster` label is automatically injected by the collector, enabling per-cluster filtering at the hub.

## Prerequisites

Before deploying the custom allowlist, confirm:

- **RHACM** with Observability installed and healthy on the hub cluster
- **`MultiClusterObservability` CR** deployed with object storage (S3/MinIO/ODF) configured for Thanos long-term storage
- **BSOD detection policy** deployed on managed clusters via `acm/bsod-risk-policy.yaml` -- this installs the PrometheusRule recording rules and alerts that produce the metrics being forwarded
- **At least one managed cluster** with Windows VMs running `windows_exporter` + `bsod-textfile-collector.ps1` (required for the guest metrics; platform recording rules work without this)
- **`oc` CLI** authenticated to the hub cluster with `cluster-admin` privileges

## Deployment

### Step 1: Verify MCO is healthy

Confirm the Multicluster Observability Operator is running and ready:

```bash
oc get multiclusterobservability observability \
  -o jsonpath='{.status.conditions[*].type}{"\n"}{.status.conditions[*].status}'
```

Expected output should show `Ready True`. If the CR does not exist or is not ready, follow the [ACM Observability installation guide](https://docs.redhat.com/en/documentation/red_hat_advanced_cluster_management_for_kubernetes/2.17/html/observability/index) before proceeding. For another RHACM version, change the version on that page.

### Step 2: Apply the custom metrics allowlist

```bash
oc apply -f acm/observability-metrics-custom-allowlist.yaml
```

This creates (or updates) the `observability-metrics-custom-allowlist` ConfigMap in the `open-cluster-management-observability` namespace. The MCO watches this ConfigMap and propagates the allowlist to all managed cluster metrics collectors.

### Step 3: Wait for metrics collector rollout

The metrics collector pods on each managed cluster will restart to pick up the new allowlist. This typically takes 2-5 minutes. Monitor rollout:

```bash
# On the hub, check the addon status for each managed cluster
oc get managedclusteraddons -A | grep observability

# On a managed cluster (if you have access), watch the collector pod
oc get pods -n open-cluster-management-addon-observability -w
```

### Step 4: Verify metrics are flowing to hub Thanos

Ask the hub's query proxy, which shows each user only the clusters that they may see:

```bash
HOST=$(oc get route rbac-query-proxy -n open-cluster-management-observability -o jsonpath='{.spec.host}')
CA=$(mktemp)
oc get configmap default-ingress-cert -n openshift-config-managed -o jsonpath='{.data.ca-bundle\.crt}' > "$CA"

# The second metric needs windows_exporter on at least one VM
for metric in bsod:cluster_risk_summary:gauge bsod_virtio_driver_outdated; do
  curl -s --cacert "$CA" -H "Authorization: Bearer $(oc whoami -t)" \
    "https://${HOST}/api/v1/query?query=${metric}" | jq '.data.result'
done
rm -f "$CA"
```

### Step 5: Deploy the fleet dashboard (optional)

```bash
# The file names its own namespace, so no -n is needed.
oc apply -f dashboards/bsod-risk-fleet-dashboard-configmap.yaml
```

### Step 6: Verify dashboard renders

Open the ACM Grafana instance (accessible from the ACM console under **Infrastructure > Clusters > Grafana**) and navigate to the BSOD Risk Fleet dashboard. All panels should populate with data from managed clusters within 5-10 minutes of allowlist deployment.

## Validation

Use these PromQL queries on the hub, as in Step 4, to verify each metric category is being forwarded. All queries should return results with a `cluster` label identifying the source managed cluster.

### Platform recording rules

```promql
# Cluster-level risk summary (one series per managed cluster)
bsod:cluster_risk_summary:gauge

# Driver compliance ratio (1.0 = all compliant)
bsod:cluster_driver_compliance:ratio

# CPU model heterogeneity count
bsod:cluster_cpu_model_count:gauge
```

### Per-VM disk latency

```promql
# 1-hour average disk latency by VM and drive
bsod:vmi_disk_latency:avg_1h

# 24-hour average (use for trend analysis)
bsod:vmi_disk_latency:avg_24h
```

### Per-VM risk factors

```promql
# Risk factor count per VM (0-3 range)
bsod:vm_risk_factor_count:gauge

# Hub-side recording rule: active alert count per cluster
bsod:cluster_alert_count:gauge
```

### Guest-level metrics (from `windows_exporter`)

```promql
# Driver outdated flag (1 = outdated, 0 = current)
bsod_virtio_driver_outdated

# VirtIO package version (label value)
bsod_virtio_package_version

# IoTimeoutValue from guest registry
bsod_io_timeout_value

# Crash dump type (0 = disabled; 7 = automatic, the Windows default)
bsod_crashdump_enabled
```

## Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| No BSOD metrics appear on hub Thanos | ConfigMap in wrong namespace or MCO not watching | Verify ConfigMap is in `open-cluster-management-observability` namespace. Check `oc get configmap observability-metrics-custom-allowlist -n open-cluster-management-observability`. |
| Platform recording rules absent on managed cluster | ACM policy not compliant | Run `oc get policy bsod-risk-detection -n open-cluster-management-policies` on the hub. Check `status.compliant` per managed cluster. Remediate non-compliant clusters. |
| Guest metrics (`bsod_virtio_*`) missing | `windows_exporter` or textfile collector not deployed in VM | Verify `windows_exporter` is running in the guest (`Get-Service windows_exporter`). Check textfile collector output in `C:\ProgramData\windows_exporter\textfile\`. See `windows-exporter/README.md`. |
| High cardinality warning from MCO | Too many per-VM disk latency series | For large fleets (500+ VMs), consider forwarding only the cluster-level aggregates (`bsod:cluster_risk_summary:gauge`, `bsod:cluster_driver_compliance:ratio`) and removing per-VM disk latency series from the allowlist. |
| Dashboard shows "No data" for all panels | Thanos Querier datasource misconfigured or `cluster` label missing | Verify the Grafana datasource URL points to the Thanos Querier service. Confirm `cluster` label is present on forwarded metrics: `bsod:cluster_risk_summary:gauge{cluster!=""}`. |
| Metrics appear but with stale timestamps | Metrics collector not restarted after ConfigMap update | Delete the metrics-collector pod on the affected managed cluster to force a restart: `oc delete pod -n open-cluster-management-addon-observability -l component=metrics-collector`. |

## Cardinality Planning

Estimate the number of Prometheus series forwarded per managed cluster based on the Windows VM count. Use this table to assess the impact on hub Thanos storage and query performance.

| Windows VMs per cluster | Cluster rules | Disk latency (3 disks per VM) | Risk and guest metrics | Total series (approx.) |
|------------------------:|---------------:|-----------------------------------:|------------------:|-----------------------:|
| 10                      | 3              | 180                                | 80                | ~260                   |
| 50                      | 3              | 900                                | 400               | ~1,300                 |
| 100                     | 3              | 1,800                              | 800               | ~2,600                 |
| 500                     | 3              | 9,000                              | 4,000             | ~13,000                |

Notes:

- Platform recording rules (`bsod:cluster_risk_summary:gauge`, `bsod:cluster_driver_compliance:ratio`, `bsod:cluster_cpu_model_count:gauge`) produce exactly 3 series per cluster regardless of VM count.
- Six latency metrics per disk: read, write and the worse of both, each for 1 and 24 hours. The table assumes 3 disks per VM.
- Per-VM risk/guest metrics count assumes `windows_exporter` + `bsod-textfile-collector.ps1` deployed on all Windows VMs (8 series per VM: 7 guest metrics + 1 risk factor count).
- The hub-side recording rule `bsod:cluster_alert_count:gauge` adds 1 series per managed cluster.
- For fleets exceeding 500 Windows VMs per cluster, consider removing per-VM disk latency from the allowlist and relying on the recording-rule aggregates only.

## Which Metrics Collector Do You Use?

| Collector | How to recognise it | What to do |
|-----------|---------------------|------------|
| Metrics collector (default) | Pod `metrics-collector-deployment-*` in `open-cluster-management-addon-observability` on the managed cluster | Follow this guide |
| Multicluster observability add-on (optional) | `spec.capabilities.platform.metrics` is set in the `MultiClusterObservability` resource | RHACM no longer uses this list. Convert it |

To convert the list for the add-on, use the `allowlist-migration` tool as described in
[Migrate custom allowlist](https://docs.redhat.com/en/documentation/red_hat_advanced_cluster_management_for_kubernetes/2.17/observe-obs_migrate_allowlist_mcoa).
It creates a `ScrapeConfig` and a `PrometheusRule`. We have not tested this. The alert policy and the
fleet dashboard stay the same.

## Security Considerations

- **Read-only data**: All forwarded metrics are observability data (counters, gauges, ratios). No credentials, secrets, or personally identifiable information is included in any BSOD detection metric.
- **Label values**: Guest-level metrics include driver version strings and registry values sourced from Windows VMs. These are sanitized by `bsod-textfile-collector.ps1` (escaped via `ConvertTo-EscapedPrometheusLabelValue`) before export.
- **Network path**: Metrics flow from managed cluster Prometheus to hub Thanos Receive over the ACM addon communication channel, which uses mutual TLS by default.
- **RBAC**: The custom allowlist ConfigMap requires `cluster-admin` on the hub cluster to create or modify. Managed cluster metrics collectors run with their own ServiceAccount scoped to the addon namespace.
- **No write-back**: The hub cannot push configuration or execute commands on managed clusters through the observability channel. It is strictly a pull/forward mechanism for metrics.
