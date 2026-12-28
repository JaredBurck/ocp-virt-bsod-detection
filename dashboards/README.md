# Grafana Dashboard Deployment Guide for BSOD Detection

## Overview

This guide covers deploying BSOD Risk Grafana dashboards on OpenShift. Two dashboards are available:

1. **BSOD Risk Overview** -- single-cluster view of `BSODRisk_*` alerts, per-VM risk heatmaps, fleet readiness, storage latency trends, memory pressure, and VirtIO driver distribution
2. **BSOD Risk Fleet Overview** -- multi-cluster ACM hub view aggregating risk scores, driver compliance, and firing alerts across managed clusters

Three deployment methods are available:

1. **Grafana Operator v5** (recommended) -- full-featured Grafana with OpenShift OAuth, persistent dashboards, and operator-managed lifecycle
2. **OCP Console ConfigMap** -- no operator required, a simpler version that the OpenShift console draws itself
3. **ACM Observability ConfigMap** -- for multi-cluster fleet dashboard on the ACM hub (uses ACM's Grafana instance)

A fourth, optional way is Perses, the dashboards of the Cluster Observability Operator (COO 1.5+). It needs neither Grafana nor RHACM. Both dashboards are ready to apply in `coo/`; see step 3 of A2 in [coo/README.md](../coo/README.md). They are generated from the JSON files in this directory.

## Components

| File | Purpose |
|------|---------|
| `grafana.yaml` | Grafana Operator installation: Namespace, Subscription, ServiceAccount, Secrets, PVC, Grafana instance with oauth-proxy |
| `bsod-risk-grafanadashboard-cr.yaml` | GrafanaDashboard CR (for Grafana Operator) |
| `bsod-risk-dashboard-configmap.yaml` | ConfigMap with the console version (converted, see [Method 2](#method-2-ocp-console-configmap)) |
| `bsod-risk-overview.json` | Raw single-cluster dashboard JSON (source of truth -- see [Keeping JSON and YAML in Sync](#keeping-json-and-yaml-in-sync)) |
| `bsod-risk-fleet-overview.json` | Raw multi-cluster fleet dashboard JSON (source of truth for the fleet ConfigMap) |
| `bsod-risk-fleet-dashboard-configmap.yaml` | Fleet dashboard ConfigMap for ACM Observability Grafana (`open-cluster-management-observability` namespace) |

## Prerequisites

Before deploying, confirm:

- cluster-admin or equivalent RBAC
- `community-operators` CatalogSource available (verify: `oc get catalogsource -n openshift-marketplace`)
- PrometheusRule alerts deployed (`alerts/bsod-risk-prometheusrules.yaml` and `alerts/bsod-risk-guest-alerts.yaml`)
- Recording rules deployed (`alerts/bsod-risk-recording-rules.yaml`) -- required for latency trend, CPU heterogeneity, and risk factor panels
- For guest-metric panels (pagefile pressure, driver versions): `windows_exporter` deployed in Windows VMs (see `windows-exporter/README.md`)

## Dashboard Panels (Single-Cluster)

The **Namespace** and **VM** dropdowns work on every panel that shows VMs. Node, cluster and rule
panels always show the whole cluster.

The page answers three questions from top to bottom: can I trust it, what needs attention, and are
the VMs configured safely? The sections below them are collapsed and hold the details. Charts show
only the 20 highest VMs; choose a VM in the dropdown to see another one.

| Section | Panel | Data Source |
|---------|-------|-------------|
| 1. Monitoring Status | Rules Installed | `prometheus_rule_group_rules` for the two alert groups and the recording rules |
| 1. Monitoring Status | Running Windows VMs | `kubevirt_vmi_info` (running, Windows), split by whether windows_exporter reports from inside |
| 2. What Needs Attention? | Total Firing Alerts | `ALERTS` count for VMs, nodes and the cluster |
| 2. What Needs Attention? | Firing Alerts by Severity | `ALERTS` counted by `severity` label |
| 2. What Needs Attention? | VMs: Running and With Alerts | `kubevirt_vmi_info{phase="running"}` + `ALERTS` of VMs |
| 2. What Needs Attention? | VMs That Cannot Live-Migrate | `kubevirt_vmi_info{evictable="false"}` |
| 2. What Needs Attention? | Problems and What to Do | `ALERTS` table with severity, VM, problem, what to do, KCS link and node |
| 3. Gate Audit | Last Gate Audit | `bsod_evidence_exporter_last_collection_timestamp_seconds` (`exporter/`) |
| 3. Gate Audit | Gate Results by VM | `bsod_vm_risk_tier` and `bsod_vm_finding_count` (`exporter/`) |
| Alerts by VM, Namespace and Node | Per-VM Active BSOD Alerts | `ALERTS` of VMs (label `name` or `vm_name`) counted by VM |
| Alerts by VM, Namespace and Node | VMs with Active Alerts by Namespace | `ALERTS` VM-scoped count by `namespace` |
| Alerts by VM, Namespace and Node | Node and Cluster Alerts | `ALERTS` without a VM, counted by `node` (or `instance`); others count as `cluster-wide` |
| Drivers and Windows Settings | VirtIO Driver Versions by VM (windows_exporter) | `bsod_virtio_package_version` with a status, and the driver build from `bsod_virtio_driver_version` (windows_exporter textfile collector) |
| Drivers and Windows Settings | Windows Settings by VM | `bsod_crashdump_enabled`, `bsod_io_timeout_value`, `bsod_qga_service_running`, `windows_system_boot_time_timestamp_seconds` |
| Drivers and Windows Settings | Windows VMs Not Monitored From Inside | `kubevirt_vmi_info` without `bsod_virtio_package_version` |
| Live Migration and CPU Types | VMs That Block Node Maintenance | `kubevirt_vmi_info{evictable="false"}` |
| Live Migration and CPU Types | Node CPU Vendor Distribution | `kube_node_labels` with KubeVirt `cpu-vendor` labels (OCP 4.14+ default) |
| Live Migration and CPU Types | Different CPU Types in the Cluster | `bsod:cluster_cpu_model_count:gauge` (recording rule) |
| Storage Latency | VM Disk Latency (avg per I/O, slower of read and write) | `kubevirt_vmi_storage_{read,write}_times_seconds_total` / `kubevirt_vmi_storage_iops_{read,write}_total` |
| Storage Latency | Storage Latency Trend (1h / 24h ratio, worst direction) | `bsod:vmi_disk_latency:worst_1h` / `bsod:vmi_disk_latency:worst_24h` (recording rules) |
| Memory and CPU Use | VM Memory Utilization (Guest / Domain) | `kubevirt_vmi_memory_used_bytes` / `kubevirt_vmi_memory_domain_bytes` |
| Memory and CPU Use | Pagefile Pressure (windows_exporter) | `windows_pagefile_limit_bytes` - `windows_pagefile_free_bytes` (windows_exporter) |
| Memory and CPU Use | Guest CPU Utilization (windows_exporter) | `windows_cpu_time_total` (windows_exporter built-in `cpu` collector) |
| Memory and CPU Use | Guest Physical Memory Utilization (windows_exporter) | `windows_memory_physical_free_bytes` / `windows_memory_physical_total_bytes` (windows_exporter built-in `memory` collector) |
| Crashes and Risk Factors | Guest Monitoring Reachable (1 = yes, 0 = no) | `up{job=~"bsod-windows-exporter.*"}` + `BSODRisk_GuestUnexpectedRestart` alerts |
| Crashes and Risk Factors | Per-VM Risk Factor Count | `bsod:vm_risk_factor_count:gauge` (recording rule) |

The texts in "Problems and What to Do" are value mappings of that panel, keyed by the alert name.
`validate-dashboard-configmap.py` fails if an alert has no text.

## Method 1: Grafana Operator (Recommended)

### Step 1: Prepare the Manifest

The manifest installs the newest version of the Grafana Operator that your OCP release offers. We tested 5.26.0
with Grafana 13.2 on OCP 5.0. Version 5.26.0 needs OCP 4.19; older releases get an older version.

**If the Grafana Operator is already installed for all namespaces** (`oc get csv -A | grep grafana-operator`),
delete the `OperatorGroup` and the `Subscription` from your copy of the manifest. A second
subscription conflicts with the first one.

```bash
ROUTE=bsod-grafana-route-grafana.$(oc get ingresses.config cluster -o jsonpath='{.spec.domain}')
COOKIE_SECRET=$(python3 -c "import secrets; print(secrets.token_urlsafe(24))")
sed "s|<GRAFANA_ROUTE>|$ROUTE|; s|<COOKIE_SECRET>|$COOKIE_SECRET|" dashboards/grafana.yaml > my-grafana.yaml

oc create namespace grafana
oc create secret generic grafana-admin-credentials -n grafana \
  --from-literal=admin-user=admin \
  --from-literal=admin-password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
```

Grafana does not start without the Secret `grafana-admin-credentials`. Do not commit `my-grafana.yaml`:
it contains the cookie secret.

**Authentication model:** Normal users authenticate via OpenShift OAuth through the `oauth-proxy` sidecar (`disable_login_form: "true"`) and are auto-provisioned with the `Viewer` org role. They never see or need the admin password. The `admin_user`/`admin_password` pair is only a local break-glass credential for direct Grafana API/CLI access. To grant a specific user `Admin` rights, use the Grafana UI (Administration > Users) or API -- do not change `auto_assign_org_role` back to `Admin` fleet-wide.

### Step 2: Apply the Grafana Stack

The manifest contains both the OLM Subscription and the Grafana CR. Because OLM needs time to install the operator and register CRDs, a single `oc apply` fails on the Grafana CR with *"no matches for kind Grafana"*. Apply in two phases:

```bash
# Phase 1: Create namespace, operator subscription, RBAC, secrets, PVC
oc apply -f my-grafana.yaml || true

# Phase 2: Wait for the Grafana CRD, then re-apply to create the Grafana CR
oc wait --for=condition=Established \
  crd/grafanas.grafana.integreatly.org --timeout=120s
oc apply -f my-grafana.yaml
```

This creates:

1. `grafana` Namespace
2. OperatorGroup + Subscription (installs Grafana Operator via OLM)
3. ServiceAccount with OAuth redirect annotation
4. `grafana-sa-token` Secret (long-lived SA token, auto-populated by OCP)
5. `grafana-proxy-cookie` Secret (session cookie for oauth-proxy)
6. ClusterRoleBinding granting `cluster-monitoring-view` to the SA
7. PersistentVolumeClaim for Grafana database (persists datasource config across restarts)
8. Grafana instance with oauth-proxy sidecar + PVC mount

### Step 3: Connect Grafana to the Cluster Metrics

```bash
oc wait --for=condition=Available deploy/bsod-grafana-deployment -n grafana --timeout=180s

secret() { oc get secret "$1" -n grafana -o json | jq -r --arg k "$2" '.data[$k] | @base64d'; }

# Password and token go through stdin, so they do not show up in a process list
grafana_api() {  # grafana_api <path> [JSON to send]
  { printf 'silent\nshow-error\nurl = "http://localhost:3000%s"\n' "$1"
    printf 'user = "admin:%s"\n' "$(secret grafana-admin-credentials admin-password)"
    [ -z "${2:-}" ] || printf 'header = "Content-Type: application/json"\ndata = %s\n' "$(jq -c '@json' <<<"$2")"
  } | oc exec -i -n grafana deploy/bsod-grafana-deployment -c grafana -- curl -K -
}

grafana_api /api/datasources "$(jq -n \
  --arg token "Bearer $(secret grafana-sa-token token)" \
  --arg ca "$(oc get configmap openshift-service-ca.crt -n grafana -o json | jq -r '.data["service-ca.crt"]')" \
  '{name: "Prometheus", type: "prometheus", access: "proxy", isDefault: true,
    url: "https://thanos-querier.openshift-monitoring.svc.cluster.local:9091",
    jsonData: {httpHeaderName1: "Authorization", timeInterval: "30s", tlsAuthWithCACert: true},
    secureJsonData: {httpHeaderValue1: $token, tlsCACert: $ca}}')"
```

The answer contains `Datasource added`. Grafana checks the certificate of the metrics service with the
cluster's own service CA, so do not turn verification off with `tlsSkipVerify`.

**Why not use the GrafanaDatasource CR?** The Grafana Operator v5's `valuesFrom` mechanism for `secureJsonData` is broken -- it reports success but does not inject the Bearer token into Grafana's database. The API-based approach with the PVC-backed database ensures the token persists across pod restarts.

### Step 4: Deploy the Dashboard

```bash
oc apply -f dashboards/bsod-risk-grafanadashboard-cr.yaml
```

### Step 5: Verify

```bash
# "Dashboard was successfully applied"
oc get grafanadashboard bsod-risk-overview -n grafana -o jsonpath='{.status.conditions[0].message}{"\n"}'

# "Successfully queried the Prometheus API" (grafana_api comes from Step 3)
grafana_api "/api/datasources/uid/$(grafana_api /api/datasources | jq -r '.[0].uid')/health"

# Get the dashboard URL
oc get route bsod-grafana-route -n grafana -o jsonpath='https://{.spec.host}/d/bsod-risk-overview'
```

### Step 6: Verify Data Flow

After Step 5 confirms the datasource is configured, verify that Prometheus has the metrics the dashboard expects. Empty panels usually indicate a missing prerequisite, not a datasource problem.

```bash
# Hypervisor metrics (should return data if any VMIs are running)
oc exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- \
  curl -sg 'http://localhost:9090/api/v1/query?query=count(kubevirt_vmi_info)' \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('kubevirt_vmi_info:', r['data']['result'])"

# Alert metrics (empty result is normal if no alerts are firing)
oc exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- \
  curl -sg 'http://localhost:9090/api/v1/query?query=count(ALERTS{alertname=~"BSODRisk_.*"})' \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('BSODRisk alerts:', r['data']['result'])"

# Recording rules (empty means recording rules not deployed or not yet evaluated)
oc exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- \
  curl -sg 'http://localhost:9090/api/v1/query?query=bsod:cluster_cpu_model_count:gauge' \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('CPU heterogeneity:', r['data']['result'])"

# Guest metrics -- only present if windows_exporter is deployed and scraped
oc exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- \
  curl -sg 'http://localhost:9090/api/v1/query?query=count(bsod_virtio_driver_version)' \
  | python3 -c "import sys,json; r=json.load(sys.stdin); print('virtio driver metrics:', r['data']['result'])"
```

If any check returns an unexpected empty result, see the Troubleshooting table below for the matching panel.

## Method 2: OCP Console ConfigMap

For clusters without Grafana. The console draws the dashboard itself:

```bash
oc apply -f dashboards/bsod-risk-dashboard-configmap.yaml
```

The dashboard appears under **Observe > Dashboards**. The console reads dashboards only from the
namespace `openshift-config-managed`, and only with the label `console.openshift.io/dashboard: "true"`.

The console is not Grafana and draws only a few old panel types. `scripts/lib/console_dashboard.py`
therefore converts the dashboard. The queries are the same, but there are differences:

- "Problems and What to Do" shows the alert names, without our explanations and links. Read them in
  **Observe > Alerting**.
- Tables have no colors, and show codes that the column header explains.
- Panels with one tile per VM, namespace or node are tables.

## Method 3: ACM Fleet Dashboard (Multi-Cluster)

For ACM hub clusters with `open-cluster-management-observability` deployed, the fleet dashboard aggregates BSOD risk data across all managed clusters via Thanos Querier.

**Prerequisites (in addition to the general prerequisites above):**

- RHACM with Observability enabled
- BSOD PrometheusRules and recording rules deployed on each managed cluster
- Thanos Querier aggregating metrics from managed clusters

### Deploy to ACM Observability Grafana

```bash
oc apply -f dashboards/bsod-risk-fleet-dashboard-configmap.yaml
```

This deploys the fleet dashboard ConfigMap to `open-cluster-management-observability` with the `grafana-custom-dashboard: "true"` label. ACM's Grafana instance discovers it automatically.

The OpenShift console cannot show this dashboard: it reads only the metrics of its own cluster.

### Fleet Dashboard Panels

Every panel honors the Cluster dropdown (`cluster=~"${cluster:regex}"`). All expands to `.*`. The list
comes from `bsod:cluster_alert_count:gauge`, which every managed cluster sends once the metrics list is
applied, even without the BSOD rules. RHACM gets new data every 5 minutes.

| Section | Panel | Data Source |
|---------|-------|-------------|
| 1. Fleet Overview | Clusters With BSOD Rules | clusters with and without `bsod:cluster_risk_summary:gauge` |
| 1. Fleet Overview | Running Windows VMs | `kubevirt_vmi_info`; monitored: `bsod:vm_risk_factor_count:gauge` |
| 1. Fleet Overview | Firing Alerts | `ALERTS{alertname=~"BSODRisk_.*"}`, critical and warning |
| 1. Fleet Overview | Average Risk Score per VM | average of `bsod:vm_risk_factor_count:gauge` (0-3) |
| 1. Fleet Overview | Current virtio-win Driver | `bsod_virtio_driver_outdated` of all VMs with a known driver version |
| 2. Which Cluster Needs Attention? | Clusters | one row per cluster: rules, alerts, Windows VMs, risk score, driver, CPU types, slowest disk |
| 3. What Is Wrong and What to Do? | Problems and What to Do | `ALERTS` by cluster and alert, with the texts of the BSOD Risk Overview |
| 4. Which VMs Are at Risk? | Windows VMs With the Highest Risk Score | the 50 highest `bsod:vm_risk_factor_count:gauge`, with driver, disk timeout and crash dump |
| 5. Slow Storage | Slow Disks (0.5 seconds or more per read or write) | `bsod:vmi_disk_latency:worst_1h >= 0.5` |

The columns Problem, What to Do and KCS are a copy from `bsod-risk-overview.json`. CI fails if they differ.

## Architecture

```
┌─────────────────────────────┐
│   Grafana (oauth-proxy)      │
│   namespace: grafana         │
│                              │
│  ┌─────────────────────────┐ │
│  │ PVC: grafana-data (1Gi) │ │    Persists datasource config
│  │ -> /var/lib/grafana      │ │    (Bearer token survives restarts)
│  └─────────────────────────┘ │
│                              │
│  ┌─────────────────────────┐ │
│  │ Prometheus Datasource   │ │
│  │ -> Thanos Querier       │─┼──> thanos-querier.openshift-monitoring.svc:9091
│  │    (Bearer token)       │ │       │
│  └─────────────────────────┘ │       │
│                              │       ▼
│  ┌─────────────────────────┐ │   ┌────────────────────┐
│  │ GrafanaDashboard CR     │ │   │ Prometheus          │
│  │ bsod-risk-overview      │ │   │ (platform + user)   │
│  └─────────────────────────┘ │   │                     │
└─────────────────────────────┘   │ ┌─────────────────┐ │
                                   │ │ PrometheusRules  │ │
                                   │ │ BSODRisk_*       │ │
                                   │ └─────────────────┘ │
                                   │                     │
                                   │ ┌─────────────────┐ │
                                   │ │ ServiceMonitor   │ │
                                   │ │ windows-exporter │ │
                                   │ └────────┬────────┘ │
                                   └──────────┼──────────┘
                                              │
                                              ▼
                                   ┌──────────────────────┐
                                   │ Per-VM Services       │
                                   │ bsod-test namespace   │
                                   │ -> virt-launcher:9182 │
                                   │ -> windows_exporter   │
                                   └──────────────────────┘
```

## Authentication Flow

The Grafana instance uses the standard OpenShift oauth-proxy pattern:

1. User accesses the Grafana Route (HTTPS, reencrypt TLS)
2. `oauth-proxy` sidecar intercepts and redirects to OpenShift OAuth
3. User authenticates with OpenShift credentials
4. `oauth-proxy` passes `X-Forwarded-User` header to Grafana
5. Grafana's `auth.proxy` trusts the header and auto-creates the user with the `Viewer` org role

The datasource authenticates to Thanos Querier using the `grafana-sa` ServiceAccount token via a custom `Authorization` HTTP header. The SA has `cluster-monitoring-view` ClusterRole, granting read access to all Prometheus metrics.

## Keeping JSON and YAML in Sync

The `bsod-risk-overview.json` and `bsod-risk-fleet-overview.json` files are the sources of truth. All deployment YAML files embed copies of this JSON inline. After editing either JSON file, regenerate all artifacts with a single command:

```bash
./scripts/generate-dashboard-artifacts.sh
```

This regenerates:

1. `dashboards/bsod-risk-dashboard-configmap.yaml` (OCP Console, converted by `scripts/lib/console_dashboard.py`)
2. `dashboards/bsod-risk-grafanadashboard-cr.yaml` (Grafana Operator)
3. Dashboard section in `acm/bsod-risk-policy.yaml` (ACM, the same console version)
4. `dashboards/bsod-risk-fleet-dashboard-configmap.yaml` (MCO Grafana, byte-identical embed)
5. `coo/perses-bsod-risk-overview.yaml` and `coo/perses-bsod-risk-fleet-overview.yaml` (Perses, converted by `scripts/lib/perses_dashboard.py`)

The script stops if a panel has no console version: add a rule to `scripts/lib/console_dashboard.py`.
CI converts the dashboard again and fails if a file differs.

**Do not edit the YAML files directly** -- they will be overwritten on the next script run. Always edit the source JSON, then run the script.

## Troubleshooting

| Issue | Resolution |
|-------|-----------|
| Dashboard shows "Unauthorized" or no data | Datasource token not injected. Re-run Step 3 to create the datasource via the API. The PVC ensures this only needs to be done once. |
| `secureJsonFields` is empty `{}` | The Bearer token was not injected during datasource creation. Delete the datasource via Grafana API and re-run Step 3. |
| New Grafana pod stays in `ContainerCreating` while the old one runs | The volume can be attached to only one node. Manifests up to v0.37.0 started the new pod before they stopped the old one. Prepare the current `dashboards/grafana.yaml` as in Step 1, with the same cookie secret, and apply it again. |
| Grafana pod CrashLoopBackOff | Verify `<COOKIE_SECRET>` placeholder was replaced in `grafana-proxy-cookie` Secret. Verify `<GRAFANA_ROUTE>` was replaced in the Grafana CR, and that the `grafana-admin-credentials` Secret exists. |
| `no matches for kind "Grafana"` on first apply | Expected -- OLM has not registered CRDs yet. Wait for CRD and re-apply (see Step 2 two-phase instructions). |
| Driver Compliance shows no value | **Correct, not a fault.** `bsod:cluster_driver_compliance:ratio` is absent when *no* VM reports a virtio-win package version: the windows_exporter textfile collector is not deployed anywhere yet, or the guests only have build numbers, for example after MTV installed the drivers. Distinguish three states: **no value** = nothing assessed; **`0`** = every reporting VM is outdated; **`1`** = every reporting VM is compliant. |
| Operator not installing | Verify `community-operators` CatalogSource is healthy: `oc get catalogsource -n openshift-marketplace`. |
| The CSV of `grafana-operator` shows `Failed` / `TooManyOperatorGroups` in Installed Operators | Happens when the Grafana Operator was already installed in this namespace before applying `grafana.yaml` (e.g. via the console UI), which auto-creates its own `OperatorGroup` -- this file's `OperatorGroup` becomes a second one in the same namespace, and OLM can't auto-resolve CSV scope with two present. Check `oc get operatorgroup -n grafana`; if there are two, `oc delete operatorgroup grafana-operator-group -n grafana` (the one this file creates) and confirm `oc get csv -n grafana` returns to `Succeeded`. The running Grafana instance/pods are not affected by this while it's happening -- only OLM's CSV reconciliation is. |
| Dashboard not appearing | Verify GrafanaDashboard CR's `instanceSelector` matches the Grafana instance labels (`dashboards: bsod-grafana`). If pod restarted, delete and re-apply the GrafanaDashboard CR. |
| Guest-metric panels empty | Deploy `windows_exporter` with the BSOD textfile collector inside Windows VMs. See `windows-exporter/README.md`. |
| Storage latency panels empty | Deploy recording rules: `oc apply -f alerts/bsod-risk-recording-rules.yaml`. The 24h baseline needs 24h of data before showing results. |
| CPU panel shows "Recording rules not installed" | Deploy recording rules: `oc apply -f alerts/bsod-risk-recording-rules.yaml`. Verify with: `oc exec -n openshift-monitoring prometheus-k8s-0 -c prometheus -- curl -sg 'http://localhost:9090/api/v1/query?query=bsod:cluster_cpu_model_count:gauge'`. |
| Risk Factor Count panel empty | Deploy recording rules and verify `windows_exporter` metrics are being scraped. The recording rule `bsod:vm_risk_factor_count:gauge` depends on guest-side metrics. |
| VM variable dropdown empty | The variable queries `label_values(kubevirt_vmi_info, name)` which requires running VMs. Verify VMIs are up: `oc get vmi -A`. |
| ConfigMap dashboard not visible in OCP console | Verify the ConfigMap is in `openshift-config-managed` namespace and has the `console.openshift.io/dashboard: "true"` label. |
| Fleet dashboard empty on ACM hub | Verify `bsod:cluster_risk_summary:gauge` recording rule is deployed on managed clusters and metrics are flowing to the hub's Thanos Querier. |
