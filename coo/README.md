# Cluster Observability Operator (COO) Integration Guide for BSOD Detection

## Overview

The Cluster Observability Operator (COO) is an **optional** Red Hat OpenShift Operator -- optional in exactly the same sense as [RHACM](../acm/README.md) and [`windows_exporter`](../windows-exporter/README.md) are optional in this framework. Nothing in `alerts/`, `dashboards/`, or `scripts/` depends on COO. It is documented here because it adds console-native capabilities that are directly useful for BSOD triage without requiring the Grafana Operator stack (`dashboards/grafana-5.24.0.yaml`) or a second offline-analysis pass.

**COO has two genuinely independent halves relevant to this framework, and only one of them has anything to do with RHACM:**

| | Applies to | Requires RHACM? |
|---|---|:---:|
| **[Part A -- Single-Cluster](#part-a-single-cluster-capabilities-no-rhacm-required)** | Any individual OCP Virt cluster running the `alerts/` `BSODRisk_*` `PrometheusRule` CRs | **No** |
| **[Part B -- Multi-Cluster / RHACM](#part-b-multi-cluster--rhacm-integration)** | The RHACM **hub** cluster, on top of the MCO deployment in `acm/observability-deploy-guide.md` | **Yes** |

If you do not run RHACM, Part A is the entire relevant scope of this document -- skip Part B entirely. If you do run RHACM, Part B is additive on top of Part A; it does not replace it, and it must be deployed on the hub, not on managed clusters.

COO does **not** replace the Cluster Monitoring Operator (CMO), the platform Prometheus/Alertmanager stack the `BSODRisk_*` `PrometheusRule` CRs in `alerts/` already depend on, or the ACM governance policy in `acm/`. It runs alongside all of them.

> **Confidence tier for this document:** All version numbers, CRD schemas, and YAML examples below are sourced directly from Red Hat's official COO documentation and RHSA/RHBA errata (cited in [Reference Links](#reference-links)) -- treat those as [KCS-VALIDATED]-equivalent for the *product facts*. The specific *integration recipes* connecting COO to this framework's existing alerts/dashboards/ACM artifacts (Parts A and B below) differ: the Perses data sources and dashboards and the troubleshooting panel ran on live clusters with COO 1.5.4 to 1.5.8. The RHACM alert view and incident detection (Part B) are **[UNVALIDATED]**.

## Current Version

We used COO 1.5.4 to 1.5.8 on live clusters. For the newest version, see the release notes in [Reference Links](#reference-links). COO 1.5's headline feature is **general availability of the Red Hat build of Perses** and **general availability of the `MonitoringStack` CRD** (previously Technology Preview -- tracked upstream as `COO-1742`). Everything in this guide targets 1.5.x; where a capability requires a different minimum COO or OCP version, it is called out explicitly in [Version Dependency Matrix](#version-dependency-matrix).

### Before You Upgrade to COO 1.5.7 or Later

From 1.5.7 on, COO checks extra permissions when someone creates, changes or deletes some of its resources.
The built-in `admin` and `edit` roles are no longer enough for that. The release notes name the role families
`coo-monitoringstack-*`, `coo-servicemonitor-*` and `coo-observabilityinstaller-*`.

- **Before the upgrade**, bind the users, groups and service accounts that edit these resources to the
  matching editor ClusterRole in each namespace. The roles do not allow deleting; grant that separately.
- Existing resources, running workloads and read access are not affected.
- The files in this directory do not contain these resources. The release notes do not name Perses
  dashboards or `UIPlugin`. We installed our files only as cluster administrator, so we have not tested
  the new roles.

List the roles with `oc get clusterrole | grep ^coo-`.

COO is **not** the same project as the community `grafana-operator` used in `dashboards/grafana-5.24.0.yaml` (OperatorHub `grafana-operator`, upstream `integreatly-org/grafana-operator`). They are independent operators that can coexist; see [How This Fits With the Rest of the Framework](#how-this-fits-with-the-rest-of-the-framework) for when to prefer one over the other.

## How This Fits With the Rest of the Framework

```
Layer 3: PrometheusRule Alerts (alerts/)
  BSODRisk_* alerts, evaluated by platform Prometheus (CMO-managed)
  in openshift-cnv/openshift-monitoring -- UNCHANGED by anything below
                    |
                    | (every cluster, RHACM or not)
                    v
  +---------------------------------------------------------------+
  |  PART A -- single-cluster, no RHACM required                  |
  |                                                                |
  |  Grafana Operator          Cluster Observability Operator     |
  |  (dashboards/, optional)   (coo/, this dir, optional)         |
  |  full Grafana +            - TroubleshootingPanel (Korrel8r)  |
  |  oauth-proxy renders         signal correlation for a firing  |
  |  bsod-risk-*.json            BSODRisk_* alert                 |
  |                             - Perses dashboards: alt. to the  |
  |                               Grafana Operator, same JSON     |
  +---------------------------------------------------------------+
                    |
                    | (only if RHACM is also deployed)
                    v
  +---------------------------------------------------------------+
  |  PART B -- hub cluster only, requires RHACM + MCO              |
  |                                                                |
  |  ACM Policy (acm/)  -->  MCO (acm/observability-deploy-guide.md)
  |  distributes alerts/    Thanos federation on the hub          |
  |  fleet-wide                       |                           |
  |                                   v                           |
  |                     COO Monitoring UIPlugin (coo/, this dir)  |
  |                     RHACM alert view + incident detection,    |
  |                     reads FROM the MCO endpoints above         |
  +---------------------------------------------------------------+
```

The important relationship to understand for Part B: **COO's RHACM alert integration is built on top of the MCO deployment already documented in `acm/README.md`'s "Multi-Cluster Observability" section, not a replacement for it.** The `UIPlugin`'s `spec.monitoring.acm.alertmanager.url` and `thanosQuerier.url` point at the exact `open-cluster-management-observability` namespace Services that `acm/observability-deploy-guide.md` Steps 1-5 already stand up. If you have not deployed MCO, [Part B](#part-b-multi-cluster--rhacm-integration) has nothing to talk to.

## Prerequisites

Before deploying anything in this directory, confirm:

- OpenShift Container Platform 4.15+ (4.19+ if you want the troubleshooting panel -- see the version matrix below)
- `cluster-admin` access (`oc whoami`)
- The `redhat-operators` `CatalogSource`: `oc get catalogsource -n openshift-marketplace`
- COO installed (see [Installation](#installation) below) -- required for both Part A and Part B
- **Part B only:** MCO already deployed on the hub per `acm/observability-deploy-guide.md` (Steps 1-5)

## Version Dependency Matrix

COO's feature availability is gated by **both** the COO version and the OCP version -- a newer COO does not unlock a feature on an older OCP release. This table is reproduced from Red Hat's official COO release notes (see [Reference Links](#reference-links)):

| COO Version | OCP Version | Distributed Tracing | Logging | Troubleshooting Panel (Part A) | RHACM Alerts (Part B) | Incident Detection (Part B) |
|---|---|:---:|:---:|:---:|:---:|:---:|
| 1.1+ | 4.12 - 4.14 | Yes | Yes | No | No | No |
| 1.1+ | 4.15 | Yes | Yes | No | Yes | No |
| 1.1+ | 4.16 - 4.18 | Yes | Yes | No | Yes | No |
| 1.2+ | 4.19+ | Yes | Yes | Yes | Yes | Yes |

We ran Perses and the troubleshooting panel on OCP 5.0 with COO 1.5.5. For newer OCP releases, check the
release notes.

Additional version-specific gates relevant to this framework:

| Feature | Part | Minimum COO | Minimum OCP | Notes |
|---|---|---|---|---|
| `MonitoringStack` CRD as GA (not Technology Preview) | A | 1.5.0 | 4.12+ | Was Technology Preview through COO 1.4 (`COO-1742`) |
| Red Hat build of Perses (GA) | A | 1.5.0 | 4.15+ | Technology Preview in COO 1.4; requires the `monitoring` UIPlugin with `spec.monitoring.perses.enabled: true` |
| Perses dashboards reconciling correctly after a 1.2 upgrade | A | 1.5.1 | -- | An old version label matcher left over from the COO 1.2 upgrade could leave Perses dashboards unavailable; fixed in 1.5.1 |
| Troubleshooting panel does not include RHACM's `managed_cluster` label in Korrel8r queries (only relevant if RHACM/Part B is *also* installed on the same cluster) | A | 1.4+ | -- | Earlier versions send `managed_cluster` to Korrel8r, which cannot resolve it, so the correlation graph silently renders empty |
| RHACM alert integration surviving operator upgrades | B | 1.2.2+ | -- | COO 1.2.0 -> 1.2.1 upgrades could silently empty the `UIPlugin` spec, losing RHACM/Perses/incident config (fixed 1.2.2; re-broken and re-fixed once more before 1.5, per COO-1051/COO-1062) -- if you are running an older COO and the `UIPlugin` shows only `type:` with no nested config after an upgrade, recreate it |
| `clusterHealthAnalyzer.enabled` (incident detection) replaces `incidents.enabled` | B | 1.4+ | 4.19+ | `incidents.enabled` still works during the deprecation window; new deployments should use `clusterHealthAnalyzer` |

**Practical implication for this framework:** on OCP 4.16-4.18 you get Part B (RHACM alert visibility) if you run RHACM, but not the Part A troubleshooting panel -- that needs 4.19+ regardless of RHACM. Perses (also Part A) needs COO 1.5+ and OCP 4.15+ regardless of how new your OCP is or whether RHACM is present.

## Installation

### Step 1: Subscribe to the Operator

Skip this step if COO is already installed (`oc get csv -A | grep cluster-observability`). If it runs in
another namespace, use that one in the commands below.

```bash
oc apply -f coo/subscription.yaml
```

This creates the `openshift-cluster-observability-operator` namespace, an `OperatorGroup`, and a `Subscription` on the `stable` channel. COO installs and manages the Perses Operator and its CRDs (`PersesDashboard`, `PersesDatasource`, `PersesGlobalDatasource`) automatically -- no separate Perses subscription is needed. This step is identical whether you only need Part A or also plan to deploy Part B.

Enable cluster monitoring integration for the operator's own namespace (required for Part B's incident detection to receive alert data; harmless if you only use Part A):

```bash
oc label namespace openshift-cluster-observability-operator openshift.io/cluster-monitoring=true
```

### Step 2: Verify

```bash
oc get csv -n openshift-cluster-observability-operator
oc get pods -n openshift-cluster-observability-operator
# Expect a cluster-observability-operator pod and a perses-operator pod, both Running
```

---

## Part A: Single-Cluster Capabilities (No RHACM Required)

Everything in this section runs on the same OCP Virt cluster that already hosts the `BSODRisk_*` `PrometheusRule` CRs from `alerts/`. None of it requires RHACM, MCO, or a hub/managed-cluster topology.

### A1. Troubleshooting Panel (Korrel8r Signal Correlation)

**Requires OCP 4.19+ for general availability** (Technology Preview on 4.17-4.18 per community reporting; not available before 4.17). See the version matrix above.

```bash
oc apply -f coo/uiplugin-troubleshooting-panel.yaml
```

**Why this is useful for BSOD triage:** the panel is available from **Observe > Alerting**, and from a firing `BSODRisk_*` alert it produces an interactive node graph correlating the alert to the underlying VMI, the `virt-launcher` pod, the node, and (if `cluster-logging`/LokiStack is deployed) related log lines. This is a faster first look while deciding whether to escalate. It does not replace `cnv-win-bsod-audit.sh` or a support case.

If RHACM/Part B is *also* installed on this same cluster, confirm you are on COO 1.4+ -- earlier versions include RHACM's `managed_cluster` external label in the Korrel8r query, which Korrel8r cannot resolve, silently leaving the correlation graph empty (no error is shown). This does not apply if you only use Part A.

### A2. Perses Dashboards (Grafana Operator Alternative)

**Requires COO 1.5+ and OCP 4.15+.** This is an *alternative* deployment path to `dashboards/README.md` Method 1 (Grafana Operator), not a required upgrade -- both can coexist, and the canonical dashboard source of truth remains `dashboards/bsod-risk-overview.json` either way.

#### Step 1: Enable Perses

```yaml
apiVersion: observability.openshift.io/v1alpha1
kind: UIPlugin
metadata:
  name: monitoring
spec:
  type: Monitoring
  monitoring:
    perses:
      enabled: true
```

This minimal manifest is shipped as `coo/uiplugin-monitoring-perses-only.yaml` -- apply it directly:

```bash
oc apply -f coo/uiplugin-monitoring-perses-only.yaml
```

If you also plan to deploy Part B on this cluster (i.e., this is the RHACM hub), use the combined `coo/uiplugin-monitoring.yaml` instead, which sets `perses.enabled: true` alongside the RHACM/incident-detection fields -- see [B1](#b1-rhacm-alert-and-incident-detection-ui-plugin). Applying `clusterHealthAnalyzer`/`acm` fields on an OCP release below the 4.19 minimum (see the version matrix above) or without MCO deployed has not been validated -- use the Perses-only manifest on any cluster that is not an RHACM hub, even if it otherwise meets the COO/OCP version floor.

#### Step 2: Create the Global Thanos Querier Datasource

```bash
oc apply -f coo/perses-thanos-global-datasource.yaml
```

You need no service account and no Secret of your own. COO creates a secret with the certificate
settings and names it `<data source>-secret`; the data source must use exactly this name. Perses passes
on the login of the person who opens the dashboard, so that person needs the ClusterRole
`cluster-monitoring-view`.

If you followed an older version of this guide, `thanos-querier-datasource-secret` and the service
account `perses-thanos-sa` are no longer used. Every panel failed with "secret ... doesn't exist",
although the data source was `Available`.

This points Perses at the **same** platform `thanos-querier.openshift-monitoring.svc.cluster.local:9091` endpoint that `dashboards/grafana-5.24.0.yaml`'s Grafana datasource uses (see `dashboards/README.md` Step 3) -- the same `BSODRisk_*` alert data, recording rules, and `windows_exporter` metrics are available either way. It reuses the cluster's own service CA (`openshift-service-ca.crt`) for TLS trust, matching the `dashboards/README.md`/`windows-exporter/README.md` convention of trusting the in-cluster CA explicitly rather than skipping verification.

#### Step 3: Install the BSOD Dashboards

| Where | Dashboard | Commands |
|---|---|---|
| A cluster with VMs | BSOD Risk Overview | `oc apply -f coo/perses-bsod-risk-overview.yaml` |
| RHACM hub with MultiClusterObservability | BSOD Risk Fleet Overview | `oc apply -f coo/perses-rhacm-datasource.yaml -f coo/perses-bsod-risk-fleet-overview.yaml` |

The files install into the namespace `openshift-cluster-observability-operator`. If your cluster does not
have it, use a namespace that the readers of the dashboard can open, for example `openshift-cnv`:

```bash
sed 's/^  namespace: .*/  namespace: openshift-cnv/' coo/perses-bsod-risk-overview.yaml | oc apply -f -
```

Do not install the BSOD Risk Overview on a hub without VMs: it reads only the metrics of its own
cluster. Then check that Perses accepted the dashboard, and open **Observe > Dashboards (Perses)**:

```bash
oc get persesdashboard -n openshift-cluster-observability-operator \
  -o custom-columns='NAME:.metadata.name,AVAILABLE:.status.conditions[?(@.type=="Available")].status'
```

The fleet dashboard needs permission to view Perses data sources in the namespace
`openshift-cluster-observability-operator`. RHACM's query proxy decides which clusters a person sees.
We tested this only as cluster administrator.

**Keep them in sync:** both files are generated from the Grafana dashboards by
`scripts/generate-dashboard-artifacts.sh`, and CI fails if they differ. Do not import the Grafana
files with `percli migrate` or the console: that converter turned 41 of our metrics queries into log
queries (COO 1.5.8), and drops the texts and colors in tables.

**What is different from Grafana:**

- A tile without data says "No data". Grafana gives a reason, for example "No VM assessed".
- The links to KCS articles are called "Open", not by the number of the article.
- A tile whose values have different colors in Grafana becomes one tile for each value.
- A click on a cluster name does not filter the fleet dashboard. Choose the cluster at the top.

### A3. MonitoringStack: Why It Is Not Recommended for BSOD Alerts (Yet)

COO 1.5.0 made the `MonitoringStack` CRD generally available -- a standalone, independently configured Prometheus + Alertmanager + Thanos Querier stack, separate from the platform monitoring stack the Cluster Monitoring Operator (CMO) manages. It is also single-cluster/no-RHACM, documented here for completeness because it is COO's flagship capability, but **[UNVALIDATED]** for this specific use: the `BSODRisk_*` alerts and recording rules in `alerts/` are designed to run against the **platform** Prometheus instance in `openshift-monitoring`/`openshift-cnv` (the one CMO already manages and that scrapes `kubevirt_vmi_*` metrics and `windows_exporter` Services by default via the standard OCP Virt monitoring integration). Running them on a separate `MonitoringStack` instance instead would require:

- Re-declaring `ServiceMonitor`/`PodMonitor` discovery for `virt-launcher` pods and every per-VM `windows_exporter` Service the `MonitoringStack`'s `resourceSelector`/`namespaceSelector` would need to find (duplicating, not replacing, what CMO's default KubeVirt integration already scrapes)
- Re-pointing the `alerts/` `PrometheusRule` CRs, the ACM policy's embedded copies, and every `promtool`/Prometheus-exec verification command in `alerts/README.md`, `windows-exporter/README.md`, and `docs/admin-runbook.md` at the new stack's API endpoint instead of `prometheus-k8s-0`/`thanos-querier.openshift-monitoring.svc`

None of that has been exercised end-to-end against a live cluster. If you have a specific multi-tenancy reason to isolate BSOD alerting into its own `MonitoringStack` (e.g., a shared cluster where BSOD alerting must not consume the platform Alertmanager's routing config), treat it as a research spike, not a supported deployment path, and validate every cross-reference above before trusting the result.

---

## Part B: Multi-Cluster / RHACM Integration

Everything in this section requires RHACM, and is deployed on the **hub** cluster only (never on managed clusters). Skip this entire section if you do not run RHACM -- Part A above is complete and self-sufficient without it.

### B1. RHACM Alert and Incident Detection UI Plugin

**Prerequisite:** MCO deployed on the hub per `acm/observability-deploy-guide.md`. This UIPlugin is deployed **on the hub cluster** (where RHACM + MCO already run), not on managed clusters.

```bash
oc apply -f coo/uiplugin-monitoring.yaml
```

`coo/uiplugin-monitoring.yaml` deploys the `Monitoring` UIPlugin with `spec.monitoring.acm.enabled: true` pointed at the same `alertmanager.open-cluster-management-observability.svc:9095` and `rbac-query-proxy.open-cluster-management-observability.svc:8443` endpoints that `acm/observability-deploy-guide.md` Step 4 (`MultiClusterObservability` CR) already stands up, plus `clusterHealthAnalyzer.enabled: true` for incident detection. It also sets `perses.enabled: true`, so if the hub cluster itself needs [A2](#a2-perses-dashboards-grafana-operator-alternative), this single manifest covers both Part A and Part B for that cluster.

**What this adds on top of `acm/`:** the ACM policy in `acm/bsod-risk-policy.yaml` distributes the `PrometheusRule` CRs and dashboard ConfigMap to managed clusters; MCO federates their metrics to the hub's Thanos. This UIPlugin is the piece that lets a hub-cluster console user browse `BSODRisk_*` alerts fired on any managed cluster -- and see them grouped into incidents when a wave of alerts fires together (e.g., a storage-latency burst that trips `BSODRisk_StorageLatencyElevated`, `BSODRisk_StorageLatencyHigh`, and `BSODRisk_StorageLatencyBurst` on several VMs in the same 5-minute window) -- without leaving the OpenShift console or standing up a separate Grafana instance.

**Verify:**

```bash
oc get uiplugin monitoring -o jsonpath='{.status.conditions}'
```

In the console: **Observe > Alerting > Incidents** tab. Allow at least 5 minutes after enabling for the first correlation pass; only alerts firing *after* enablement are included (previously-resolved alerts are not backfilled into incident history).

---

## What COO Does NOT Provide for This Framework

Mirroring `acm/README.md`'s "What the Policy Does NOT Deploy" table:

| Component | Why COO Doesn't Cover It | Where It's Actually Handled |
|---|---|---|
| `BSODRisk_*` `PrometheusRule` evaluation | COO's UI plugins are consumers of alert data, not an alerting engine | `alerts/` (platform Prometheus, CMO-managed) |
| Fleet-wide policy distribution/drift correction | COO has no multi-cluster governance concept | `acm/bsod-risk-policy.yaml` (ACM ConfigurationPolicy) |
| Cross-cluster metric federation | COO's RHACM UIPlugin (Part B) *reads from* MCO's federated Thanos; it does not federate anything itself | MCO, `acm/observability-deploy-guide.md` |
| `windows_exporter` guest metrics | Guest-side install, not a Kubernetes/console resource | `windows-exporter/README.md` |
| BSOD gate scripts | CLI tools, not cluster state or a console feature | `scripts/cnv-win-bsod-audit.sh` |
| Historical crash/QMP log archives | COO's troubleshooting panel (Part A) correlates *live* signals; it does not parse archived logs | Attach virt-launcher logs + gate `--json` to the support case |

## Troubleshooting

| Issue | Part | Resolution |
|---|---|---|
| `UIPlugin` shows `type: Monitoring` with no nested `monitoring:` config after an operator upgrade | A/B | Known regression class across several COO versions (COO-1051, COO-1062, and the general "config lost on upgrade" issue fixed in 1.2.2 but recurring pre-1.5). Recreate the `UIPlugin` from `coo/uiplugin-monitoring.yaml` |
| Perses dashboards show unavailable/no pods after upgrading from COO 1.2.x | A | Old version label matcher left over from the 1.2 upgrade; fixed in 1.5.1. Upgrade to 1.5.1+ |
| Troubleshooting panel correlation graph is empty on an RHACM-enabled cluster | A | Requires COO 1.4+ (removes the unresolvable `managed_cluster` label from Korrel8r queries) |
| Incident detection tab shows no data | B | Confirm the operator namespace has `openshift.io/cluster-monitoring=true` (Installation Step 1 above) and wait at least 5 minutes -- status updates are recorded on a 5-minute cadence, and only alerts firing after enablement are counted |
| `Observe > Dashboards (Perses)` menu never appears | A | Confirm OCP 4.15+ and COO 1.5+ (see version matrix). Allow a few minutes after applying the `UIPlugin`; also verify `oc get crds \| grep perses` returns `persesdashboards.perses.dev`, `persesdatasources.perses.dev`, `persesglobaldatasources.perses.dev` |
| Perses dashboard panels are empty | A | Confirm the `PersesGlobalDatasource` (`coo/perses-thanos-global-datasource.yaml`) applied successfully (`oc get persesglobaldatasources`) and that its `spec.config.default: true` datasource resolves before any namespace-scoped `PersesDatasource` you may also have |
| Perses panels fail with `secret "..." attached doesn't exist` | A/B | The secret in the data source must be called `<data source>-secret`. Apply the current files from `coo/` |
| RHACM alert data never appears in the Monitoring UIPlugin | B | Confirm MCO is deployed and `Ready` per `acm/observability-deploy-guide.md`, and that the `alertmanager`/`thanosQuerier` URLs in `coo/uiplugin-monitoring.yaml` match your actual `open-cluster-management-observability` namespace endpoints |
| `no matches for kind "UIPlugin"` on first apply | A/B | OLM has not finished registering COO's CRDs yet. Wait ~1-2 minutes after the `Subscription` reaches `AtLatestKnown` and re-apply |

## Reference Links

- [Cluster Observability Operator release notes (1-latest)](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/observability/red_hat_openshift_cluster_observability_operator_release_notes/index) -- version history, COO-version-to-OCP-version feature matrix, per-release bug fixes
- [Installing the Cluster Observability Operator](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/observability/installing_red_hat_openshift_cluster_observability_operator/coo-installing-object-storage-types_installing-end-to-end-observability) -- OperatorHub/OLM installation procedure
- [Monitoring UI plugin (RHACM + incident detection)](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/html/ui_plugins_for_red_hat_openshift_cluster_observability_operator/monitoring-ui-plugin) -- `UIPlugin` schema, incident detection behavior (Part B)
- [Observability UI plugins overview](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/html/ui_plugins_for_red_hat_openshift_cluster_observability_operator/observability-ui-plugins-overview) -- Troubleshooting panel (Korrel8r), Logging, Distributed Tracing plugin summaries (Part A)
- [Perses dashboards chapter](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/html/ui_plugins_for_red_hat_openshift_cluster_observability_operator/perses-dashboard) -- `PersesDashboard`/`PersesDatasource`/`PersesGlobalDatasource` CRs, Grafana migration steps (Part A)
- [Monitoring API reference (`MonitoringStack`, `ThanosQuerier`)](https://docs.redhat.com/en/documentation/red_hat_openshift_cluster_observability_operator/1-latest/html/api_reference_for_red_hat_openshift_cluster_observability_operator/api-monitoring-package) (Part A)
- [RHSA-2026:26010 -- Cluster Observability Operator 1.5.0](https://access.redhat.com/errata/RHSA-2026:26010)
- [RHSA-2026:34342 -- Cluster Observability Operator 1.5.0](https://access.redhat.com/errata/RHSA-2026:34342)
- [Visualize your cluster: Manage observability with Red Hat build of Perses (Red Hat Developer, 2026-07-07)](https://developers.redhat.com/articles/2026/07/07/manage-observability-red-hat-build-perses)
- [Red Hat build of Perses with the cluster observability operator (Red Hat Developer, 2026-04-02)](https://developers.redhat.com/articles/2026/04/02/red-hat-build-perses-cluster-observability-operator)
- [New observability features in Red Hat OpenShift 4.22](https://www.redhat.com/en/blog/new-observability-features-red-hat-openshift-422) -- COO 1.5 feature announcement (Perses GA)
