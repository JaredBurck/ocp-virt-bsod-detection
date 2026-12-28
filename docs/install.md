# Installation

You can use the audit scripts without installing anything on the cluster: see
[Running the audit](running-the-audit.md). The parts below add alerts, dashboards and automation. All of them
are optional.

## Prerequisites

- OCP 4.18 to 5.0 with OpenShift Virtualization. 4.12, 4.14 and 4.16 are in Extended Update Support and
  had limited or no testing. See [Versions and limitations](versions-and-limitations.md).
- `oc`, logged in to the cluster (check with `oc whoami`), and `jq`
- `curl` for the checks that read metrics, and Python 3 only for the MTV source check
- For files from inside Windows: a running [QEMU guest agent](guest-collection.md#install-the-guest-agent), or
  administrator access to the VM with PowerShell 5.1 or later

## Install everything at once

This installs the alerts, the [fleet exporter](#fleet-exporter) and the read-only permissions for the audit. It
needs `cluster-admin`, because it creates ClusterRoles.

```bash
oc diff -k deploy    # optional: shows what will change
oc apply -k deploy
```

Then check the [alerts](#alerts) (steps 2 and 3) and that your cluster
[enforces the exporter's NetworkPolicy](../exporter/README.md#deploy). To remove everything: `oc delete -k deploy`.

Not included, because they need your own settings or other software: the alerts for metrics from inside Windows,
the dashboards, the Tekton pipelines and MTV hooks. With RHACM, use its [policy](#many-clusters-with-rhacm) for the
alerts.

To use your own copy of the exporter image, make a `kustomization.yaml` in a new folder beside `deploy`, then
apply that folder:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../deploy
images:
  - name: quay.io/jburck/bsod-fleet-exporter
    newName: <your-registry>/bsod-fleet-exporter
```

## Permissions

| Task | Needs |
|------|-------|
| Audit (`cnv-win-bsod-audit.sh`) | `get` and `list` on the resources in [`tekton/rbac.yaml`](../tekton/rbac.yaml) |
| Audit, Gates 11 and 26 | Also the ClusterRole `cluster-monitoring-view`, and on a workstation the two roles of step 3 below |
| Audit, Gate 8 on AMD EPYC 9005 nodes | Also `oc debug node`, which needs `cluster-admin` |
| Migration plan check (`cnv-mtv-plan-gate.sh`) | The same as the audit, and read access to the ConfigMap `forklift-<source type>-osmap` in the MTV namespace, for example `forklift-vsphere-osmap` |
| Guest collection (`cnv-qga-fleet-collect.sh`) | `get` and `list` on VMs and pods, and `create` on `pods/exec` |
| Alerts | `create` and `update` on PrometheusRules in `openshift-cnv` |

A check without the needed permission reports UNKNOWN, never a pass. Without the ConfigMap above, a faulty
Windows preference blocks every plan, because the script cannot see which preferences MTV uses.

To give a person or a ServiceAccount the permissions for the audit:

1. Create the read-only ClusterRole. The file also creates the namespace-bound ServiceAccount
   `bsod-gate-sa` for Tekton.

   ```bash
   oc apply -f tekton/rbac.yaml
   ```

2. Bind it to the user:

   ```bash
   oc adm policy add-cluster-role-to-user bsod-audit-gate <user>
   oc adm policy add-cluster-role-to-user cluster-monitoring-view <user>
   ```

3. For Gates 11 and 26, the scripts also look up the address of the cluster's Prometheus and its certificate.
   Cluster administrators can skip this step, and pods do not need it:

   ```bash
   oc create role bsod-metrics-route -n openshift-monitoring \
     --verb=get --resource=routes --resource-name=thanos-querier
   oc create rolebinding bsod-metrics-route -n openshift-monitoring \
     --role=bsod-metrics-route --user=<user>
   oc create role bsod-ingress-ca -n openshift-config-managed \
     --verb=get --resource=configmaps --resource-name=default-ingress-cert
   oc create rolebinding bsod-ingress-ca -n openshift-config-managed \
     --role=bsod-ingress-ca --user=<user>
   ```

Without cluster-wide permissions, name the namespaces that you can read:

```bash
./scripts/cnv-win-bsod-audit.sh -n namespace-a -n namespace-b --strict
```

## Alerts

1. Apply the files in this order, or use [`deploy`](#install-everything-at-once) for the first two. The storage latency alerts depend on the recording rules.

   ```bash
   oc apply -f alerts/bsod-risk-recording-rules.yaml
   oc apply -f alerts/bsod-risk-prometheusrules.yaml
   oc apply -f alerts/bsod-risk-guest-alerts.yaml   # needs windows_exporter
   ```

2. Wait about a minute, then check that the rules are loaded. This prints one line per rule group:

   ```bash
   oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
     promtool query instant http://localhost:9090 'prometheus_rule_group_rules{rule_group=~".*bsod-risk.*"}'
   ```

3. See which alerts fire. An empty result is good news, not a failed installation.

   ```bash
   oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
     promtool query instant http://localhost:9090 'ALERTS{alertname=~"BSODRisk.*",alertstate="firing"}'
   ```

What to do when one fires: [Alert response](alert-response.md). All rules, limits and tests:
[`alerts/README.md`](../alerts/README.md).

### Node labels on OCP older than 4.14

The alerts `BSODRisk_AMDNodeRequiresMicrocodeVerification`, `BSODRisk_HeterogeneousCPUMigration` and
`BSODRisk_HostCPUContention` need the CPU labels of the nodes in Prometheus. From OCP 4.14 on, they are there
by default. On older releases these alerts never fire without this setting, which we have not tested:

```bash
oc -n openshift-monitoring edit configmap cluster-monitoring-config
```

Add under `data.config.yaml`, then wait 2 to 3 minutes:

```yaml
kubeStateMetrics:
  metricLabelsAllowlist:
    nodes:
      - cpu-vendor.node.kubevirt.io/*
      - cpu-family.node.kubevirt.io/*
      - cpu-model.node.kubevirt.io/*
```

To check it on a cluster with AMD nodes:

```bash
# Does KubeVirt label the nodes?
oc get nodes -l cpu-vendor.node.kubevirt.io/AMD=true -o name

# Does Prometheus have the labels?
oc -n openshift-monitoring exec -c prometheus prometheus-k8s-0 -- \
  promtool query instant http://localhost:9090 'kube_node_labels{label_cpu_vendor_node_kubevirt_io_amd="true"}'
```

## Dashboards

[`dashboards/README.md`](../dashboards/README.md) describes three ways:

1. **Grafana Operator v5 with OpenShift login** (recommended)
2. **A `GrafanaDashboard` resource**, if you already have the operator
3. **A ConfigMap for the OpenShift console**, which needs no operator

## Metrics from inside Windows

`windows_exporter` measures disk latency, pagefile, driver version, guest agent and crash dump settings inside
Windows. Without it, the 11 guest alerts and some dashboard panels have no data. The other alerts and the audit
work without it. See [`windows-exporter/README.md`](../windows-exporter/README.md).

## Fleet exporter

A pod that repeats the audit every few minutes and offers the results as metrics. The alerts
`BSODRisk_FleetEvidenceIncomplete` and `BSODRisk_ExporterCollectionFailing` need it.

To install it: `oc apply -k deploy`, see [above](#install-everything-at-once).

**Do not leave out its NetworkPolicy.** The metrics list all your VMs and namespaces, and nothing else
protects them. [`exporter/README.md`](../exporter/README.md) shows how to test that your cluster enforces it,
and how long the interval must be for large clusters. The exporter only reads from the cluster.

## Tekton pipelines and MTV hooks

They run the audit automatically before or after a migration: [`tekton/README.md`](../tekton/README.md).
We recommend that you build the image yourself instead of using the maintainer's:

```bash
podman build -t <your-registry>/tekton-bsod-gate:local -f Dockerfile.gate .
```

Then change the image in `tekton/bsod-gate-task.yaml`, and for MTV hooks in `tekton/bsod-mtv-hook.yaml`.

## Many clusters with RHACM

A policy distributes the alerts, the recording rules and the console dashboard to all clusters with OpenShift
Virtualization. At first it only reports differences (`remediationAction: inform`). Set it to `enforce` on one
cluster, watch it for a while, then do the same for the others. See [`acm/README.md`](../acm/README.md).

## Cluster Observability Operator

It adds views to the OpenShift console: a troubleshooting panel that connects an alert with its VM and logs,
Perses dashboards, and with RHACM a view of alerts and incidents. Alerts and Grafana work without it. Which
view is available depends on the operator and OCP version: [`coo/README.md`](../coo/README.md).

## Try it with two test VMs

Both VMs stay stopped, so they need no Windows disk. `--per-vm-only` leaves out the checks of the whole
cluster. Without it, a problem in one of your templates or preferences also gives exit code 1.

1. Create a VM with a known problem and check it. Expect exit code 1 and a `[FAIL]` from Gate 6:

   ```bash
   oc new-project bsod-validation

   cat <<'YAML' | oc apply -n bsod-validation -f -
   apiVersion: kubevirt.io/v1
   kind: VirtualMachine
   metadata:
     name: win-validation-bad
     annotations:
       vm.kubevirt.io/os: windows2k22
   spec:
     runStrategy: Halted
     template:
       metadata:
         annotations:
           vm.kubevirt.io/os: windows2k22
       spec:
         evictionStrategy: None
         domain:
           cpu: { cores: 2 }
           memory: { guest: 4Gi }
           devices:
             disks: [{ name: rootdisk, disk: { bus: virtio } }]
         volumes:
         - name: rootdisk
           containerDisk: { image: "registry.access.redhat.com/ubi9/ubi-minimal:latest" }
   YAML

   ./scripts/cnv-win-bsod-audit.sh --per-vm-only bsod-validation win-validation-bad; echo "exit code $?"
   ```

2. Create a VM without that problem and check it. Expect exit code 0. Some warnings are normal:

   ```bash
   cat <<'YAML' | oc apply -n bsod-validation -f -
   apiVersion: kubevirt.io/v1
   kind: VirtualMachine
   metadata:
     name: win-validation-good
     annotations:
       vm.kubevirt.io/os: windows2k22
   spec:
     runStrategy: Halted
     template:
       metadata:
         annotations:
           vm.kubevirt.io/os: windows2k22
       spec:
         evictionStrategy: LiveMigrate
         domain:
           cpu: { model: host-model, cores: 2 }
           memory: { guest: 4Gi }
           devices:
             disks: [{ name: rootdisk, disk: { bus: virtio } }]
         volumes:
         - name: rootdisk
           containerDisk: { image: "registry.access.redhat.com/ubi9/ubi-minimal:latest" }
   YAML

   ./scripts/cnv-win-bsod-audit.sh --per-vm-only bsod-validation win-validation-good; echo "exit code $?"
   ```

3. Remove both:

   ```bash
   oc delete project bsod-validation
   ```

## Update

1. Get the new release and read its release notes.
2. Apply the files that you installed again, in the same order. With RHACM, apply the policy instead.
3. If you use your own gate image, build it again.
4. If you use `windows_exporter`, run its installer again in the VMs, so that they get the new collector.

## Remove

```bash
oc delete --ignore-not-found -f exporter/networkpolicy.yaml -f exporter/servicemonitor.yaml \
  -f exporter/service.yaml -f exporter/deployment.yaml -f exporter/service-account.yaml
oc delete --ignore-not-found -f alerts/bsod-risk-guest-alerts.yaml -f alerts/bsod-risk-prometheusrules.yaml \
  -f alerts/bsod-risk-recording-rules.yaml
oc delete --ignore-not-found -f tekton/rbac.yaml   # also used by Tekton and the MTV hooks
```

With RHACM and `enforce`, delete the policy first. Otherwise it creates the alerts again.
