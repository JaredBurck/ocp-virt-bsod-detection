# dashboards — conventions

- **Dashboard VM variable has no `os` filter** — `kubevirt_vmi_info` is queried without `os` label because the KubeVirt `os` label is not reliably set across all cluster configurations
- **A new alert needs a text in "Problems and What to Do"** (columns Problem and What to Do, `bsod-risk-overview.json`). CI fails without it
- **Panels in collapsed rows are nested** in the `panels` of their row; use `_flat` to walk over all of them
- **`exported_namespace`** is the namespace of the VM in metrics of `bsod-fleet-exporter`: its ServiceMonitor sets no `honorLabels`
- **The OpenShift console is not Grafana**: `scripts/lib/console_dashboard.py` converts the dashboard. In its queries "All" becomes `.+`, which only matches series that have the label, and `${var}` does not work
- **Perses is not Grafana either**: `scripts/lib/perses_dashboard.py` converts both dashboards to `coo/perses-bsod-risk-*.yaml`. Its tiles always read a time range, so the converter adds `@ end()`; otherwise they show ended alerts as current. Check a change with `POST /api/validate/dashboards` on the pod `perses-0`: `oc apply` accepts mistakes that Perses then rejects
