#!/usr/bin/env bash
# Generate dashboard deployment artifacts from the canonical source JSON.
#
# Source of truth: dashboards/bsod-risk-overview.json
# Outputs:
#   1. dashboards/bsod-risk-dashboard-configmap.yaml  (OpenShift console, converted
#      by scripts/lib/console_dashboard.py)
#   2. dashboards/bsod-risk-grafanadashboard-cr.yaml  (Grafana Operator CR)
#   3. acm/bsod-risk-policy.yaml  (RHACM, the same console version; scripts/ci/validate-acm-policy.py)
#
# Also regenerates the fleet (multi-cluster) dashboard artifacts from
# dashboards/bsod-risk-fleet-overview.json (N10):
#   4. dashboards/bsod-risk-fleet-dashboard-configmap.yaml (MCO Grafana, byte-identical embed)
#
# And both dashboards for Perses (Cluster Observability Operator), converted by
# scripts/lib/perses_dashboard.py:
#   5. coo/perses-bsod-risk-overview.yaml
#   6. coo/perses-bsod-risk-fleet-overview.yaml
#
# There is no fleet dashboard for the OpenShift console: it reads only the metrics of
# its own cluster, and those have no `cluster` label.
#
# Usage:
#   ./scripts/generate-dashboard-artifacts.sh
#
# Run this after editing dashboards/bsod-risk-overview.json or
# dashboards/bsod-risk-fleet-overview.json to keep all deployment mechanisms
# in sync.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DASHBOARD_JSON="$REPO_ROOT/dashboards/bsod-risk-overview.json"
OCP_CONFIGMAP="$REPO_ROOT/dashboards/bsod-risk-dashboard-configmap.yaml"
GRAFANA_CR="$REPO_ROOT/dashboards/bsod-risk-grafanadashboard-cr.yaml"
FLEET_DASHBOARD_JSON="$REPO_ROOT/dashboards/bsod-risk-fleet-overview.json"
FLEET_MCO_CONFIGMAP="$REPO_ROOT/dashboards/bsod-risk-fleet-dashboard-configmap.yaml"

if [[ ! -f "$DASHBOARD_JSON" ]]; then
    echo "ERROR: $DASHBOARD_JSON not found" >&2
    exit 1
fi

if ! python3 -c "import json; json.load(open('$DASHBOARD_JSON'))" 2>/dev/null; then
    echo "ERROR: $DASHBOARD_JSON is not valid JSON" >&2
    exit 1
fi

echo "Source: $DASHBOARD_JSON ($(wc -c < "$DASHBOARD_JSON") bytes)"

python3 - "$DASHBOARD_JSON" "$OCP_CONFIGMAP" "$GRAFANA_CR" "$SCRIPT_DIR/lib" <<'PYEOF' || exit 1
import sys, json, yaml

sys.path.insert(0, sys.argv[4])
sys.dont_write_bytecode = True
from console_dashboard import ConversionError, convert

src, ocp_dst, grafana_dst = sys.argv[1:4]

with open(src) as f:
    dashboard_json = f.read().rstrip("\n")

try:
    console_json = json.dumps(convert(json.loads(dashboard_json)), indent=2)
except ConversionError as error:
    sys.exit(f"ERROR: no console version: {error}. Add a rule to scripts/lib/console_dashboard.py")

# --- Artifact 1: OCP Console ConfigMap ---
cm = {
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {
        "name": "bsod-risk-grafana-dashboard",
        "namespace": "openshift-config-managed",
        "labels": {
            "console.openshift.io/dashboard": "true",
            "app.kubernetes.io/component": "bsod-detection",
        },
    },
    "data": {"bsod-risk-overview.json": console_json},
}

with open(ocp_dst, "w") as f:
    yaml.dump(cm, f, default_flow_style=False, allow_unicode=True, width=10000)
print(f"  Generated: {ocp_dst}")

# --- Artifact 2: GrafanaDashboard CR ---
cr = {
    "apiVersion": "grafana.integreatly.org/v1beta1",
    "kind": "GrafanaDashboard",
    "metadata": {
        "name": "bsod-risk-overview",
        "namespace": "grafana",
        "labels": {"app": "bsod-detection"},
    },
    "spec": {
        "instanceSelector": {"matchLabels": {"dashboards": "bsod-grafana"}},
        "json": dashboard_json,
    },
}

with open(grafana_dst, "w") as f:
    yaml.dump(cr, f, default_flow_style=False, allow_unicode=True, width=10000)
print(f"  Generated: {grafana_dst}")
PYEOF

# --- RHACM policy: written from the alert files and the ConfigMap above ---
python3 "$SCRIPT_DIR/ci/validate-acm-policy.py" --update || exit 1

echo ""
echo "Done. Single-cluster artifacts are now in sync with $DASHBOARD_JSON"

# --- Fleet (multi-cluster) dashboard artifacts (N10) ---

if [[ ! -f "$FLEET_DASHBOARD_JSON" ]]; then
    echo "ERROR: $FLEET_DASHBOARD_JSON not found" >&2
    exit 1
fi

if ! python3 -c "import json; json.load(open('$FLEET_DASHBOARD_JSON'))" 2>/dev/null; then
    echo "ERROR: $FLEET_DASHBOARD_JSON is not valid JSON" >&2
    exit 1
fi

echo ""
echo "Source: $FLEET_DASHBOARD_JSON ($(wc -c < "$FLEET_DASHBOARD_JSON") bytes)"

python3 - "$FLEET_DASHBOARD_JSON" "$FLEET_MCO_CONFIGMAP" <<'PYEOF'
import sys, json, yaml

src, mco_dst = sys.argv[1], sys.argv[2]

with open(src) as f:
    dashboard_json = f.read().rstrip("\n")

json.loads(dashboard_json)  # validate

# --- MCO Grafana ConfigMap (byte-identical embed, proven pattern) ---
with open(mco_dst) as f:
    mco_cm = yaml.safe_load(f)
mco_cm["data"]["bsod-risk-fleet-overview.json"] = dashboard_json
with open(mco_dst, "w") as f:
    yaml.dump(mco_cm, f, default_flow_style=False, allow_unicode=True, width=10000)
print(f"  Generated: {mco_dst}")
PYEOF

# --- Perses (Cluster Observability Operator) ---
python3 - "$REPO_ROOT" <<'PYEOF' || exit 1
import json
import os
import sys
import yaml

os.chdir(sys.argv[1])
sys.path.insert(0, "scripts/lib")
from perses_dashboard import DASHBOARDS, ConversionError, convert

for source, (target, datasource) in DASHBOARDS.items():
    try:
        resource = convert(json.load(open(source)), datasource)
    except ConversionError as error:
        sys.exit(f"ERROR: {source} has no Perses version: {error}")
    with open(target, "w") as f:
        f.write(f"# Generated from {source}. Do not edit: run scripts/generate-dashboard-artifacts.sh\n")
        yaml.safe_dump(resource, f, sort_keys=False, allow_unicode=True, width=10000)
    print(f"  Generated: {target}")
PYEOF

echo ""
echo "Done. All artifacts (single-cluster + fleet) are now in sync with their source JSON."
echo ""
echo "Deploy options:"
echo "  Grafana Operator: oc apply -f dashboards/bsod-risk-grafanadashboard-cr.yaml"
echo "  OCP Console:      oc apply -f dashboards/bsod-risk-dashboard-configmap.yaml"
echo "  ACM (hub):        oc apply -f acm/bsod-risk-policy.yaml"
echo "  Fleet (MCO Grafana): oc apply -f dashboards/bsod-risk-fleet-dashboard-configmap.yaml"
echo "  Perses (COO):     see coo/README.md, step 3"
