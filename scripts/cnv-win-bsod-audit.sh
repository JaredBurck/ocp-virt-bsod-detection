#!/usr/bin/env bash
#
# cnv-win-bsod-audit.sh
# -----------------------------------------------------------------------------
# Windows VM BSOD risk audit for OpenShift Virtualization. Checks cluster-side
# VM configuration against BSOD signatures documented in Red Hat KCS:
#   - 7141237  List of known Windows BSOD issues (master catalog/index, not a
#              stop-code authority for any one gate)
#   - 7141291  [Master] Windows VMs failing with BSOD  (virtio-win 1.9.57 baseline)
#   - 7129390  Recommendations when investigating Windows BSOD issues (routing)
#   - 7128506  How to collect information from Windows Guests (evidence)
#   - 7060331  i440fx->Q35 machine-type transition => INACCESSIBLE BOOT DEVICE
#   - 7144828  Boot disk bus change (SCSI/SATA->VirtIO) => INACCESSIBLE BOOT DEVICE
#   - 7025407  Boot-drive interface-type change => INACCESSIBLE BOOT DEVICE
#   - 263043   RHEV + RDP virtio NIC BSOD (qemu-log signature technique)
#
# This script checks the CLUSTER-SIDE config it can see. The guest-side driver
# version (virtio-win >= 1.9.57) must be confirmed INSIDE Windows -- see the
# companion script collect-windows-guest-info.ps1.
#
# Usage:  ./cnv-win-bsod-audit.sh [OPTIONS] <namespace> [vm-name]
#         ./cnv-win-bsod-audit.sh --all-namespaces [OPTIONS]
# Requires: oc (logged in), jq
# -----------------------------------------------------------------------------
# NOTE: -e is intentionally omitted so individual gate checks can fail
# without aborting the full audit. Failures are tracked via FINDINGS counter.
set -uo pipefail

# --- Gate-to-stop-code mapping (drives --stop-code filtering and --json output) ---
declare -A GATE_STOP_CODES=(
  [1]="0x7B"
  [2]="0x7B"
  [3]="0xD1"
  [4]="0x101,0x9C"
  [5]=""
  [6]=""
  [7]="0x20001"
  [8]="0x4E"
  [9]="0x5D"
  [10]="0x1A"
  [11]="0x1A,0x7A,0x50,0xEF"
  [12]="0x101"
  [13]=""
  [14]="0x7B"
  [15]="0x1A,0x7B,0x20001"
  [16]="0xD1,0x20001"
  [17]="0x20001,0x7B"
  [18]="0x7B"
  [19]="0x20001,0x7B,0x5D"
  [21]="0x7B"
  [23]="0x7B"
  [24]="0x3B,0xA,0x19,0x4E"
  [25]="0x7A,0x1A,0x50,0xEF"
  [26]="0x1A,0x7A,0x50,0xEF"
  # Gate 20 says which alerts are blind, whatever the stop code. "*" means always on in gate_enabled;
  # an empty string would switch the gate off under --stop-code.
  [20]="*"
  # Gate 27 (panic device) is about the evidence after a crash, whatever the stop code.
  [27]="*"
  # Gate 28 (Ceph RBD without rxbounce): no source names a stop code.
  [28]=""
)

# Which VMs are Windows VMs (CLAUDE.md, "Windows-VM Detection"). The VM loop and Gate 20 both use this,
# so that they count the same VMs. OS metadata comes first; the name counts only without it.
_WIN_VM_JQ_SELECT='select(
    (.spec.template.metadata.annotations["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
    or (.spec.template.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
    or (.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
    or (.metadata.labels["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
    or (.spec.template.spec.domain.features.hyperv != null)
    or (.metadata.name | test("(^|[^a-z])win(dows|web|sql|app|dc|ad|rdp|rds|srv|term|fs|print|host|share|dns|dhcp|xp)?([^a-z]|[0-9]|$)";"i"))
  )'

# jq function: guest_class($vmi) on a VM object -> windows | other | unidentified.
#   other         positively NOT Windows: reported by the running guest's agent,
#                 or by the VM's own OS metadata. Checks do not apply.
#   unidentified  nothing says either way. Checks run, but findings are UNKNOWN.
# The agent's report outranks metadata, and metadata outranks the VM's name.
_NON_WIN_OS_HINT_RE='^(rhel|centos|fedora|ubuntu|debian|opensuse|suse|sles|oraclelinux|ol[0-9]|almalinux|rocky|alpine|arch|cirros|coreos|rhcos|freebsd|openbsd|linux)'
# shellcheck disable=SC2016  # jq variables, not shell ones
_GUEST_CLASS_JQ='def guest_class($vmi):
    ([.spec.template.metadata.annotations["vm.kubevirt.io/os"],
      .spec.template.metadata.labels["vm.kubevirt.io/template"],
      .metadata.labels["vm.kubevirt.io/template"],
      .metadata.labels["vm.kubevirt.io/os"]] | map(select(. != null and . != ""))) as $hints
    | ($vmi.status.guestOSInfo.id // "") as $agent
    | if $agent == "mswindows" then "windows"
      elif $agent != "" then "other"
      elif any($hints[]; test($non_win; "i")) and .spec.template.spec.domain.features.hyperv == null
           and ([$hints[] | select(test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))] == [])
        then "other"
      elif ([.] | map('"$_WIN_VM_JQ_SELECT"') | length) > 0 then "windows"
      else "unidentified" end;'

ALL_VMS=0
VM=""
NS=""
PER_VM_ONLY=0
PREFS_WITHOUT_HYPERV_JSON="[]"   # Gate 19; cnv-mtv-plan-gate.sh reads it from the JSON
CLUSTER_SCOPE_ONLY=0
STRICT=0
FAIL_ON_UNKNOWN=0
REQUIRE_GUEST_EVIDENCE=0
ALL_NAMESPACES=0
declare -a NAMESPACES=()
STOP_CODES=""
ONLY_GATES_ARG=""
VM_FILE=""
JSON_MODE=""
LABEL_SELECTOR=""
OUTPUT_DIR=""
VM_REPORT_DIR=""
VERBOSE=0
SUMMARY_ONLY=0
NO_COLOR_FLAG=0
# Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
# and therefore cannot see the call/read site.
# shellcheck disable=SC2034
GATE7_ADVISORY_SHOWN=0
SUGGEST_ANNOTATE=0
# For the "run this audit again" command in the summary.
# shellcheck disable=SC2034  # read by scripts/lib/audit-report.sh
ORIG_ARGS=("$@")

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all-vms) ALL_VMS=1; shift ;;
    --per-vm-only) PER_VM_ONLY=1; shift ;;
    --cluster-scope-only) CLUSTER_SCOPE_ONLY=1; shift ;;
    --strict) STRICT=1; shift ;;
    --fail-on-unknown) FAIL_ON_UNKNOWN=1; shift ;;
    --require-guest-evidence) REQUIRE_GUEST_EVIDENCE=1; shift ;;
    --all-namespaces|-A) ALL_NAMESPACES=1; shift ;;
    --namespace|-n) NAMESPACES+=("$2"); shift 2 ;;
    --stop-code) STOP_CODES="$2"; shift 2 ;;
    --only-gate) ONLY_GATES_ARG="$2"; shift 2 ;;
    --vm-file) VM_FILE="$2"; shift 2 ;;
    --json) JSON_MODE="doc"; shift ;;
    --json=ndjson) JSON_MODE="ndjson"; shift ;;
    --selector|-l) LABEL_SELECTOR="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --vm-report-dir) VM_REPORT_DIR="$2"; PER_VM_ONLY=1; shift 2 ;;
    --verbose) VERBOSE=1; shift ;;
    --no-color) NO_COLOR_FLAG=1; shift ;;
    --summary-only) SUMMARY_ONLY=1; shift ;;
    --suggest-annotate)
      # shellcheck disable=SC2034  # used by scripts/lib/gates/
      SUGGEST_ANNOTATE=1; shift ;;
    --help|-h)
      cat <<'EOF'
Usage: cnv-win-bsod-audit.sh [OPTIONS] [<namespace>] [vm-name]

Namespace scope:
  <namespace>             Audit Windows VMs in a single namespace (positional)
  --namespace|-n <ns>     Specify namespace(s); repeatable for multiple
  --all-namespaces|-A     Audit all namespaces containing VMs

Filtering:
  --all-vms               Also check VMs with no OS information, as possibly
                          Windows (default: Windows VMs only; the others are
                          listed with the command that labels them)
  --stop-code <codes>     Only run gates relevant to these stop codes (comma-separated hex, e.g. 0x1A,0x4E)
  --only-gate <numbers>   Only run these specific gate number(s), comma-separated
                          (e.g. --only-gate 2, or --only-gate 1,2,21). Exact --
                          unlike --stop-code, which pulls in every gate sharing
                          that stop code (0x7B alone spans gates 1, 2, 14, 15, 17,
                          18, 19, 21, 23), --only-gate runs precisely the gates you list
                          and nothing else, including Gate 20 (normally
                          always-on under --stop-code). Combine both flags to
                          AND them together (a gate must satisfy both to run);
                          typically you only need one or the other.
  --selector|-l <sel>     Label selector passed to oc get vm (e.g. app=myapp)
  --vm-file <file>        Check the VM in this JSON file as a stopped VM, against
                          this cluster's nodes. Needs a namespace and vm-name.
                          Used for VMs that have not been migrated yet.
  vm-name                 Target a specific VM. A VM known to run another OS is
                          reported as not applicable. A VM with no OS
                          information is checked as possibly Windows, and its
                          findings are reported as UNKNOWN.

Output:
  --json                  Emit single JSON document (suppress ANSI)
  --json=ndjson           Emit one JSON object per finding (streaming)
  --output-dir <path>     Write per-namespace/per-VM report files
  --vm-report-dir <path>  Write one text report for each VM, as if it was the only
                          VM checked: <path>/<namespace>/<vm>.txt. Exit code 0
                          means that all reports are written, not that nothing
                          was found.
  --summary-only          Print executive summary + per-VM verdict table only
  --no-color              Disable ANSI color output (also honors NO_COLOR env)
  --verbose               Show every check, also those that passed, with full messages
                          and ready-made commands. Attach this to a support case.
  --suggest-annotate      Gate 20 dry-run: for every VM it finds INVISIBLE to
                          annotation-dependent alerts, print the exact
                          `oc annotate vm ...` command that would close the
                          gap. Prints only -- never executes anything, per
                          this framework's no-autonomous-mutation policy.
                          The suggested value is best-effort (derived from
                          the VM's own vm.kubevirt.io/os or
                          vm.kubevirt.io/template label when present, else a
                          generic "windows" flagged for manual verification)
                          -- always confirm it matches the actual guest OS
                          before running it.

Mode:
  --per-vm-only           Suppress cluster-scope output (used by plan gate)
  --cluster-scope-only    Print only cluster-scope checks, skip per-VM loop
  --strict                Promote migration-critical warnings to hard failures
  --fail-on-unknown       Exit 1 if a check could not run, for example because a
                          read was denied or the data was unreadable. For
                          unattended gates, where nobody reads the report.
                          Missing guest evidence does not count: see below.
  --require-guest-evidence
                          Exit 1 if evidence from inside a Windows guest, such as
                          its driver version, was not collected. Collect it with
                          cnv-qga-fleet-collect.sh.

Environment:
  BSOD_SKIP_MICROCODE_PROBE=1   Skip Gate 8's node microcode probe.
  BSOD_SKIP_PROM_QUERY=1        Skip Gate 11's storage-latency query. The gate
                                then reports UNASSESSED rather than a pass.
  BSOD_PROM_TIMEOUT=<seconds>   Per-query timeout for Gate 11 (default: 20).
  BSOD_GUEST_EVIDENCE_DIR=<dir> Guest artifacts for gates 15/16
                                (default: ./bsod-qga-collect)

PRIVILEGE NOTE: this audit is read-only EXCEPT Gate 8, which runs
'oc debug node/<name>' to read the CPU microcode revision. That creates a
short-lived PRIVILEGED pod on each AMD Family 1Ah node (no such API/metric
exists for microcode). Set BSOD_SKIP_MICROCODE_PROBE=1 to disable it -- the
gate then reports UNASSESSED rather than a pass.

Gate 11 additionally makes a READ-ONLY HTTPS query to the in-cluster
thanos-querier route for storage latency, authenticated with your own token
and verified against the cluster's ingress CA (never with certificate checking
disabled). It reads the bsod:vmi_disk_latency:worst_1h recording rule where
deployed and falls back to the raw KubeVirt storage counters otherwise. Set
BSOD_SKIP_PROM_QUERY=1 to disable it; the gate then reports UNASSESSED.
Every other gate uses only 'get'/'list' and needs no elevated permission.
EOF
      exit 0
      ;;
    -*) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    *)
      if [ -z "$NS" ]; then NS="$1"
      elif [ -z "$VM" ]; then VM="$1"
      else echo "Unknown argument: $1"; exit 2
      fi
      shift
      ;;
  esac
done

# Color detection: --no-color flag, NO_COLOR env (no-color.org), non-interactive TTY, JSON mode
USE_COLOR=1
if [ "$NO_COLOR_FLAG" -eq 1 ] || [ -n "${NO_COLOR:-}" ] || [ "$JSON_MODE" != "" ]; then
  USE_COLOR=0
elif ! [ -t 1 ]; then
  USE_COLOR=0
fi

# Resolve namespace list: --all-namespaces > --namespace repeats > positional NS
if [ "$ALL_NAMESPACES" -eq 1 ]; then
  : # namespaces resolved after oc/jq checks below
elif [ "${#NAMESPACES[@]}" -gt 0 ]; then
  : # explicit list provided
elif [ -n "$NS" ]; then
  NAMESPACES=("$NS")
else
  if [ "$ALL_NAMESPACES" -eq 0 ]; then
    echo "Usage: $0 [--all-namespaces | --namespace <ns> | <namespace>] [vm-name]"; exit 2
  fi
fi

# Load thresholds from shared config (single source of truth).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARED_CONFIG="$SCRIPT_DIR/../shared/virtio-win-thresholds.json"
CONTAINER_CONFIG="/usr/share/bsod-detection/shared/virtio-win-thresholds.json"

THRESHOLD_FILE=""
if [ -f "$SHARED_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  THRESHOLD_FILE="$SHARED_CONFIG"
elif [ -f "$CONTAINER_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  THRESHOLD_FILE="$CONTAINER_CONFIG"
fi

# Which guest OS Red Hat supports, whatever the driver version (evaluate_guest_os_driver_compatibility).
SHARED_OS_SUPPORT_CONFIG="$SCRIPT_DIR/../shared/virtio-win-guest-os-support.json"
CONTAINER_OS_SUPPORT_CONFIG="/usr/share/bsod-detection/shared/virtio-win-guest-os-support.json"
OS_SUPPORT_FILE=""
if [ -f "$SHARED_OS_SUPPORT_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  OS_SUPPORT_FILE="$SHARED_OS_SUPPORT_CONFIG"
elif [ -f "$CONTAINER_OS_SUPPORT_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  OS_SUPPORT_FILE="$CONTAINER_OS_SUPPORT_CONFIG"
fi

# Digests of driver images that are known to be broken (Gate 21, KCS-7118237), whatever version they report.
# The value here is only for a missing file; _DEFAULT_KNOWN_BAD_IMAGES in bsod_driver_checks.py is the same.
# shellcheck disable=SC2034  # read by scripts/lib/gates/gate-21.sh
KNOWN_BAD_IMAGES_JSON='[{"digest":"sha256:ef17a2baae5e8073a0afebecef70b17eaa40d10f2d5eaaf821518df5d4548e06","good_replacement_image":"registry.redhat.io/container-native-virtualization/virtio-winrhel9@sha256:2e50092a246c4e39d449201ff12a8fd9c3cbeebcf100a653990f0dce6972846d","kcs":"7118237","description":"Windows Server 2025 VMs fail to install virtio-win drivers from this digest (CNV-60925)."}]'
for _kbi in "$SCRIPT_DIR/../shared/virtio-win-known-bad-images.json" "/usr/share/bsod-detection/shared/virtio-win-known-bad-images.json"; do
  if [ -f "$_kbi" ] && command -v jq >/dev/null 2>&1; then
    _kbi_val=$(jq -c '.known_bad_images // empty' "$_kbi" 2>/dev/null)
    # shellcheck disable=SC2034  # read by scripts/lib/gates/gate-21.sh
    [ -n "$_kbi_val" ] && KNOWN_BAD_IMAGES_JSON="$_kbi_val"
    break
  fi
done

# Kernels and releases that fix the AMD tlbflush bug (Gate 24, KCS-7147022).
# shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh
# shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh, sourced
SHARED_TLBFLUSH_CONFIG="$SCRIPT_DIR/../shared/amd-hv-tlbflush-kernel-thresholds.json"
CONTAINER_TLBFLUSH_CONFIG="/usr/share/bsod-detection/shared/amd-hv-tlbflush-kernel-thresholds.json"
# shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh
TLBFLUSH_THRESHOLDS_FILE=""
if [ -f "$SHARED_TLBFLUSH_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  # shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh
  TLBFLUSH_THRESHOLDS_FILE="$SHARED_TLBFLUSH_CONFIG"
elif [ -f "$CONTAINER_TLBFLUSH_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  # shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh
  TLBFLUSH_THRESHOLDS_FILE="$CONTAINER_TLBFLUSH_CONFIG"
fi

# The Hyper-V features that Gates 17 and 19 require, from the file that bsod_template_checks.py reads too.
BASELINE_CONFIG="$SCRIPT_DIR/../shared/template-baseline.json"
BASELINE_CONTAINER="/usr/share/bsod-detection/shared/template-baseline.json"
REQUIRED_HYPERV_JSON='["relaxed","vapic","spinlocks","vpindex","synic","synictimer"]'
for _bl in "$BASELINE_CONFIG" "$BASELINE_CONTAINER"; do
  if [ -f "$_bl" ] && command -v jq >/dev/null 2>&1; then
    _bl_val=$(jq -c '.required_hyperv_features // empty' "$_bl" 2>/dev/null)
    # shellcheck disable=SC2034  # used by scripts/lib/gates/
    [ -n "$_bl_val" ] && REQUIRED_HYPERV_JSON="$_bl_val"
    break
  fi
done

THRESHOLDS_JSON=""
if [ -n "$THRESHOLD_FILE" ]; then
  THRESHOLDS_JSON=$(cat "$THRESHOLD_FILE")
  DRIVER_BASELINE=$(echo "$THRESHOLDS_JSON" | jq -r '.remediation_baseline')
  TOOLING_FLOOR=$(echo "$THRESHOLDS_JSON" | jq -r '.tooling_floor')
  MULTIQUEUE_FIX_BASELINE=$(echo "$THRESHOLDS_JSON" | jq -r '.multiqueue_fix_baseline // "1.9.53"')
else
  DRIVER_BASELINE="1.9.57"
  TOOLING_FLOOR="1.9.41"
  # Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
  # and therefore cannot see the call/read site.
  # shellcheck disable=SC2034
  MULTIQUEUE_FIX_BASELINE="1.9.53"
fi

# Stream-aware threshold detection: map OCP version to RHEL stream for
# per-stream fail/warn gates (consistent with Python insights-rules layer).
OCP_VER=""
# The full version, for example 4.20.37: the fix for KCS-7147022 depends on the z-stream (Gate 24).
OCP_VERSION=""
STREAM=""
STREAM_FAIL=""
STREAM_WARN=""
STREAM_MAX=""
STREAM_NOTE=""
STREAM_IMAGE_FIXED=""  # month from which this stream's virtio-win images have the fixes
STREAM_OCP=""          # listed release whose limits apply; differs from OCP_VER when that is not listed
if command -v oc >/dev/null 2>&1; then
  OCP_VERSION=$(timeout 60 oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null)
  OCP_VER=$(echo "$OCP_VERSION" | cut -d. -f1-2)
fi

# Source the shared driver verdict functions (single source of truth for bash).
# shellcheck source=SCRIPTDIR/lib/driver-verdict.sh
source "$SCRIPT_DIR/lib/driver-verdict.sh"

if [ -n "$OCP_VER" ] && [ -n "$THRESHOLD_FILE" ]; then
  read -r STREAM STREAM_OCP < <(stream_for_ocp "$OCP_VER" "$THRESHOLD_FILE")
  if [ -n "$STREAM" ]; then
    STREAM_FAIL=$(jq -r --arg s "$STREAM" '.streams[$s].fail // empty' "$THRESHOLD_FILE")
    STREAM_WARN=$(jq -r --arg s "$STREAM" '.streams[$s].warn // empty' "$THRESHOLD_FILE")
    STREAM_MAX=$(jq -r --arg s "$STREAM" '.streams[$s].max // empty' "$THRESHOLD_FILE")
    STREAM_NOTE=$(jq -r --arg s "$STREAM" '.streams[$s].note // empty' "$THRESHOLD_FILE")
    STREAM_IMAGE_FIXED=$(jq -r --arg s "$STREAM" '.streams[$s].image_fixed_since // empty' "$THRESHOLD_FILE")
  fi
fi

# The risk score, as in insights-rules/plugins/risk_scoring.py.
# shellcheck source=SCRIPTDIR/lib/risk-scoring.sh
source "$SCRIPT_DIR/lib/risk-scoring.sh"

# Title, reason and fix for each message, and the text summary built from them.
# shellcheck source=SCRIPTDIR/lib/finding-text.sh
source "$SCRIPT_DIR/lib/finding-text.sh"
# shellcheck source=SCRIPTDIR/lib/audit-report.sh
source "$SCRIPT_DIR/lib/audit-report.sh"

# Prometheus queries for Gate 11.
# shellcheck source=SCRIPTDIR/lib/prom-query.sh
source "$SCRIPT_DIR/lib/prom-query.sh"

# One file per gate. gate_NN_evaluate_vm() runs for each VM, gate_NN_evaluate_cluster() once.
# scripts/ci/validate-gate-modules.py checks that every gate has a file and that each function is called.
for _gate_lib in "$SCRIPT_DIR"/lib/gates/gate-*.sh; do
  # Without the gate files, no check would run and the result would look clean.
  [ -f "$_gate_lib" ] || { echo "Missing gate files: $SCRIPT_DIR/lib/gates/. Copy the whole scripts/ folder." >&2; exit 2; }
  # shellcheck source=/dev/null
  source "$_gate_lib"
done
unset _gate_lib

# Latency limits for Gate 11 (KCS-7132512), in seconds, as in the alerts. The analyzer's guest-side rule uses
# other limits, in milliseconds, on purpose (_units in the file).
_SLT="$SCRIPT_DIR/../shared/storage-latency-thresholds.json"
[ -f "$_SLT" ] || _SLT="/usr/share/bsod-detection/shared/storage-latency-thresholds.json"
if [ -f "$_SLT" ]; then
  LAT_WARN_SECONDS=$(jq -r '.sustained_warn_seconds // 0.5' "$_SLT" 2>/dev/null)
  LAT_CRIT_SECONDS=$(jq -r '.sustained_critical_seconds // 1.0' "$_SLT" 2>/dev/null)
else
  # Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
  # and therefore cannot see the call/read site.
  # shellcheck disable=SC2034
  LAT_WARN_SECONDS="0.5"
  # shellcheck disable=SC2034  # read by scripts/lib/gates/gate-11.sh
  LAT_CRIT_SECONDS="1.0"
fi

# --- Stop-code filtering helpers ---
# Normalize comma-separated stop codes to an uppercase set for matching.
declare -A ACTIVE_STOP_CODES=()
if [ -n "$STOP_CODES" ]; then
  IFS=',' read -ra _sc_arr <<< "$STOP_CODES"
  for _sc in "${_sc_arr[@]}"; do
    _sc_upper=$(echo "$_sc" | tr '[:lower:]' '[:upper:]')
    # Normalize: ensure 0x prefix
    case "$_sc_upper" in
      0X*) ACTIVE_STOP_CODES["$_sc_upper"]=1 ;;
      *)   ACTIVE_STOP_CODES["0X$_sc_upper"]=1 ;;
    esac
  done
fi

# --- --only-gate ---
# Runs exactly these gates, whatever --stop-code says. An unknown number is an error, so that a typo
# does not run no gates at all.
declare -A ONLY_GATES=()
if [ -n "$ONLY_GATES_ARG" ]; then
  _og_valid_list=$(printf '%s\n' "${!GATE_STOP_CODES[@]}" | sort -n | tr '\n' ' ')
  IFS=',' read -ra _og_arr <<< "$ONLY_GATES_ARG"
  for _og in "${_og_arr[@]}"; do
    _og_trimmed="${_og// /}"
    if ! [[ "$_og_trimmed" =~ ^[0-9]+$ ]] || [ -z "${GATE_STOP_CODES[$_og_trimmed]+set}" ]; then
      echo "Invalid --only-gate value '$_og': must be one of the known gate numbers: $_og_valid_list" >&2
      exit 2
    fi
    ONLY_GATES["$_og_trimmed"]=1
  done
fi

# gate_enabled <gate_number>: returns 0 if the gate should run, 1 if skipped.
gate_enabled() {
  local gate="$1"
  # --only-gate comes first: a gate that is not in the list never runs, not even an always-on one.
  if [ "${#ONLY_GATES[@]}" -gt 0 ] && [ -z "${ONLY_GATES[$gate]:-}" ]; then
    return 1
  fi
  if [ "${#ACTIVE_STOP_CODES[@]}" -eq 0 ]; then
    return 0
  fi
  local codes="${GATE_STOP_CODES[$gate]:-}"
  # "*" means always on. Check this before the empty string, which means off.
  if [ "$codes" = "*" ]; then
    return 0
  fi
  if [ -z "$codes" ]; then
    return 1
  fi
  IFS=',' read -ra _gate_codes <<< "$codes"
  for _gc in "${_gate_codes[@]}"; do
    local _gc_upper
    _gc_upper=$(echo "$_gc" | tr '[:lower:]' '[:upper:]')
    if [ "${ACTIVE_STOP_CODES[$_gc_upper]:-}" = "1" ]; then
      return 0
    fi
  done
  return 1
}

# gate_skip_reason <gate>: why --verbose skips this gate, in the same order as gate_enabled.
# shellcheck disable=SC2329  # used by scripts/lib/gates/
gate_skip_reason() {
  local gate="$1"
  if [ "${#ONLY_GATES[@]}" -gt 0 ] && [ -z "${ONLY_GATES[$gate]:-}" ]; then
    echo "--only-gate excludes gate $gate"
    return
  fi
  echo "stop-code filter excludes ${GATE_STOP_CODES[$gate]:-}"
}

# --- Output helpers ---
# JSON findings accumulator
declare -a JSON_FINDINGS_CLUSTER=()
declare -a JSON_FINDINGS_VMS=()
CURRENT_VM_NS=""
CURRENT_VM_NAME=""
CURRENT_VM_OS=""
declare -a CURRENT_VM_FINDINGS=()

# True when some consumer will actually read the JSON finding records.
_json_needed() { [ -n "$JSON_MODE" ] || [ -n "$OUTPUT_DIR" ]; }

# A finding is kept as its fields, joined with \x1f. One jq start for each finding made the audit of a large
# fleet slow, so findings_json turns the findings of a VM into JSON at once.
# findings_json <jq filter> [jq option...]: applies the filter to the list of CURRENT_VM_FINDINGS.
# shellcheck disable=SC2016  # the $names in the filters belong to jq
findings_json() {
  local filter="$1"; shift
  printf '%s\036' "${CURRENT_VM_FINDINGS[@]}" | jq -Rs "$@" '
    ["gate", "severity", "stop_code", "title", "why", "fix", "message", "kcs", "confidence", "reason"] as $names
    | split("\u001e") | map(select(. != "") | split("\u001f")
        | [$names, .] | transpose | map({key: .[0], value: .[1]}) | from_entries | .gate |= tonumber
        | if .reason == "" then del(.reason) else . end)
    | '"$filter"
}

# Namespace-level counters for multi-namespace summary
declare -A NS_VM_COUNT=()
declare -A NS_FAIL_COUNT=()
declare -A NS_WARN_COUNT=()
declare -A NS_UNKNOWN_COUNT=()
declare -A NS_PASS_COUNT=()

_IN_VM_LOOP=0
_no_output() { [ "$JSON_MODE" != "" ] || [ "$SUMMARY_ONLY" -eq 1 ]; }
red()   { _no_output && return; if [ "$USE_COLOR" -eq 1 ]; then printf '\033[31m%s\033[0m\n' "$*"; else echo "$*"; fi; }
amber() { _no_output && return; if [ "$USE_COLOR" -eq 1 ]; then printf '\033[33m%s\033[0m\n' "$*"; else echo "$*"; fi; }
green() { _no_output && return; if [ "$USE_COLOR" -eq 1 ]; then printf '\033[32m%s\033[0m\n' "$*"; else echo "$*"; fi; }
# Without --verbose, only findings that need attention are printed.
_details_off() { _no_output || [ "$VERBOSE" -eq 0 ]; }
info()  { _details_off && return; echo "$*"; }
note()  { _no_output && return; echo "$*"; }

# _print_finding <color> <tag> <gate> <message>
_print_finding() {
  local text="$4"
  _no_output && return
  if [ "$VERBOSE" -eq 0 ]; then
    [ "$2" = " OK " ] && return
    text="$FT_TITLE"; [ "$3" != "0" ] && text="Gate $3: $FT_TITLE"
  fi
  if [ "$USE_COLOR" -eq 1 ]; then printf '\033[%sm  [%s] %s\033[0m\n' "$1" "$2" "$text"
  else printf '  [%s] %s\n' "$2" "$text"; fi
}

# The risk tier, as in insights-rules/plugins/risk_scoring.py (both are tested with
# shared/risk-tier-test-vectors.json). Without the library or jq it only counts, and rounds up.
risk_tier() {
  local fails=$1 warns=$2
  if [ "${RS_CONFIG_LOADED:-0}" -eq 1 ]; then
    local total; total=$(rs_total)
    if [ "$fails" -eq 0 ] && [ "$warns" -eq 0 ] && [ "${total:-0}" -eq 0 ]; then
      echo "PASS"
    else
      rs_tier "$total"
    fi
    return
  fi
  # Degraded fallback: no shared config. Bias toward over-reporting.
  if [ "$fails" -ge 2 ]; then echo "CRITICAL"
  elif [ "$fails" -ge 1 ]; then echo "HIGH"
  elif [ "$warns" -ge 4 ]; then echo "MEDIUM"
  elif [ "$warns" -ge 1 ]; then echo "LOW"
  else echo "PASS"; fi
}

# 1 while checking a VM whose guest OS nothing identifies (see guest_class).
_POSSIBLE_WINDOWS=0
declare -a JSON_NOT_APPLICABLE=()
declare -a SUGGESTIONS=()   # title, why, fix and VM of each suggest call
UNIDENTIFIED_VMS=""   # namespace/name lines: possible Windows VMs not checked

FINDINGS=0
WARNINGS=0
# Checks that could not be evaluated (missing/uninterpretable evidence).
# Tracked separately from WARNINGS so "we found a risk" and "we could not look"
# are never conflated in the summary or in downstream consumers.
UNKNOWNS=0
CHECKS_FAILED=0            # UNKNOWN because the check itself could not run
GUEST_EVIDENCE_MISSING=0   # UNKNOWN because nobody collected guest evidence
# The counts of the cluster checks alone. FINDINGS and the others keep growing in the VM loop, so they are
# copied when the cluster checks end. They stay 0 with --per-vm-only.
CLUSTER_SCOPE_FAIL_COUNT=0
CLUSTER_SCOPE_WARN_COUNT=0
CLUSTER_SCOPE_UNKNOWN_COUNT=0
CLUSTER_SCOPE_CHECK_FAILED_COUNT=0
# Number of [ OK ] results, for the evidence percentage. The cluster gates already need it.
PASSES=0
# Checks of all VMs, for the evidence percentage of the fleet. A VM with more checks counts more.
FLEET_ASSESSED_TOTAL=0
FLEET_CHECKS_TOTAL=0

# Per-VM verdict tracking for executive summary and cluster-wide pattern detection
declare -a EXEC_FAIL_VMS=()
declare -a EXEC_VM_NAMES=()
declare -a EXEC_VM_NS=()
declare -a EXEC_VM_FAILS=()
declare -a EXEC_VM_WARNS=()
declare -a EXEC_VM_UNKNOWNS=()
declare -a EXEC_VM_RUNNING=()
declare -a EXEC_VM_WAIT=()      # why a VM that was started is not running yet
declare -a EXEC_VM_TIER=()
# Gate-level hit counters for cluster-wide pattern detection
declare -A GATE_WARN_COUNT=()
# OK results for each gate, for the summary of Gate 13. A gate can have more than two results.
declare -A GATE_OK_COUNT=()
# Count per-gate deferrals for "VMI not running" collapse
declare -A GATE_DEFERRED_COUNT=()
EVIDENCE_GAP_COUNT=0
TOTAL_VMS=0
declare -A EVIDENCE_GAP_NS=()   # namespaces with VMs missing guest files

# emit_finding <severity> <gate> <message> [kcs] [stop_code] [confidence]
emit_finding() {
  local severity="$1" gate="$2" message="$3"
  local kcs="${4:-}" stop_code="${5:-}" confidence="${6:-}"
  # Why a check is UNKNOWN decides whether it can block; see _blocking_unknowns.
  local reason=""
  [ "$severity" = "UNKNOWN" ] && reason="${7:-check-failed}"

  # Nobody has confirmed this VM runs Windows, so a finding cannot be asserted.
  if [ "$_POSSIBLE_WINDOWS" -eq 1 ]; then
    if [[ "$severity" =~ ^(FAIL|WARN)$ ]]; then
      severity="UNKNOWN"
      reason="not-identified"
      message="if this VM runs Windows: $message"
    elif [ "$reason" = "guest-evidence" ]; then
      reason="not-identified"
    fi
  fi

  if [ -z "$confidence" ]; then
    if [ -n "$kcs" ]; then
      confidence="KCS-VALIDATED"
    else
      confidence="GENERAL-KNOWLEDGE"
    fi
  fi
  if [ -z "$stop_code" ]; then
    stop_code="${GATE_STOP_CODES[$gate]:-}"
    # "*" (always on) is not a stop code and must not appear in a finding.
    [ "$stop_code" = "*" ] && stop_code=""
  elif [ "$stop_code" = "none" ]; then
    stop_code=""   # the finding is not known to cause a crash
  fi

  FT_TITLE="" FT_WHY="" FT_FIX=""
  [ "$severity" != "OK" ] && finding_text "$gate" "$message"

  case "$severity" in
    FAIL)
      _print_finding 31 "FAIL" "$gate" "$message"
      FINDINGS=$((FINDINGS+1))
      ;;
    WARN)
      _print_finding 33 "WARN" "$gate" "$message"
      WARNINGS=$((WARNINGS+1))
      ;;
    UNKNOWN)
      # The gate has no verdict. That is no risk and no pass. It does not change the exit code, so the summary
      # must show it.
      _print_finding 36 "UNKN" "$gate" "$message"
      UNKNOWNS=$((UNKNOWNS+1))
      case "$reason" in
        check-failed)   CHECKS_FAILED=$((CHECKS_FAILED+1)) ;;
        guest-evidence) GUEST_EVIDENCE_MISSING=$((GUEST_EVIDENCE_MISSING+1)) ;;
      esac
      ;;
    OK)
      _print_finding 32 " OK " "$gate" "$message"
      ;;
    *)
      # A typo in a severity must be visible: without this branch the finding would only change the score.
      # RuleResult in Python does the same.
      FT_TITLE="(unrecognized severity $severity) ${FT_TITLE:-$message}"
      _print_finding 31 "FAIL" "$gate" "(unrecognized severity $severity) $message"
      severity="FAIL"
      FINDINGS=$((FINDINGS+1))
      ;;
  esac

  [ "$severity" != "OK" ] && report_add "$severity" "$gate" "$kcs" "$stop_code"

  if [ "$severity" != "OK" ] && _json_needed; then
    local field record=""
    for field in "$gate" "$severity" "$stop_code" "$FT_TITLE" "$FT_WHY" "$FT_FIX" "$message" "$kcs" "$confidence" "$reason"; do
      record+="${field//[$'\x1e\x1f']/}"$'\x1f'
    done
    CURRENT_VM_FINDINGS+=("${record%?}")
    if [ "$JSON_MODE" = "ndjson" ]; then
      # Written at once, so that a reader sees each finding when it is found.
      local -a all=("${CURRENT_VM_FINDINGS[@]}")
      CURRENT_VM_FINDINGS=("${all[-1]}")
      # shellcheck disable=SC2016
      findings_json '{type: "finding", namespace: $namespace, vm: $vm} + .[]' -c \
        --arg namespace "$CURRENT_VM_NS" --arg vm "$CURRENT_VM_NAME"
      CURRENT_VM_FINDINGS=("${all[@]}")
    fi
  fi

  # Feed the shared weighted scorer (per-VM only). Cluster-scope findings are
  # summarised separately and must not inflate an individual VM's tier.
  if [ "$severity" != "OK" ] && [ "$_IN_VM_LOOP" -eq 1 ] \
     && [ "${RS_CONFIG_LOADED:-0}" -eq 1 ]; then
    rs_add "$severity" "$gate" "$kcs"
  fi

  # Track per-gate WARN counts for cluster-wide pattern detection (per-VM only)
  if [ "$severity" = "WARN" ] && [ "$gate" -gt 0 ] 2>/dev/null && [ "$_IN_VM_LOOP" -eq 1 ]; then
    GATE_WARN_COUNT[$gate]=$(( ${GATE_WARN_COUNT[$gate]:-0} + 1 ))
  fi

  # OK results for each gate (VMs only), for the summary.
  if [ "$severity" = "OK" ] && [ "$gate" -gt 0 ] 2>/dev/null && [ "$_IN_VM_LOOP" -eq 1 ]; then
    GATE_OK_COUNT[$gate]=$(( ${GATE_OK_COUNT[$gate]:-0} + 1 ))
  fi
}

flag() {
  local gate="${CURRENT_GATE:-0}" kcs="${CURRENT_KCS:-}" stop="${CURRENT_STOP_CODE:-}"
  emit_finding "FAIL" "$gate" "$*" "$kcs" "$stop"
}
warn() {
  local gate="${CURRENT_GATE:-0}" kcs="${CURRENT_KCS:-}" stop="${CURRENT_STOP_CODE:-}"
  emit_finding "WARN" "$gate" "$*" "$kcs" "$stop"
}
# _gate6_livemigrate_verdict <where the value comes from>
# Compares evictionStrategy=LiveMigrate with the LiveMigratable condition of the VMI. The value can be set in
# the VM or come from the cluster; a VM that cannot migrate blocks a drain in both cases.
# Reads vmi_exists, _lm_status, _lm_reason and v of the current VM.
# shellcheck disable=SC2329
_gate6_livemigrate_verdict() {
  local _src="${1:-explicit}" _lm_msg
  if [ -z "${vmi_exists:-}" ]; then
    # A stopped VM has no pod to evict. That is a known state and not missing evidence, so the check is
    # deferred and not UNKNOWN. evictionStrategy=None still fails.
    ok "evictionStrategy=LiveMigrate ($_src; spec correct, live-migratability deferred -- $v is not running)"
    GATE_DEFERRED_COUNT[6]=$(( ${GATE_DEFERRED_COUNT[6]:-0} + 1 ))
    return
  fi
  if [ "${_lm_status:-}" = "False" ]; then
    _lm_msg="evictionStrategy=LiveMigrate ($_src) but the VMI reports LiveMigratable=False"
    [ -n "${_lm_reason:-}" ] && _lm_msg="$_lm_msg (reason: $_lm_reason)"
    _lm_msg="$_lm_msg -- KubeVirt refuses to evict it, so node drains and OCP upgrades wait until someone shuts the VM down. Forcing the drain can cause a dirty shutdown that masquerades as a BSOD. Fix the migration blocker, or set evictionStrategy=LiveMigrateIfPossible so a drain shuts the VM down gracefully"
    if [ "${_lm_reason:-}" = "NoTSCFrequencyNotLiveMigratable" ]; then
      _lm_msg="$_lm_msg. See Gate 12: this cluster has no tsc-frequency scheduling labels, which is the root cause for HyperV-reenlightenment Windows VMs"
    fi
    warn_strict "$_lm_msg"
  elif [ "${_lm_status:-}" = "True" ] && _cpu_migration_vm running && [ "$_CM_STATUS" = "stuck" ]; then
    # KubeVirt does not look at the other nodes for this condition (seen on OCP 4.20:
    # True, but the migration failed with NoSuitableNodesForHostModelMigration).
    warn_strict "evictionStrategy=LiveMigrate ($_src) and the VMI reports LiveMigratable=True, but $_CM_TEXT -- node drains and OCP upgrades wait until someone shuts the VM down. Pin a CPU model that all your nodes support, or set evictionStrategy=LiveMigrateIfPossible"
  elif [ "${_lm_status:-}" = "True" ]; then
    ok "LiveMigrate ($_src) and VMI reports LiveMigratable=True (node drain will live-migrate, not hard-reset)"
  else
    unknown_info "evictionStrategy=LiveMigrate ($_src), but the VMI exposes no LiveMigratable condition for $v -- cannot confirm the VM will actually migrate on drain"
  fi
}

# suggest <message>: good to do, but not a problem. It does not change the result.
suggest() {
  finding_text "${CURRENT_GATE:-0}" "$*"
  SUGGESTIONS+=("$FT_TITLE"$'\x1f'"$FT_WHY"$'\x1f'"$FT_FIX"$'\x1f'"$(_vm_label "$CURRENT_VM_NS" "$CURRENT_VM_NAME")")
  if [ "$VERBOSE" -eq 1 ]; then note "  [NOTE] $*"; else note "  [NOTE] $FT_TITLE"; fi
}
# os_command <vm> <namespace>: adds the OS label and the OS annotation.
os_command() {
  printf "oc patch vm %s -n %s --type=merge -p '%s'" "$1" "$2" \
    '{"metadata":{"labels":{"vm.kubevirt.io/os":"windows"}},"spec":{"template":{"metadata":{"annotations":{"vm.kubevirt.io/os":"windows"}}}}}'
}
# Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
# and therefore cannot see the call/read site.
# shellcheck disable=SC2329
warn_strict() {
  if [ "$STRICT" -eq 1 ]; then
    flag "$*"
  else
    warn "$*"
  fi
}
# The three kinds of "no verdict". Never use ok() for these: a pass on evidence
# that was never collected is the most damaging mistake this framework can make.
#   unknown        the check could not run: read denied, data unreadable
#   unknown_guest  nobody collected the evidence from inside the guest
#   unknown_info   the answer is not available, and rerunning will not change that
# When in doubt use unknown(), the only one that --fail-on-unknown blocks on.
_emit_unknown() {
  emit_finding "UNKNOWN" "${CURRENT_GATE:-0}" "$2" "${CURRENT_KCS:-}" "${CURRENT_STOP_CODE:-}" "" "$1"
}
unknown() { _emit_unknown check-failed "$*"; }
# Called from scripts/lib/gates/*.sh, which shellcheck lints separately.
# shellcheck disable=SC2329
unknown_guest() { _emit_unknown guest-evidence "$*"; }
unknown_info() { _emit_unknown advisory "$*"; }

# How many UNKNOWN results block, given the options.
_blocking_unknowns() {
  local n=0
  [ "$FAIL_ON_UNKNOWN" -eq 1 ] && n=$((n + CHECKS_FAILED))
  [ "$REQUIRE_GUEST_EVIDENCE" -eq 1 ] && n=$((n + GUEST_EVIDENCE_MISSING))
  echo "$n"
}
# shellcheck disable=SC2329  # used by scripts/lib/gates/
ok() {
  local gate="${CURRENT_GATE:-0}" kcs="${CURRENT_KCS:-}" stop="${CURRENT_STOP_CODE:-}"
  PASSES=$((PASSES+1))
  emit_finding "OK" "$gate" "$*" "$kcs" "$stop"
}

# defer_note <gate> <message>: the check does not apply now, for example because the VM is stopped.
# Not a pass and not UNKNOWN: it only prints and counts for "DEFERRED CHECKS".
# shellcheck disable=SC2329
defer_note() {
  local gate="$1"
  shift
  local message="$*"
  if ! _details_off; then
    if [ "$USE_COLOR" -eq 1 ]; then printf '\033[34m  [SKIP] %s\033[0m\n' "$message"
    else printf '  [SKIP] %s\n' "$message"; fi
  fi
  GATE_DEFERRED_COUNT[$gate]=$(( ${GATE_DEFERRED_COUNT[$gate]:-0} + 1 ))
}

# Checks reported as OK only because the VM is not running. Gate 13 reports its
# skip without an OK, so it is not part of this.
_skipped_total() {
  echo $(( ${GATE_DEFERRED_COUNT[6]:-0} + ${GATE_DEFERRED_COUNT[11]:-0} + ${GATE_DEFERRED_COUNT[24]:-0} + ${GATE_DEFERRED_COUNT[26]:-0} ))
}

# Helper for setting gate context before each gate block
set_gate() {
  CURRENT_GATE="$1"
  CURRENT_KCS="${2:-}"
  # Count the arguments: ${3:-default} cannot tell "not passed" from "", which Gate 20 passes on purpose.
  if [ "$#" -ge 3 ]; then
    CURRENT_STOP_CODE="$3"
  else
    CURRENT_STOP_CODE="${GATE_STOP_CODES[$1]:-}"
  fi
}

if ! command -v jq >/dev/null 2>&1; then say_red "jq is required"; exit 2; fi
if ! command -v oc >/dev/null 2>&1; then say_red "oc is required"; exit 2; fi

# Resolve --all-namespaces after confirming oc is available
if [ "$ALL_NAMESPACES" -eq 1 ]; then
  if ! _all_ns_json=$(timeout 120 oc get vm -A -o json 2>/dev/null) || [ -z "$_all_ns_json" ]; then
    say_red "Failed to list VMs across all namespaces (check RBAC: needs cluster-wide list on virtualmachines.kubevirt.io)"
    exit 2
  fi
  mapfile -t NAMESPACES < <(echo "$_all_ns_json" | jq -r '[.items[].metadata.namespace] | unique | .[]')
  if [ "${#NAMESPACES[@]}" -eq 0 ]; then
    say_red "No VMs found in any namespace"; exit 1
  fi
fi

if [ -n "$VM_REPORT_DIR" ] && { [ -n "$JSON_MODE$VM$VM_FILE$OUTPUT_DIR" ] || [ "$CLUSTER_SCOPE_ONLY" -eq 1 ]; }; then
  echo "--vm-report-dir cannot be used with --json, --output-dir, --vm-file, --cluster-scope-only or a vm-name" >&2
  exit 2
fi

# Create output directory if requested
if [ -n "$OUTPUT_DIR" ]; then
  mkdir -p "$OUTPUT_DIR" 2>/dev/null || { say_red "Cannot create output directory: $OUTPUT_DIR"; exit 2; }
fi

# --- Data for the cluster gates 8, 9 and 12, read once ---
# From shared/amd-microcode-thresholds.json; the value here is only for a missing or broken file.
AMD_MICROCODE_FIX="0xb002151"
for _mc in "$SCRIPT_DIR/../shared/amd-microcode-thresholds.json" "/usr/share/bsod-detection/shared/amd-microcode-thresholds.json"; do
  [ -f "$_mc" ] || continue
  _mc=$(jq -r '.fixed_version // empty' "$_mc" 2>/dev/null)
  [[ "$_mc" =~ ^0x[0-9a-fA-F]+$ ]] && AMD_MICROCODE_FIX="$_mc"
  break
done
# shellcheck disable=SC2034  # used by scripts/lib/gates/
AMD_MICROCODE_FIX_DEC=$((AMD_MICROCODE_FIX))
# Windows builds with the fix for Sapphire Rapids. Without the file, Gate 7 takes no build as fixed.
# shellcheck disable=SC2034  # used by scripts/lib/gates/
SPR_FIXED_BUILDS=$(jq -c '.fixed_builds' "$SCRIPT_DIR/../shared/sapphire-rapids-fixed-builds.json" 2>/dev/null ||
  jq -c '.fixed_builds' /usr/share/bsod-detection/shared/sapphire-rapids-fixed-builds.json 2>/dev/null)
CACHED_NODES_JSON=""
CACHED_AMD_RISK=0
CACHED_CPU_VENDOR_AMD=0
CACHED_AMD_FAMILY1A_NODES=""
CACHED_AMD_INFO=""
# Count of AMD nodes whose cpu-family label is missing. Gate 8 cannot assess
# the KCS-7132511 (0x4E) Family 1Ah risk for these -- it must NOT report [ OK ].
CACHED_AMD_UNKNOWN_FAMILY=0
# "node=value" lines for Gate 24: is the node AMD, and its kernel version.
CACHED_NODE_AMD_FLAG=""
CACHED_NODE_KERNEL_VERSIONS=""
CACHED_CLUSTER_EVICTION=""
CACHED_CLUSTER_EVICTION_SOURCE=""
# Probe microcode via oc debug (opt-out with BSOD_SKIP_MICROCODE_PROBE=1 for air-gapped/CI)
# shellcheck disable=SC2034  # used by scripts/lib/gates/
SKIP_MICROCODE_PROBE="${BSOD_SKIP_MICROCODE_PROBE:-0}"

# _oc_fetch sets <var> to the JSON, or to '{"items":[]}' and <var>_ERR=1 if the read failed. An empty list
# looks the same as a cluster that nobody may read, so a gate must check _ERR (_require_evidence) before
# it says OK.
#
# Only these can come from the cache of cnv-mtv-plan-gate.sh, which runs one audit for each VM. Never add
# VMs or VMIs of one namespace: their status changes during a wave.
_OC_CACHEABLE=" CACHED_NODES_JSON CACHED_TEMPLATES_JSON CACHED_CLUSTER_INSTANCETYPES_JSON CACHED_CLUSTER_PREFERENCES_JSON CACHED_SCOPE_VM_JSON CACHED_PV_JSON CACHED_STORAGECLASSES_JSON "

# BSOD_CLUSTER_CACHE_DIR can be set by anyone, also to a folder that stays. The cache is used only if it
# comes from the same API server and is younger than BSOD_CLUSTER_CACHE_TTL (900 s). The file name has a
# checksum of the oc arguments, so a changed query never gets an old answer. Checked once per process.
_CACHE_IDENTITY_CHECKED=0
_BSOD_CACHE_TTL="${BSOD_CLUSTER_CACHE_TTL:-900}"

_cache_identity_ok() {
  [ "$_CACHE_IDENTITY_CHECKED" -eq 1 ] && return 0
  _CACHE_IDENTITY_CHECKED=1
  local __dir="${BSOD_CLUSTER_CACHE_DIR:-}"
  [ -n "$__dir" ] || return 0
  # An unusable cache dir must disable caching, never abort the audit.
  mkdir -p "$__dir" 2>/dev/null || { BSOD_CLUSTER_CACHE_DIR=""; return 0; }

  local __server __stamp __want __have __age __now __stamped
  __server=$(timeout 10 oc whoami --show-server 2>/dev/null || echo "unknown")
  __want="server=${__server}"
  __stamp="$__dir/.bsod-cache-identity"
  __now=$(date +%s)

  if [ -f "$__stamp" ]; then
    __have=$(head -1 "$__stamp" 2>/dev/null)
    __stamped=$(sed -n '2p' "$__stamp" 2>/dev/null)
    case "$__stamped" in ''|*[!0-9]*) __stamped=0 ;; esac
    __age=$(( __now - __stamped ))
    if [ "$__have" = "$__want" ] && [ "$__age" -ge 0 ] && [ "$__age" -le "$_BSOD_CACHE_TTL" ]; then
      return 0   # same cluster, fresh enough
    fi
    # Purge ONLY the files this script owns. Never `rm -rf` the directory: a
    # caller may have pointed BSOD_CLUSTER_CACHE_DIR at a path holding other
    # data, and silently deleting that would be far worse than a stale cache.
    local __v
    for __v in $_OC_CACHEABLE; do rm -f "$__dir/$__v".*.json 2>/dev/null; done
    rm -f "$__stamp" 2>/dev/null
    if [ "$__have" = "$__want" ]; then
      info "  (cluster cache discarded: older than ${_BSOD_CACHE_TTL}s)"
    else
      info "  (cluster cache discarded: belongs to a different cluster)"
    fi
  fi
  printf '%s\n%s\n' "$__want" "$__now" > "$__stamp" 2>/dev/null || true
  return 0
}

# --- One file for each VM, written by one jq ---
# Reading one VM must not parse the whole list again (design-decisions.md, "Speed of the audit").
# JSON escapes tabs and newlines, so one line for each object is safe.
# Create the folder and its trap here: a trap in a command substitution would delete it at once.
_INDEX_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/bsod-audit-idx.XXXXXX" 2>/dev/null) || _INDEX_ROOT=""
trap 'rm -rf "${_INDEX_ROOT:-}"; pq_cleanup' EXIT

# _index_build <slot> <json-doc> -> echoes the index dir (empty on failure).
# One jq pass over the list, one file per item, keyed by metadata.name.
_index_build() {
  local __slot="$1" __doc="$2" __dir __name __body
  [ -n "$_INDEX_ROOT" ] || return 0
  __dir="$_INDEX_ROOT/$__slot"
  rm -rf "$__dir" 2>/dev/null
  mkdir -p "$__dir" 2>/dev/null || return 0
  while IFS=$'\t' read -r __name __body; do
    # k8s object names are DNS-1123 and cannot contain '/', so the name is a
    # safe leaf filename. Skip anything unexpected rather than trusting it.
    case "$__name" in ''|*/*|.|..) continue ;; esac
    printf '%s' "$__body" > "$__dir/$__name.json"
  done < <(printf '%s' "$__doc" | jq -r '.items[]? | "\(.metadata.name)\t\(tojson)"' 2>/dev/null)
  printf '%s' "$__dir"
}

# _index_get <index-dir> <name> -- echoes the object, or nothing if absent.
# Absence is indistinguishable from the old `.[$n] // empty`, which every
# caller already treats as "not present".
_index_get() {
  local __dir="$1" __name="$2"
  [ -n "$__dir" ] || return 0
  [ -f "$__dir/$__name.json" ] || return 0
  printf '%s' "$(<"$__dir/$__name.json")"
}

_oc_cache_path() {  # _oc_cache_path <var-name> <oc-args...> -> path, or empty
  local __v="$1"; shift
  [ -n "${BSOD_CLUSTER_CACHE_DIR:-}" ] || return 0
  case "$_OC_CACHEABLE" in
    *" $__v "*) : ;;
    *) return 0 ;;
  esac
  [ -n "${BSOD_CLUSTER_CACHE_DIR:-}" ] || return 0
  local __key
  __key=$(printf '%s ' "$@" | cksum | tr -d ' ' )
  printf '%s/%s.%s.json' "$BSOD_CLUSTER_CACHE_DIR" "$__v" "$__key"
}

_oc_fetch() {   # _oc_fetch <var-name> <what> -- <oc args...>
  local __var="$1" __what="$2"; shift 3
  local __out __rc __attempt=0 __cache
  # Kept apart from stdout: `oc` prints warnings there on success too, and one
  # line of text in front of the JSON would make the whole result unreadable.
  local __err="" __errfile=/dev/null
  [ -n "$_INDEX_ROOT" ] && __errfile="$_INDEX_ROOT/oc-stderr"

  # In the cache: no API call.
  __cache=$(_oc_cache_path "$__var" "$@")
  if [ -n "$__cache" ] && [ -s "$__cache" ]; then
    printf -v "$__var" '%s' "$(cat "$__cache")"
    printf -v "${__var}_ERR" '%s' '0'
    return 0
  fi

  # Try again after an error that can pass, such as 429 or a restart of the API server. Otherwise one short
  # error is UNKNOWN for the whole run and can block a migration. BSOD_OC_RETRIES=0 turns this off (tests).
  local __max="${BSOD_OC_RETRIES:-2}"
  while :; do
    __out=$(timeout 120 oc "$@" -o json 2>"$__errfile"); __rc=$?
    __err=$(cat "$__errfile" 2>/dev/null)
    if [ "$__rc" -eq 0 ]; then
      printf '%s' "$__out" | jq -e 'type == "object"' >/dev/null 2>&1 && break
      __rc=1; __err="the reply was not valid JSON"
    elif [ "$__rc" -eq 124 ]; then
      __err="no reply within 120 seconds"
    fi
    [ "$__attempt" -ge "$__max" ] && break
    # Do not retry what will fail again: missing permissions, bad requests, and a broken kubeconfig, which
    # made a run take 38 s instead of 1 s.
    if printf '%s' "$__err" | grep -qiE 'forbidden|unauthorized|cannot list|not found|no matches for kind|invalid|bad request|missing or incomplete configuration|no configuration has been provided|must be logged in'; then
      break
    fi
    __attempt=$((__attempt + 1))
    sleep $((__attempt * 2))   # 2s, 4s
  done
  if [ "$__attempt" -gt 0 ] && [ "$__rc" -eq 0 ]; then
    info "  (recovered $__what after $__attempt retry attempt(s))"
  fi

  if [ "$__rc" -ne 0 ]; then
    printf -v "$__var" '%s' '{"items":[]}'
    printf -v "${__var}_ERR" '%s' '1'
    # First line only: oc errors can be multi-line, and the gate output is
    # meant to stay scannable.
    ACQUISITION_ERRORS="${ACQUISITION_ERRORS}${__what}: ${__err%%$'\n'*}"$'\n'
    return 1
  fi
  printf -v "$__var" '%s' "$__out"
  printf -v "${__var}_ERR" '%s' '0'
  # Only good answers go into the cache. A stored error would make every VM of a wave UNKNOWN.
  if [ -n "$__cache" ]; then
    mkdir -p "$BSOD_CLUSTER_CACHE_DIR" 2>/dev/null && \
      printf '%s' "$__out" > "$__cache" 2>/dev/null || true
  fi
  return 0
}

# _require_evidence <err-flag> <what>: prints [UNKN] and returns 1 if the data could not be read:
#   if _require_evidence "$CACHED_NODES_JSON_ERR" "worker nodes"; then ok "..."; fi
# shellcheck disable=SC2329  # used by scripts/lib/gates/
_require_evidence() {
  local __err="${1:-0}" __what="$2"
  if [ "$__err" = "1" ]; then
    unknown "$__what could not be read from the cluster -- this check could not be evaluated (see ACQUISITION ERRORS above). Absence of evidence is not evidence of absence."
    return 1
  fi
  return 0
}

ACQUISITION_ERRORS=""
# Nodes whose AMD family comes from the host-model-cpu label. Gate 8 says so.
CACHED_AMD_FAMILY_SOURCE=""

if command -v oc >/dev/null 2>&1; then
  # Before the first read, and not in _oc_cache_path: that runs in $(...), which would catch the message.
  _cache_identity_ok
  _oc_fetch CACHED_NODES_JSON "worker nodes" -- get nodes -l node-role.kubernetes.io/worker
  CACHED_SCHEDULABLE_NODES=$(echo "$CACHED_NODES_JSON" | jq -r '.items[].metadata.name')
  for node in $CACHED_SCHEDULABLE_NODES; do
    node_json=$(echo "$CACHED_NODES_JSON" | jq --arg n "$node" '.items[] | select(.metadata.name == $n)')
    is_amd=$(echo "$node_json" | jq -r '
      [.metadata.labels | to_entries[]
       | select(.key | test("cpu-vendor.*AMD"; "i"))] | length')
    # For every node, because a Windows VM can run on any of them (Gate 24).
    _g24_kernel_version=$(echo "$node_json" | jq -r '.status.nodeInfo.kernelVersion // ""')
    CACHED_NODE_KERNEL_VERSIONS="${CACHED_NODE_KERNEL_VERSIONS}${node}=${_g24_kernel_version}"$'\n'
    if [ "${is_amd:-0}" -gt 0 ]; then
      CACHED_NODE_AMD_FLAG="${CACHED_NODE_AMD_FLAG}${node}=1"$'\n'
      # shellcheck disable=SC2034  # used by scripts/lib/gates/
      CACHED_CPU_VENDOR_AMD=1
      # KubeVirt has no label for the CPU family, so it comes from host-model-cpu.node.kubevirt.io/<model>:
      # Rome=17h, Milan and Genoa=19h, Turin=1Ah. KCS-7132511 is only about family 1Ah, models 00h-0Fh.
      # An unknown model must stay "unknown": it can be a newer CPU with the problem.
      cpu_family=$(echo "$node_json" | jq -r '
        [.metadata.labels | to_entries[]
         | select(.key | test("cpu-family.*node.kubevirt.io"))]
        | .[0].key // "" | if . == "" then "unknown" else (split("/")[1] // "unknown") end')
      if [ "$cpu_family" = "unknown" ]; then
        host_model=$(echo "$node_json" | jq -r '
          [.metadata.labels | to_entries[]
           | select(.key | test("host-model-cpu.node.kubevirt.io"))]
          | .[0].key // "" | if . == "" then "" else (split("/")[1] // "") end')
        case "$(printf '%s' "$host_model" | tr '[:upper:]' '[:lower:]')" in
          *turin*)                 cpu_family="26" ;;   # Zen 5, Family 1Ah -- the KCS-7132511 family
          *rome*|*naples*)         cpu_family="23" ;;   # Zen 2 / Zen 1, Family 17h
          *milan*|*genoa*|*bergamo*|*siena*) cpu_family="25" ;;  # Zen 3 / Zen 4, Family 19h
          *)                       : ;;                 # unrecognised -> stays "unknown"
        esac
        [ "$cpu_family" != "unknown" ] && \
          CACHED_AMD_FAMILY_SOURCE="${CACHED_AMD_FAMILY_SOURCE}${node}=host-model-cpu/${host_model}"$'\n'
      fi
      if [ "$cpu_family" = "26" ] || [ "$cpu_family" = "0x1a" ]; then
        # shellcheck disable=SC2034  # used by scripts/lib/gates/
        CACHED_AMD_RISK=1
        CACHED_AMD_FAMILY1A_NODES="${CACHED_AMD_FAMILY1A_NODES}${node}"$'\n'
      elif [ "$cpu_family" = "unknown" ]; then
        CACHED_AMD_UNKNOWN_FAMILY=$((CACHED_AMD_UNKNOWN_FAMILY+1))
        CACHED_AMD_INFO="${CACHED_AMD_INFO}node $node: AMD node without cpu-family label -- cannot assess 0x4E risk; label node or verify microcode manually\n"
      fi
    fi
  done

  # The TSC frequency for Gate 12. cpu-timer.node.kubevirt.io/tsc-frequency has it as the value. The
  # scheduling label has it in the key, and counts only if the node has exactly one (CLAUDE.md).
  # shellcheck disable=SC2034  # used by scripts/lib/gates/
  CACHED_TSC_LABELS=$(echo "$CACHED_NODES_JSON" | jq -r '
    .items[] | . as $n |
    ($n.metadata.labels["cpu-timer.node.kubevirt.io/tsc-frequency"] // "") as $direct |
    ([$n.metadata.labels | keys[] | select(startswith("scheduling.node.kubevirt.io/tsc-frequency-")) | ltrimstr("scheduling.node.kubevirt.io/tsc-frequency-")] | unique) as $sched |
    (if $direct != "" then $direct elif ($sched | length) == 1 then $sched[0] else "" end) as $val |
    ($n.metadata.name + "=" + $val)' 2>/dev/null | grep -v '=$')

  # CPU and memory hotplug limits (used by Gate 14 per-VM and Gate 18)
  # and the default CPU model (Gates 4, 6 and 7)
  # and the KubeVirt version (Gate 27)
  if gate_enabled 4 || gate_enabled 6 || gate_enabled 7 || gate_enabled 14 || gate_enabled 18 || gate_enabled 27; then
    _oc_fetch CACHED_KUBEVIRT_JSON "KubeVirt configuration" -- get kubevirt -n openshift-cnv
  fi

  # Volumes and storage classes (Gate 28)
  if gate_enabled 28 && [ -z "$VM_FILE" ] && [ "$CLUSTER_SCOPE_ONLY" -eq 0 ]; then
    _oc_fetch CACHED_PV_JSON "persistent volumes" -- get pv
    _oc_fetch CACHED_STORAGECLASSES_JSON "storage classes" -- get storageclass
  fi

  # Pre-cache cluster-default eviction strategy (used by Gate 6 per-VM)
  CACHED_CLUSTER_EVICTION=$(timeout 60 oc get hyperconverged kubevirt-hyperconverged -n openshift-cnv \
    -o jsonpath='{.spec.virtualization.evictionStrategy}' 2>/dev/null)
  if [ -n "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION_SOURCE="hco-v1"
  fi
  if [ -z "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION=$(timeout 60 oc get hyperconverged kubevirt-hyperconverged -n openshift-cnv \
      -o jsonpath='{.spec.evictionStrategy}' 2>/dev/null)
    [ -n "$CACHED_CLUSTER_EVICTION" ] && CACHED_CLUSTER_EVICTION_SOURCE="hco-v1beta1"
  fi
  if [ -z "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION=$(timeout 60 oc get kubevirt -n openshift-cnv \
      -o jsonpath='{.items[0].spec.configuration.evictionStrategy}' 2>/dev/null)
    # shellcheck disable=SC2034 # reserved for JSON output / diagnostic context
    [ -n "$CACHED_CLUSTER_EVICTION" ] && CACHED_CLUSTER_EVICTION_SOURCE="kubevirt"
  fi

  # Pre-cache templates, instancetypes, preferences (Gates 17-19)
  # shellcheck disable=SC2034  # used by scripts/lib/gates/
  CACHED_TEMPLATES_JSON=""
  CACHED_CLUSTER_INSTANCETYPES_JSON=""
  CACHED_CLUSTER_PREFERENCES_JSON=""

  # Determine instancetype API availability from thresholds
  INSTANCETYPE_GA="false"
  if [ -n "$THRESHOLDS_JSON" ] && [ -n "$STREAM" ]; then
    INSTANCETYPE_GA=$(echo "$THRESHOLDS_JSON" | jq -r \
      --arg stream "$STREAM" \
      'if .streams[$stream].instancetype_ga == true then "true" else "false" end')
  elif [ -n "$THRESHOLDS_JSON" ]; then
    # No stream detected but thresholds available; assume GA for OCP 4.14+
    INSTANCETYPE_GA="true"
  fi

  if gate_enabled 17; then
    _oc_fetch CACHED_TEMPLATES_JSON "Windows templates (openshift ns)" -- \
      get template -n openshift -l "template.kubevirt.io/type"
  fi

  if [ "$INSTANCETYPE_GA" = "true" ]; then
    # Not only for Gate 18: the VM loop needs them for stopped VMs, also when --stop-code skips the gate.
    _oc_fetch CACHED_CLUSTER_INSTANCETYPES_JSON "cluster instancetypes" -- \
      get virtualmachineclusterinstancetype
    CACHED_CLUSTER_INSTANCETYPES_INDEX=$(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || echo '{}')
    # Not only for Gate 19, for the same reason.
    _oc_fetch CACHED_CLUSTER_PREFERENCES_JSON "cluster preferences" -- \
      get virtualmachineclusterpreference
    CACHED_CLUSTER_PREFERENCES_INDEX=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || echo '{}')
  fi
fi

# --- Header ---
print_header() {
  local _newest _older
  echo "=============================================================="
  if [ "$ALL_NAMESPACES" -eq 1 ]; then
    echo " Windows BSOD risk audit: all namespaces (${#NAMESPACES[@]} found)"
  elif [ "${#NAMESPACES[@]}" -gt 1 ]; then
    echo " Windows BSOD risk audit: ${#NAMESPACES[@]} namespaces"
  else
    echo " Windows BSOD risk audit: namespace ${NAMESPACES[0]:-}"
  fi
  if [ -n "$STREAM" ]; then
    _newest="recommended virtio-win: $DRIVER_BASELINE or later"
    [ -n "$STREAM_MAX" ] && [ -z "$STREAM_IMAGE_FIXED" ] && _newest="$_newest (the cluster's own image has only $STREAM_MAX)"
    if [ "$STREAM_OCP" = "$OCP_VER" ]; then
      echo " OCP $OCP_VER ($STREAM), $_newest"
      [ -n "$STREAM_NOTE" ] && echo " Note: $STREAM_NOTE"
    else
      echo " OCP $OCP_VER, $_newest"
      echo " Note: this tool does not know OCP $OCP_VER yet. It uses the driver limits of $STREAM_OCP ($STREAM)."
    fi
    jq -e --arg v "$OCP_VER" '(.tested_ocp_versions // [$v]) | index($v)' "$THRESHOLD_FILE" >/dev/null 2>&1 ||
      echo " Note: this tool has not been tested on a live OCP $OCP_VER cluster."
    _older="${STREAM_FAIL:+FAIL below $STREAM_FAIL}"
    # Every version without all fixes warns, also on a stream without its own limit.
    _older="$_older${_older:+, }WARN below $DRIVER_BASELINE"
    echo " Guest driver limits: $_older"
  else
    echo " OCP version ${OCP_VER:+$OCP_VER }not known. Recommended virtio-win: $DRIVER_BASELINE or later"
  fi
  if [ -n "$STOP_CODES" ]; then
    echo " Stop-code filter: $STOP_CODES"
  fi
  echo "=============================================================="
}
[ "$JSON_MODE" != "" ] || print_header

# --- Cluster-scope report (gates 8, 9 cluster-level, 12) ---
# Suppressed when --per-vm-only is set (plan gate prints these once separately).
if [ "$PER_VM_ONLY" -eq 0 ]; then
  CURRENT_VM_NS="__cluster__"
  CURRENT_VM_NAME=""

  note ""
  note "============ CLUSTER-SCOPE CHECKS ============"

  # --- The VMs in scope, read once for all cluster gates ---
  # With -A the answer is the same for every VM of a wave, so it can be cached. The loop over namespaces
  # uses _scope_doc, which is never cached: one key cannot hold several namespaces.
  # _ERR, and not an empty list, says that VMs could not be read.
  CACHED_SCOPE_VM_JSON=""
  CACHED_SCOPE_VM_JSON_ERR=0
  if [ "$ALL_NAMESPACES" -eq 1 ]; then
    _oc_fetch CACHED_SCOPE_VM_JSON "VMs across all namespaces" -- get vm -A \
      || CACHED_SCOPE_VM_JSON_ERR=1
  else
    _scope_vm_docs=""
    for _scope_ns in "${NAMESPACES[@]}"; do
      _scope_doc=""
      _oc_fetch _scope_doc "VMs in namespace $_scope_ns (cluster-scope)" -- get vm -n "$_scope_ns" \
        || CACHED_SCOPE_VM_JSON_ERR=1
      [ -n "$_scope_doc" ] && _scope_vm_docs="${_scope_vm_docs}${_scope_doc}"$'\n'
    done
    CACHED_SCOPE_VM_JSON=$(printf '%s' "$_scope_vm_docs" | jq -s '{items: ([.[].items] | add // [])}' 2>/dev/null)
  fi
  # shellcheck disable=SC2034  # used by scripts/lib/gates/
  [ -z "$CACHED_SCOPE_VM_JSON" ] && CACHED_SCOPE_VM_JSON_ERR=1

  # Say why the checks below are UNKNOWN.
  if [ -n "$ACQUISITION_ERRORS" ]; then
    note ""
    note "  !! ACQUISITION ERRORS -- the cluster API could not be read:"
    while IFS= read -r _ae; do
      [ -n "$_ae" ] && note "     $_ae"
    done <<< "$ACQUISITION_ERRORS"
    # Deliberately avoids printing a literal "[ OK ]" here -- the string is
    # what tooling and the api-unavailable regression fixture grep for.
    note "     Checks depending on this data are reported as UNKNOWN, never as passing."
    note "     Common causes: expired token, missing ClusterRoleBinding (see tekton/rbac.yaml),"
    note "     or a namespaced ServiceAccount running a cluster-scoped audit."
    note ""
  fi

  gate_08_evaluate_cluster
  gate_09_evaluate_cluster
  gate_12_evaluate_cluster
  gate_17_evaluate_cluster
  gate_18_evaluate_cluster
  gate_19_evaluate_cluster
  gate_20_evaluate_cluster

  [ $((FINDINGS + WARNINGS + UNKNOWNS)) -gt 0 ] || note "  no problems found"
  info "============ END CLUSTER-SCOPE CHECKS ============"

  # Capture cluster-scope findings for JSON
  if [ "${#CURRENT_VM_FINDINGS[@]}" -gt 0 ]; then
    mapfile -t JSON_FINDINGS_CLUSTER < <(findings_json '.[]' -c)
  fi
  CURRENT_VM_FINDINGS=()

  # Copy the counts before the VM loop adds to them.
  CLUSTER_SCOPE_FAIL_COUNT=$FINDINGS
  CLUSTER_SCOPE_WARN_COUNT=$WARNINGS
  CLUSTER_SCOPE_UNKNOWN_COUNT=$UNKNOWNS
  CLUSTER_SCOPE_CHECK_FAILED_COUNT=$CHECKS_FAILED
fi

# If --cluster-scope-only, skip the per-VM loop and exit with FAIL semantics.
if [ "$CLUSTER_SCOPE_ONLY" -eq 1 ]; then
  if [ "$JSON_MODE" = "" ]; then
    print_problems
    echo
    echo "=============================================================="
    if [ "$FINDINGS" -eq 0 ] && [ "$WARNINGS" -eq 0 ] && [ "$UNKNOWNS" -eq 0 ]; then
      say_green " Cluster-scope: no findings."
    elif [ "$FINDINGS" -eq 0 ]; then
      say_amber " Cluster-scope: no hard failures. $WARNINGS warning(s)."
    else
      say_red " Cluster-scope: $FINDINGS hard finding(s)."
      [ "$WARNINGS" -gt 0 ] && say_amber " $WARNINGS additional warning(s)."
    fi
    if [ "$UNKNOWNS" -gt 0 ]; then
      echo " $UNKNOWNS check(s) could not be completed (not the same as passed)."
    fi
    echo "=============================================================="
  elif [ "$JSON_MODE" = "doc" ]; then
    # Through a file, because a long list does not fit on the command line (see the report below).
    _cso_tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/bsod-audit-cso.XXXXXX")
    printf '%s' "$(printf '%s\n' "${JSON_FINDINGS_CLUSTER[@]:-}" | jq -s '.')" > "$_cso_tmpdir/cluster_findings.json"
    jq -n \
      --arg version "1.0" \
      --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      --arg ocp_version "$OCP_VER" \
      --arg stream "$STREAM" --arg newest "$([ -n "$STREAM_IMAGE_FIXED" ] || echo "$STREAM_MAX")" --arg stream_ocp "$STREAM_OCP" \
      --slurpfile _cluster_findings "$_cso_tmpdir/cluster_findings.json" \
      --argjson fail "$CLUSTER_SCOPE_FAIL_COUNT" \
      --argjson warn "$CLUSTER_SCOPE_WARN_COUNT" \
      --argjson unknown "$CLUSTER_SCOPE_UNKNOWN_COUNT" \
      --argjson check_failed "$CLUSTER_SCOPE_CHECK_FAILED_COUNT" \
      --argjson prefs "$PREFS_WITHOUT_HYPERV_JSON" \
      '{version: $version, timestamp: $timestamp, ocp_version: $ocp_version, stream: $stream, stream_ocp_version: $stream_ocp, newest_virtio_win: $newest, cluster_scope: {findings: $_cluster_findings[0], preferences_without_hyperv: $prefs, fail_count: $fail, warn_count: $warn, unknown_count: $unknown, check_failed_count: $check_failed}, vms: [], summary: {total_vms: 0, fail: $fail, warn: $warn, unknown: $unknown, pass: 0, evidence_completeness_pct: 0, evidence_gap_count: 0, qga_channel: {ok: 0, warn: 0, deferred: 0}, deferred_counts: {}}}'
    rm -rf "$_cso_tmpdir"
  elif [ "$JSON_MODE" = "ndjson" ]; then
    jq -c -n --argjson fail "$FINDINGS" --argjson warn "$WARNINGS" --argjson unknown "$UNKNOWNS" \
      '{type: "summary", total_vms: 0, fail: $fail, warn: $warn, unknown: $unknown, pass: 0, evidence_completeness_pct: 0, evidence_gap_count: 0, qga_channel: {ok: 0, warn: 0, deferred: 0}, deferred_counts: {}}'
  fi
  if [ "$FINDINGS" -gt 0 ]; then
    exit 1
  fi
  # The check at the end of the script is not reached with --cluster-scope-only.
  if [ "$(_blocking_unknowns)" -gt 0 ]; then
    [ "$JSON_MODE" = "" ] && say_red "EXIT 1: $(_blocking_unknowns) cluster check(s) could not run, so the cluster was not fully checked."
    exit 1
  fi
  exit 0
fi

# print_vm_report <vm>: the same text as a run for only this VM.
print_vm_report() {
  # The functions that are called here see these values instead of the global ones.
  local VM="$1" ALL_NAMESPACES=0 UNIDENTIFIED_VMS="" USE_COLOR=0
  local -a NAMESPACES=("$current_ns") ORIG_ARGS=(--per-vm-only "$current_ns" "$1")
  [ "$VERBOSE" -eq 1 ] && ORIG_ARGS=(--verbose "${ORIG_ARGS[@]}")
  print_header; check_vms "$VM"; print_summary
}

# write_vm_reports: one report for each VM in $vms. Each VM gets its own subshell, which starts with
# the data of the namespace and with empty counters. Only a complete report gets its final name.
VM_REPORTS=0 VM_REPORTS_FAILED=0
write_vm_reports() {
  local v file
  mkdir -p "$VM_REPORT_DIR/$current_ns" || { VM_REPORTS_FAILED=$((VM_REPORTS_FAILED+1)); return; }
  # Connect to Prometheus here: a subshell would do it again for each VM.
  pq_available || true
  for v in $vms; do
    file="$VM_REPORT_DIR/$current_ns/$v"
    if ( print_vm_report "$v" ) > "$file.part" 2> "$file.err" && mv "$file.part" "$file.txt"; then
      VM_REPORTS=$((VM_REPORTS+1))
    else
      VM_REPORTS_FAILED=$((VM_REPORTS_FAILED+1))
      rm -f "$file.part"
    fi
    [ -s "$file.err" ] || rm -f "$file.err"
  done
}

# --- Per-namespace VM loop ---
TOTAL_PASS=0
_VM_PROGRESS=0

for current_ns in "${NAMESPACES[@]}"; do
  CURRENT_VM_NS="$current_ns"

  # Batch-fetch all VMs in namespace (eliminates per-VM oc get calls)
  local_selector=""
  [ -n "$LABEL_SELECTOR" ] && local_selector="-l $LABEL_SELECTOR"

  if [ -n "$VM" ]; then
    vms="$VM"
    # Single VM mode: fetch just this one
    if [ -n "$VM_FILE" ]; then
      CACHED_VM_LIST_JSON=$(jq -c . "$VM_FILE" 2>/dev/null)
    else
      CACHED_VM_LIST_JSON=$(timeout 120 oc get vm "$VM" -n "$current_ns" -o json 2>/dev/null || echo "")
    fi
    if [ -z "$CACHED_VM_LIST_JSON" ]; then
      set_gate 0
      # We could not look, so this is UNKNOWN and not a risk.
      unknown "cannot read VM $VM in namespace $current_ns"
      continue
    fi
    # Wrap single VM in items array for consistent handling
    CACHED_VM_LIST_JSON=$(echo "$CACHED_VM_LIST_JSON" | jq '{items: [.]}')
  elif [ "$ALL_VMS" -eq 1 ]; then
    # _oc_fetch, so that "no permission" does not look like "no VMs".
    # shellcheck disable=SC2086
    _oc_fetch CACHED_VM_LIST_JSON "VMs in namespace $current_ns" -- get vm -n "$current_ns" $local_selector
    vms=$(echo "$CACHED_VM_LIST_JSON" | jq -r '.items[].metadata.name')
  else
    # shellcheck disable=SC2086
    _oc_fetch CACHED_VM_LIST_JSON "VMs in namespace $current_ns" -- get vm -n "$current_ns" $local_selector
    vms=$(echo "$CACHED_VM_LIST_JSON" | jq -r ".items[] | $_WIN_VM_JQ_SELECT | .metadata.name")
  fi

  # The VMIs of this namespace, read once. If CACHED_VMI_LIST_JSON_ERR=1, a missing VMI does not mean that the
  # VM is stopped: use _require_evidence before OK.
  CACHED_VMI_LIST_JSON=""
  if [ -n "$VM_FILE" ]; then
    CACHED_VMI_LIST_JSON='{"items":[]}'
  else
    _oc_fetch CACHED_VMI_LIST_JSON "VMIs in namespace $current_ns" -- get vmi -n "$current_ns"
  fi

  # List what the Windows filter left out but nothing identifies as another OS.
  # Silence here would hide exactly the VMs nobody has labelled.
  _ns_unidentified=""
  if [ -z "$VM" ] && [ "$ALL_VMS" -eq 0 ]; then
    _ns_unidentified=$(printf '%s\n%s\n' "$CACHED_VM_LIST_JSON" "$CACHED_VMI_LIST_JSON" \
      | jq -rs --arg non_win "$_NON_WIN_OS_HINT_RE" "$_GUEST_CLASS_JQ"'
        ([.[1].items[]? | {key: .metadata.name, value: .}] | from_entries) as $vmis
        | .[0].items[] | select(guest_class($vmis[.metadata.name]) == "unidentified")
        | "\(.metadata.namespace)/\(.metadata.name)"')
    [ -n "$_ns_unidentified" ] && UNIDENTIFIED_VMS="${UNIDENTIFIED_VMS}${_ns_unidentified}"$'\n'
  fi

  if [ -z "$vms" ]; then
    if [ "${CACHED_VM_LIST_JSON_ERR:-0}" = "1" ]; then
      # "0 VMs" means here that we could not look.
      set_gate 0
      unknown "VM list for namespace $current_ns could not be read -- this namespace could not be audited (see ACQUISITION ERRORS above)"
      continue
    fi
    if [ "${#NAMESPACES[@]}" -eq 1 ] && [ -z "$_ns_unidentified" ]; then
      say_red "No VMs found in namespace $current_ns (use --all-vms to include non-Windows VMs)"
      exit 1
    fi
    continue
  fi

  # One file for each VM.
  CACHED_VM_INDEX_DIR=$(_index_build "vm" "$CACHED_VM_LIST_JSON")

  CACHED_VMI_INDEX_DIR=$(_index_build "vmi" "$CACHED_VMI_LIST_JSON")

  # Preferences and instance types of this namespace. spec.preference.kind and spec.instancetype.kind say
  # whether a VM uses these or the ones of the cluster. This needs the permissions in tekton/rbac.yaml.
  CACHED_NS_PREFERENCES_INDEX='{}'
  CACHED_NS_INSTANCETYPES_INDEX='{}'
  CACHED_NS_PREFERENCES_ERR=0 CACHED_NS_INSTANCETYPES_ERR=0
  if [ "$INSTANCETYPE_GA" = "true" ]; then
    CACHED_NS_PREFERENCES_INDEX=$(timeout 60 oc get virtualmachinepreference -n "$current_ns" -o json 2>/dev/null \
      | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || true)
    [ -z "$CACHED_NS_PREFERENCES_INDEX" ] && { CACHED_NS_PREFERENCES_INDEX='{}'; CACHED_NS_PREFERENCES_ERR=1; }
    CACHED_NS_INSTANCETYPES_INDEX=$(timeout 60 oc get virtualmachineinstancetype -n "$current_ns" -o json 2>/dev/null \
      | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || true)
    [ -z "$CACHED_NS_INSTANCETYPES_INDEX" ] && { CACHED_NS_INSTANCETYPES_INDEX='{}'; CACHED_NS_INSTANCETYPES_ERR=1; }
  fi

  # Initialize namespace counters
  NS_VM_COUNT["$current_ns"]=0
  NS_FAIL_COUNT["$current_ns"]=0
  NS_WARN_COUNT["$current_ns"]=0
  NS_UNKNOWN_COUNT["$current_ns"]=0
  NS_PASS_COUNT["$current_ns"]=0

  _ns_vm_total=$(echo "$vms" | wc -w)

  # The checks of the given VMs. A function, so that --vm-report-dir can run it for one VM at a time.
  check_vms() {
  for v in "$@"; do
    _IN_VM_LOOP=1
    _POSSIBLE_WINDOWS=0
    _VM_PROGRESS=$((_VM_PROGRESS+1))
    CURRENT_VM_NAME="$v"
    CURRENT_VM_FINDINGS=()
    [ "${RS_CONFIG_LOADED:-0}" -eq 1 ] && rs_reset
    local_findings_before=$FINDINGS
    local_passes_before=$PASSES
    _skipped_before=$(_skipped_total)
    local_warnings_before=$WARNINGS
    local_unknowns_before=$UNKNOWNS
    local_checks_failed_before=$CHECKS_FAILED
    local_guest_missing_before=$GUEST_EVIDENCE_MISSING

    # Progress indicator on stderr (not captured in report output)
    if [ "$JSON_MODE" = "" ] && [ "$SUMMARY_ONLY" -eq 1 ] && [ -t 2 ]; then
      printf '\r\033[K  [%d] Checking %s/%s...' "$_VM_PROGRESS" "$current_ns" "$v" >&2
    fi

    if [ "$SUMMARY_ONLY" -eq 0 ]; then
      note ""
      note "############# VM: $current_ns/$v #############"
    fi

    # O(1) lookup from pre-indexed VM object
    spec=$(_index_get "$CACHED_VM_INDEX_DIR" "$v")
    if [ -z "$spec" ] || [ "$spec" = "null" ]; then
      set_gate 0
      flag "cannot read VM $v"
      continue
    fi

    _vmi_json=$(_index_get "$CACHED_VMI_INDEX_DIR" "$v")
    # What the VM and its VMI say, read at once: one jq for each value makes large fleets slow.
    # Unit separator, not tab: `read` treats tabs as whitespace and drops empty fields.
    IFS=$'\x1f' read -r _guest_class vm_it_name vm_it_kind vm_pref_name vm_pref_kind _agent_os _os_from \
      _vmi_found _vmi_guest_os _vmi_node_name _vm_wait _lm_status _lm_reason < <(
      jq -r --argjson vmi "${_vmi_json:-null}" --arg non_win "$_NON_WIN_OS_HINT_RE" "$_GUEST_CLASS_JQ"'
        # The running guest agent knows the Windows version; labels can be missing or old.
        # MTV sets none on imported VMs. Same rule in insights-rules/parsers/vm_spec.py.
        # Windows 11 still calls itself "Windows 10 Pro" here; only its build (22000+) is right.
        def agent_os: first($vmi.status.guestOSInfo // {} | select(.id == "mswindows")
          | ((.kernelRelease // "0" | tonumber? // 0) >= 22000) as $win11
          | (.prettyName, .name, .version | strings | select(test("windows.*([0-9]|xp)"; "i")))
          | if $win11 then sub("windows 10"; "Windows 11"; "i") else . end
          | gsub("[[:cntrl:]]"; "") | .[:80]) // "";
        # Which of the OS label and the OS annotation identify this VM?
        def names_windows: any((. // "") | test("win"; "i"); .);
        def os_from: .metadata.labels as $l | .spec.template.metadata as $t
          | [ (if ([$l["vm.kubevirt.io/os"], $l["vm.kubevirt.io/template"], $t.labels["vm.kubevirt.io/template"]]
                 | any(names_windows)) then "label" else empty end),
              (if ($t.annotations["vm.kubevirt.io/os"] | names_windows) then "annotation" else empty end)
            ] | join("+");
        # A VMI also exists while the VM waits for a node; that is not running.
        # Same rule as is_running in insights-rules/parsers/vm_spec.py.
        def vmi_state: ($vmi.status.phase // "Running") as $phase
          | (first($vmi.status.conditions[]? | select(.type == "LiveMigratable")) // {}) as $lm
          | if $vmi == null then ["no"]
            elif $phase | IN("Running", "Unknown") then
              ["yes", $vmi.status.guestOSInfo.id, $vmi.status.nodeName, "", $lm.status, $lm.reason]
            elif $phase | IN("Succeeded", "Failed") then ["no"]
            else ["no", "", "",
              (first($vmi.status.conditions[]? | select(.type == "PodScheduled" and .status == "False") | .message // empty)
               // "it is in the \($phase) phase" | sub("\\.? preemption:.*"; ""))]
            end;
        [(try guest_class($vmi) catch ""),
         .spec.instancetype.name, .spec.instancetype.kind, .spec.preference.name, .spec.preference.kind,
         (try agent_os catch ""), (try os_from catch ""), (try vmi_state catch ["no"])[]]
        | map((. // "") | tostring | gsub("[\n\u001f]"; " ")) | join("\u001f")' <<<"$spec" 2>/dev/null)
    vmi_exists=""
    # Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
    # and therefore cannot see the call/read site.
    # shellcheck disable=SC2034
    [ "$_vmi_found" = "yes" ] && vmi_exists="yes"
    if [ "$_guest_class" = "other" ]; then
      _na_os=$(printf '%s' "$spec" | jq -r --argjson vmi "${_vmi_json:-null}" '
        $vmi.status.guestOSInfo.prettyName // $vmi.status.guestOSInfo.id
        // .spec.template.metadata.annotations["vm.kubevirt.io/os"]
        // .spec.template.metadata.labels["vm.kubevirt.io/template"]
        // .metadata.labels["vm.kubevirt.io/template"]
        // .metadata.labels["vm.kubevirt.io/os"] // "unknown"')
      note "  [N/A] $v runs $_na_os, not Windows -- these checks do not apply"
      _na_record=$(jq -cn --arg ns "$current_ns" --arg name "$v" --arg os "$_na_os" \
        '{namespace: $ns, name: $name, os_hint: $os}')
      JSON_NOT_APPLICABLE+=("$_na_record")
      [ "$JSON_MODE" = "ndjson" ] && jq -c '{type: "not_applicable"} + .' <<<"$_na_record"
      _IN_VM_LOOP=0
      continue
    fi

    # A VM with an instance type or preference has a sparse spec on every OCP version. `kind` says whether the
    # object is in the namespace or in the cluster; without it, KubeVirt takes the cluster's.
    # shellcheck disable=SC2034  # reserved for summary output
    RESOLVED_FROM_VMI=0
    # Bus of a disk that KubeVirt adds for a volume without one: the preference's, or SATA.
    # Empty when the preference could not be read.
    auto_disk_bus=sata

    if [ -n "$vm_it_name" ] || [ -n "$vm_pref_name" ]; then
      # Prefer the VMI, which holds the fully resolved domain.
      vmi_spec="$_vmi_json"
      if [ -n "$vmi_spec" ] && [ "$vmi_spec" != "null" ]; then
        # Merge VMI domain into spec for downstream gates
        spec=$(echo "$spec" | jq --argjson vmi "$vmi_spec" '
          .spec.template.spec.domain = ($vmi.spec.domain // .spec.template.spec.domain)')
        # shellcheck disable=SC2034
        RESOLVED_FROM_VMI=1
      else
        # No VMI: read the instance type and the preference. The preference comes first, because its
        # preferredCPUTopology decides how cpu.guest becomes sockets, cores and threads.
        pref_spec="{}"
        if [ -n "$vm_pref_name" ]; then
          case "$vm_pref_kind" in
            # Namespaced kind, in either the singular or plural spelling
            # KubeVirt accepts.
            VirtualMachinePreference|virtualmachinepreference|virtualmachinepreferences)
              _pref_index="$CACHED_NS_PREFERENCES_INDEX" _def_err=$CACHED_NS_PREFERENCES_ERR
              _pref_scope="namespaced" ;;
            *)
              _pref_index="${CACHED_CLUSTER_PREFERENCES_INDEX:-{\}}" _def_err=${CACHED_CLUSTER_PREFERENCES_JSON_ERR:-0}
              _pref_scope="cluster" ;;
          esac
          pref_spec=$(echo "$_pref_index" | jq --arg n "$vm_pref_name" '.[$n].spec // {}')
          if [ -z "$pref_spec" ] || [ "$pref_spec" = "null" ] || [ "$pref_spec" = "{}" ]; then
            # Do not fall through silently: the VM is stopped AND its
            # preference is unreadable, so nothing downstream reflects the
            # VM's real domain. Gates that follow will see a sparse spec.
            set_gate 0
            # A VM from another cluster can use one that exists only there.
            if [ -n "$VM_FILE" ] && [ "$_def_err" -eq 0 ]; then
              unknown_info "${_pref_scope} preference '$vm_pref_name' does not exist on this cluster -- the settings the VM takes from it were not checked"
            else
              unknown "VM $v references ${_pref_scope} preference '$vm_pref_name' which could not be read (VM is stopped, so there is no VMI to expand it) -- the gates below evaluate a sparse spec and cannot rule out risks the preference would supply. Grant read on virtualmachinepreferences/virtualmachineclusterpreferences"
            fi
            pref_spec="{}"
            auto_disk_bus=""
          else
            auto_disk_bus=$(jq -r '.devices.preferredDiskBus // "sata"' <<<"$pref_spec")
          fi
        fi

        # Without the instance type, Gates 10 and 14 would see the defaults of a sparse spec: 1 vCPU.
        if [ -n "$vm_it_name" ]; then
          case "$vm_it_kind" in
            # Namespaced kind, in either the singular or plural spelling
            # KubeVirt accepts.
            VirtualMachineInstancetype|virtualmachineinstancetype|virtualmachineinstancetypes)
              _it_index="$CACHED_NS_INSTANCETYPES_INDEX" _def_err=$CACHED_NS_INSTANCETYPES_ERR
              _it_scope="namespaced" ;;
            *)
              _it_index="${CACHED_CLUSTER_INSTANCETYPES_INDEX:-{\}}" _def_err=${CACHED_CLUSTER_INSTANCETYPES_JSON_ERR:-0}
              _it_scope="cluster" ;;
          esac
          it_spec=$(echo "$_it_index" | jq --arg n "$vm_it_name" '.[$n].spec // {}')
          if [ -z "$it_spec" ] || [ "$it_spec" = "null" ] || [ "$it_spec" = "{}" ]; then
            # Say so: the gates below see only the defaults of the sparse spec.
            set_gate 0
            if [ -n "$VM_FILE" ] && [ "$_def_err" -eq 0 ]; then
              unknown_info "${_it_scope} instancetype '$vm_it_name' does not exist on this cluster -- the VM's CPU count and memory were not checked"
            else
              unknown "VM $v references ${_it_scope} instancetype '$vm_it_name' which could not be read (VM is stopped, so there is no VMI to expand it) -- the gates below evaluate a sparse spec's default vCPU/memory topology and cannot rule out risks the instancetype's real cpu.guest/memory.guest would supply. Grant read on virtualmachineinstancetypes/virtualmachineclusterinstancetypes"
            fi
          fi
          if [ -n "$it_spec" ] && [ "$it_spec" != "null" ] && [ "$it_spec" != "{}" ]; then
            # Fill empty fields as KubeVirt does: cpu.guest becomes sockets, unless the preference says otherwise.
            spec=$(echo "$spec" | jq --argjson it "$it_spec" --argjson pref "$pref_spec" '
              # Older releases also accept preferCores.
              (($pref.cpu.preferredCPUTopology // "sockets") | ascii_downcase | ltrimstr("prefer")) as $topo |
              if (.spec.template.spec.domain.cpu // {} | length) == 0 and ($it.cpu.guest // null) != null then
                .spec.template.spec.domain.cpu =
                  (if $topo == "cores" then {sockets: 1, cores: $it.cpu.guest, threads: 1}
                   elif $topo == "threads" then {sockets: 1, cores: 1, threads: $it.cpu.guest}
                   else {sockets: $it.cpu.guest, cores: 1, threads: 1} end)
                  + (if $it.cpu.maxSockets then {maxSockets: $it.cpu.maxSockets} else {} end)
              else . end
              | if (.spec.template.spec.domain.memory // {} | length) == 0 and ($it.memory.guest // null) != null then
                .spec.template.spec.domain.memory = ({guest: $it.memory.guest}
                  + (if $it.memory.maxGuest then {maxGuest: $it.memory.maxGuest} else {} end))
              else . end')
          fi
        fi

        if [ -n "$pref_spec" ] && [ "$pref_spec" != "null" ] && [ "$pref_spec" != "{}" ]; then
            # Apply preference defaults to empty fields
            spec=$(echo "$spec" | jq --argjson pref "$pref_spec" '
              if (.spec.template.spec.domain.features.hyperv // null) == null and ($pref.features.preferredHyperv // null) != null then
                .spec.template.spec.domain.features.hyperv = $pref.features.preferredHyperv
              else . end
              | if (.spec.template.spec.domain.machine.type // "") == "" and ($pref.machine.preferredMachineType // "") != "" then
                .spec.template.spec.domain.machine.type = $pref.machine.preferredMachineType
              else . end
              | if (.spec.template.spec.domain.devices.disks // [] | length) > 0 then
                .spec.template.spec.domain.devices.disks = [.spec.template.spec.domain.devices.disks[] |
                  if .cdrom == null and .lun == null and (.disk.bus // "unset") == "unset" and ($pref.devices.preferredDiskBus // "") != "" then
                    .disk.bus = $pref.devices.preferredDiskBus
                  else . end]
              else . end
              # Gate 27: a preference only fills a gap. Same as _apply_preference_defaults in parsers/vm_spec.py.
              | if (.spec.template.spec.domain.devices.panicDevices // [] | length) == 0 and ($pref.devices.preferredPanicDeviceModel // "") != "" then
                .spec.template.spec.domain.devices.panicDevices = [{model: $pref.devices.preferredPanicDeviceModel}]
              else . end')
        fi
      fi
    fi

    # 1 if the number of vCPUs is only a default: the VM has an instance type or preference, no VMI filled in
    # the values, and the list of VMIs could not be read. Gates 10 and 14 must not say OK then.
    _TOPOLOGY_UNCONFIRMED=0
    if [ "$RESOLVED_FROM_VMI" -eq 0 ] \
       && { [ -n "$vm_it_name" ] || [ -n "$vm_pref_name" ]; } \
       && [ "${CACHED_VMI_LIST_JSON_ERR:-0}" = "1" ]; then
      _TOPOLOGY_UNCONFIRMED=1
    fi

    read_guest_driver_version "$current_ns" "$v"

    # --- Batch field extraction (1 jq fork replaces ~20 per-gate forks) ---
    # Each line maps to _F[index]; see comments for field semantics.
    # shellcheck disable=SC2034,SC2207
    mapfile -t _F < <(echo "$spec" | jq -r --arg autobus "$auto_disk_bus" --argjson hyperv_required "$REQUIRED_HYPERV_JSON" '
      .spec.template as $t | $t.spec.domain as $d |
      # KubeVirt adds a disk for each volume that has none (SetDefaultVolumeDisk). VMs
      # from an instance type often list only volumes. Images such as the virtio-win disk
      # are left out: no gate judges their bus. Same rule in parsers/vm_spec.py.
      ([$d.devices.disks[]?.name, $d.devices.filesystems[]?.name]) as $named |
      (if $autobus == "" then [] else [$t.spec.volumes[]?
         | select(.persistentVolumeClaim or .dataVolume) | select(.name | IN($named[]) | not)
         | {name, disk: {bus: $autobus}}] end) as $added |
      ($d.cpu // {}) as $cpu | (($d.devices // {}) | .disks = ((.disks // []) + $added)) as $dev |
      ($t.metadata.annotations // {}) as $ann |
      # MTV writes annotations on the VM, not only on the template. Python reads both too.
      ((.metadata.annotations // {}) + ($t.metadata.annotations // {})) as $allann |
      ($t.metadata.labels // {}) as $lbl |

      # [0] OS hint
      # MTV writes an EMPTY os annotation, which must not hide a label. Same four
      # fields and order as os_hint_fields in shared/windows-vm-selector.json.
      (first($ann["vm.kubevirt.io/os"], $lbl["vm.kubevirt.io/template"],
             .metadata.labels["vm.kubevirt.io/template"], .metadata.labels["vm.kubevirt.io/os"]
             | strings | select(. != "")) // "unknown"),
      # [1] machine type
      ($d.machine.type // "default(q35)"),
      # [2] CPU model
      ($cpu.model // "unset(host-model)"),
      # [3] hyperv present/absent
      (if $d.features.hyperv != null then "present" else "absent" end),
      # [4] eviction strategy
      ($t.spec.evictionStrategy // "unset"),
      # [5] WSL/nested-virt annotation hit count. Same rule as nested_virt_annotations in
      # insights-rules/plugins/common.py: not the copy of the whole VM that oc apply saves, and not
      # the annotations of MTV, which can name a Hyper-V source.
      ($allann | to_entries | map(select((.key | test("last-applied-configuration|forklift";"i") | not)
        and ((.key + " " + .value) | test("wsl|nested|hyper-?v";"i")))) | length),
      # [6] arch-capabilities disabled count
      ([$cpu.features // [] | .[] | select(.name == "arch-capabilities" and .policy == "disable")] | length),
      # [7] virtio-blk disk count
      ([$dev.disks[]? | select((.disk.bus // .lun.bus) == "virtio")] | length),
      # [8] blockMultiQueue explicit value
      (if $dev.blockMultiQueue == true then "true" elif $dev.blockMultiQueue == false then "false" else "unset" end),
      # [9] sockets  [10] cores  [11] threads
      ($cpu.sockets // 1), ($cpu.cores // 1), ($cpu.threads // 1),
      # [12] vcpu total
      (($cpu.cores // 1) * ($cpu.sockets // 1) * ($cpu.threads // 1)),
      # [13] e1000 NIC count
      ([$dev.interfaces[]? | select((.model//"")|test("e1000";"i"))] | length),
      # [14] PVC/DataVolume references (comma-separated)
      ([.spec.template.spec.volumes[]? | .persistentVolumeClaim.claimName // .dataVolume.name // empty] | unique | join(", ")),
      # [15] boot disks (pipe-separated name=bus)
      # Without a boot order KubeVirt boots the first disk. Same rule as
      # VMSpec.boot_disks in insights-rules/parsers/vm_spec.py.
      ([$dev.disks[]? | select((.bootOrder // 99) == 1 or .name=="rootdisk" or .name=="containerdisk")]
       | (if length > 0 then . else [first($dev.disks[]? | select(.cdrom == null))] end)
       | [.[] | "\(.name)=\(.disk.bus // .cdrom.bus // .lun.bus // "unset")"] | join("|")),
      # [16] all-disk detail listing (pipe-separated, for Gate 1 fallback display)
      ([$dev.disks[]? | "  \(.name): bus=\(.disk.bus // .cdrom.bus // .lun.bus // "unset")"] | join("|")),
      # [17] NIC detail listing (pipe-separated, for Gate 3 display)
      ([$dev.interfaces[]? | "  \(.name): model=\(.model // "default")"] | join("|")),
      # [18] virtio-win driver source attached? (Gate 21) By name, not by registry, so that copies in a
      # customer registry count too. Same as _VIRTIO_WIN_SOURCE_RE in parsers/vm_spec.py.
      ([$t.spec.volumes[]? | select(((.containerDisk.image // "") + " " + (.name // "")) | test("virtio.?win";"i"))] | length > 0 | tostring),
      # [19] Number of annotations that name a migration source (Gate 7). KCS-7132519 is about migrated VMs.
      # Same as check_wsl_nested_virt in bsod_enlightenment_checks.py.
      ($allann | to_entries | map(select(.key | ascii_downcase
        | (contains("forklift") or contains("vmware") or contains("migration") or contains("mtv")))) | length),
      # [20] The OS annotation as it is, for Gate 20. The alerts see only this one, so do not use [0], which
      # also reads labels. No apostrophes in these comments: this program is in single quotes.
      ($ann["vm.kubevirt.io/os"] // ""),
      # [21] OS label of the VM: first choice for --suggest-annotate.
      (.metadata.labels["vm.kubevirt.io/os"] // ""),
      # [22] Name of the template: second choice for --suggest-annotate.
      (($lbl["vm.kubevirt.io/template"] // .metadata.labels["vm.kubevirt.io/template"] // "") | split("-")[0]),
      # [23] Number of virtio-scsi disks, for the advice in Gate 10. KCS-7136486 names only virtio-blk, so do
      # not add them to [7].
      ([$dev.disks[]? | select((.disk.bus // .lun.bus) == "scsi")] | length),
      # [24] tlbflush for Gate 24: absent, enabled or disabled. Compare with false: the operator // would turn
      # an explicit false into true. Same as parsers/hyperv_features.py.
      ($d.features.hyperv.tlbflush) as $tlb |
      (if $tlb == null then "absent"
       elif ($tlb.enabled == false) then "disabled"
       else "enabled" end),
      # [25] All disks without CD drives as name=bus, for Gate 25 (KCS-7144736): a data disk on SATA is slow
      # too. The virtio-win ISO is usually a SATA CD drive and does not count.
      ([$dev.disks[]? | select(.cdrom == null) | "\(.name)=\(.disk.bus // .lun.bus // "unset")"] | join("|")),
      # [26] Models of the panic devices (Gate 27), after the preference. Empty: none.
      ([$dev.panicDevices[]? | .model // ""] | join("|")),
      # [27] Image of the driver source that [18] found, for the digest check in Gate 21. Empty if there is none.
      ([$t.spec.volumes[]? | select(((.containerDisk.image // "") + " " + (.name // "")) | test("virtio.?win";"i")) | .containerDisk.image // ""] | map(select(. != "")) | first // ""),
      # [28] required hyperv features that are missing or disabled (Gate 5)
      ([$d.features.hyperv // {} | to_entries[] | select(.value.enabled? != false) | .key] as $have
        | $hyperv_required - $have | join(", "))
    ')
    os="${_agent_os:-${_F[0]}}"
    # MTV's PostHook knows the source's version before the new VM's agent reports.
    [ "$os" = "unknown" ] && os="${BSOD_SOURCE_GUEST_OS:-unknown}"
    # shellcheck disable=SC2034 # reserved for JSON VM record output
    CURRENT_VM_OS="$os"
    info "OS / template hint: $os"
    if [ "$_guest_class" = "unidentified" ]; then
      # An instancetype, preference or VMI may have supplied a Hyper-V block.
      _guest_class=$(printf '%s' "$spec" | jq -r --argjson vmi "${_vmi_json:-null}" \
        --arg non_win "$_NON_WIN_OS_HINT_RE" "$_GUEST_CLASS_JQ guest_class(\$vmi)")
    fi
    set_gate 0
    if [ "$_guest_class" = "unidentified" ]; then
      _emit_unknown not-identified "no OS label and no OS annotation; checked as possibly Windows. Add both $([ -n "$VM_FILE" ] && echo "to the source VM" || echo "(windows or linux): $(os_command "$v" "$current_ns")")"
      _POSSIBLE_WINDOWS=1
    else
      case "$_os_from" in
        "")         warn "no OS label and no OS annotation; checked as Windows, because it looks like Windows" ;;
        label)      warn "OS label but no OS annotation; checked as Windows" ;;
        annotation) suggest "OS annotation but no OS label: oc label vm $v -n $current_ns vm.kubevirt.io/os=windows" ;;
      esac
    fi

    gate_01_evaluate_vm

    gate_02_evaluate_vm

    gate_03_evaluate_vm

    gate_04_evaluate_vm

    gate_05_evaluate_vm

    gate_06_evaluate_vm

    gate_07_evaluate_vm

    gate_09_evaluate_vm

    gate_10_evaluate_vm

    # shellcheck disable=SC2034
    # _vmi_node_name: consumed by gate-24.sh (KCS-7147022 AMD tlbflush).

    gate_11_evaluate_vm

    gate_13_evaluate_vm

    gate_14_evaluate_vm

    gate_15_evaluate_vm

    gate_16_evaluate_vm

    gate_21_evaluate_vm

    gate_23_evaluate_vm

    gate_24_evaluate_vm

    gate_25_evaluate_vm

    gate_26_evaluate_vm

    gate_27_evaluate_vm

    gate_28_evaluate_vm

    gate_20_evaluate_vm

    # Evidence from the guest counts as missing only if the gates that need it ran.
    if gate_enabled 15 || gate_enabled 16; then
      if [ "${guest_ver:-}" = "" ] 2>/dev/null || [ "${phantom_dir:-}" = "" ]; then
        EVIDENCE_GAP_COUNT=$((EVIDENCE_GAP_COUNT+1))
        EVIDENCE_GAP_NS["$current_ns"]=1
      fi
    fi

    # Track per-VM findings for JSON and namespace counters
    TOTAL_VMS=$((TOTAL_VMS+1))
    NS_VM_COUNT["$current_ns"]=$(( ${NS_VM_COUNT["$current_ns"]:-0} + 1 ))

    local_new_findings=$((FINDINGS - local_findings_before))
    local_new_warnings=$((WARNINGS - local_warnings_before))
    local_new_unknowns=$((UNKNOWNS - local_unknowns_before))
    local_new_passes=$((PASSES - local_passes_before))
    if [ "$local_new_findings" -gt 0 ]; then
      NS_FAIL_COUNT["$current_ns"]=$(( ${NS_FAIL_COUNT["$current_ns"]:-0} + 1 ))
    elif [ "$local_new_warnings" -gt 0 ]; then
      NS_WARN_COUNT["$current_ns"]=$(( ${NS_WARN_COUNT["$current_ns"]:-0} + 1 ))
    elif [ "$local_new_unknowns" -gt 0 ]; then
      # A VM with only UNKNOWN results has not passed.
      NS_UNKNOWN_COUNT["$current_ns"]=$(( ${NS_UNKNOWN_COUNT["$current_ns"]:-0} + 1 ))
    else
      TOTAL_PASS=$((TOTAL_PASS+1))
      NS_PASS_COUNT["$current_ns"]=$(( ${NS_PASS_COUNT["$current_ns"]:-0} + 1 ))
    fi

    # Per-VM verdict line with risk tier
    _vm_tier=$(risk_tier "$local_new_findings" "$local_new_warnings")

    # The tier does not count UNKNOWN results (_why_unknown_is_zero in shared/risk-scoring.json), so it alone
    # does not show that a VM was hardly checked. Always print the evidence percentage beside it.
    _vm_assessed=$(( local_new_findings + local_new_warnings + local_new_passes ))
    _vm_total=$(( _vm_assessed + local_new_unknowns ))
    if [ "$_vm_total" -gt 0 ]; then
      _vm_evidence=$(( _vm_assessed * 100 / _vm_total ))
    else
      _vm_evidence=0
    fi
    _ev="evidence ${_vm_evidence}%"
    # Checks that need a running VM are counted as passes above, but were skipped.
    _vm_skipped=$(( $(_skipped_total) - _skipped_before ))
    _passed="$((local_new_passes - _vm_skipped)) passed"
    [ "$_vm_skipped" -gt 0 ] && _passed="$_passed, $_vm_skipped skipped (VM is not running)"
    [ "$local_new_unknowns" -gt 0 ] && _ev="$_ev, ${local_new_unknowns} not checked"

    # For the evidence percentage of the fleet.
    FLEET_ASSESSED_TOTAL=$((FLEET_ASSESSED_TOTAL + _vm_assessed))
    FLEET_CHECKS_TOTAL=$((FLEET_CHECKS_TOTAL + _vm_total))

    if ! _no_output; then
      if [ "$local_new_findings" -gt 0 ]; then
        red "── $v [$_vm_tier | $_ev]: $local_new_findings FAIL, $local_new_warnings WARN, $_passed ──"
      elif [ "$local_new_warnings" -gt 0 ]; then
        amber "── $v [$_vm_tier | $_ev]: $local_new_warnings WARN, $_passed ──"
      elif [ "$local_new_unknowns" -gt 0 ]; then
        amber "── $v [$_vm_tier | $_ev]: $local_new_unknowns NOT CHECKED (not the same as passed) ──"
      else
        # Even an all-clear states its evidence basis: "no risk found" and
        # "everything was checked" are different claims, and conflating them is
        # the false all-clear this framework exists to prevent.
        green "── $v [$_vm_tier | $_ev]: all checks passed ──"
      fi
    fi

    # Collect executive summary data
    EXEC_VM_NAMES+=("$v")
    EXEC_VM_NS+=("$current_ns")
    EXEC_VM_FAILS+=("$local_new_findings")
    EXEC_VM_WARNS+=("$local_new_warnings")
    EXEC_VM_UNKNOWNS+=("$local_new_unknowns")
    EXEC_VM_RUNNING+=("$([ -n "$vmi_exists" ] && echo 1 || echo 0)")
    EXEC_VM_WAIT+=("$_vm_wait")
    [ "$local_new_findings" -gt 0 ] && EXEC_FAIL_VMS+=("$v")
    EXEC_VM_TIER+=("$_vm_tier")

    # Accumulate VM findings for JSON doc output
    if [ "$JSON_MODE" = "doc" ]; then
      # shellcheck disable=SC2016
      vm_record=$(findings_json \
        '{namespace: $namespace, name: $name, os_hint: $os_hint, running: $running, waiting_reason: $waiting_reason, findings: ., evidence_completeness: $evidence_completeness, assessed_count: $assessed_count, unassessed_count: $unassessed_count, check_failed_count: $check_failed_count, guest_evidence_missing_count: $guest_evidence_missing_count, tier: $tier, fail_count: $fail_count, warn_count: $warn_count}' \
        -c \
        --arg namespace "$current_ns" \
        --arg name "$v" \
        --arg os_hint "$os" \
        --argjson evidence_completeness "$_vm_evidence" \
        --argjson assessed_count "$_vm_assessed" \
        --argjson unassessed_count "$local_new_unknowns" \
        --argjson check_failed_count "$((CHECKS_FAILED - local_checks_failed_before))" \
        --argjson guest_evidence_missing_count "$((GUEST_EVIDENCE_MISSING - local_guest_missing_before))" \
        --arg tier "$_vm_tier" \
        --argjson fail_count "$local_new_findings" \
        --argjson warn_count "$local_new_warnings" \
        --argjson running "$([ -n "$vmi_exists" ] && echo true || echo false)" --arg waiting_reason "$_vm_wait")
      JSON_FINDINGS_VMS+=("$vm_record")
    fi

    # Write per-VM output file if --output-dir is set
    if [ -n "$OUTPUT_DIR" ]; then
      mkdir -p "$OUTPUT_DIR/$current_ns" 2>/dev/null || true
      if [ "${#CURRENT_VM_FINDINGS[@]}" -gt 0 ]; then
        # shellcheck disable=SC2016
        findings_json \
          '{namespace: $namespace, name: $name, os_hint: $os_hint, fail_count: $fail_count, warn_count: $warn_count, findings: .}' \
          --arg namespace "$current_ns" \
          --arg name "$v" \
          --arg os_hint "${os:-}" \
          --argjson fail_count "$local_new_findings" \
          --argjson warn_count "$local_new_warnings" \
          > "$OUTPUT_DIR/$current_ns/${v}.json" 2>/dev/null || true
      fi
    fi

    _IN_VM_LOOP=0
    _POSSIBLE_WINDOWS=0
  done
  }

  if [ -z "$VM_REPORT_DIR" ]; then
    # shellcheck disable=SC2086  # one word for each VM
    check_vms $vms
  else
    write_vm_reports
  fi
done

if [ -n "$VM_REPORT_DIR" ]; then
  echo " $VM_REPORTS report(s) written to $VM_REPORT_DIR"
  # An UNKNOWN here is a namespace that could not be read.
  VM_REPORTS_FAILED=$((VM_REPORTS_FAILED+UNKNOWNS))
  [ "$VM_REPORTS_FAILED" -eq 0 ] && exit 0
  echo " $VM_REPORTS_FAILED report(s) or namespace(s) failed" >&2
  exit 1
fi

# Clear progress indicator before summary
[ "$JSON_MODE" = "" ] && [ -t 2 ] && printf '\r\033[K' >&2

# The evidence percentage of the fleet; 0 if nothing was checked.
if [ "$FLEET_CHECKS_TOTAL" -gt 0 ]; then
  FLEET_EVIDENCE_PCT=$(( FLEET_ASSESSED_TOTAL * 100 / FLEET_CHECKS_TOTAL ))
else
  FLEET_EVIDENCE_PCT=0
fi

# Deferred checks for each gate, for example {"6":2,"11":10}. All JSON outputs use this one.
DEFERRED_COUNTS_JSON="{}"
if [ "${#GATE_DEFERRED_COUNT[@]}" -gt 0 ]; then
  DEFERRED_COUNTS_JSON=$(
    for _dg in "${!GATE_DEFERRED_COUNT[@]}"; do
      printf '%s\t%s\n' "$_dg" "${GATE_DEFERRED_COUNT[$_dg]}"
    done | jq -R -s '
      split("\n") | map(select(length > 0) | split("\t")) |
      map({(.[0]): (.[1] | tonumber)}) | add // {}'
  )
fi

# --- Summary ---
if [ "$JSON_MODE" = "" ]; then
  print_summary
elif [ "$JSON_MODE" = "doc" ]; then
  # Emit single JSON document
  _cluster_json="[]"
  if [ "${#JSON_FINDINGS_CLUSTER[@]}" -gt 0 ]; then
    _cluster_json=$(printf '%s\n' "${JSON_FINDINGS_CLUSTER[@]}" | jq -s '.')
  fi
  _vms_json="[]"
  if [ "${#JSON_FINDINGS_VMS[@]}" -gt 0 ]; then
    _vms_json=$(printf '%s\n' "${JSON_FINDINGS_VMS[@]}" | jq -s '.')
  fi
  _ns_json=$(printf '%s\n' "${NAMESPACES[@]}" | jq -R -s 'split("\n") | map(select(. != ""))')

  # Pass the lists as files: on the command line, 68 VMs in a pod were already too long for jq
  # (design-decisions.md, "Lists do not go on the command line").
  _doc_tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/bsod-audit-doc.XXXXXX")
  printf '%s' "$_ns_json" > "$_doc_tmpdir/namespaces.json"
  printf '%s' "$_cluster_json" > "$_doc_tmpdir/cluster_findings.json"
  printf '%s' "$_vms_json" > "$_doc_tmpdir/vms.json"
  printf '%s\n' "${JSON_NOT_APPLICABLE[@]:-}" | jq -s '.' > "$_doc_tmpdir/not_applicable.json"
  printf '%s' "$UNIDENTIFIED_VMS" | jq -Rn '[inputs | split("/") | {namespace: .[0], name: .[1]}]' \
    > "$_doc_tmpdir/unidentified.json"

  jq -n \
    --arg version "1.0" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg ocp_version "${OCP_VER:-}" \
    --arg stream "${STREAM:-}" \
    --slurpfile _namespaces "$_doc_tmpdir/namespaces.json" \
    --slurpfile _cluster_findings "$_doc_tmpdir/cluster_findings.json" \
    --slurpfile _vms "$_doc_tmpdir/vms.json" \
    --slurpfile _na "$_doc_tmpdir/not_applicable.json" \
    --slurpfile _unidentified "$_doc_tmpdir/unidentified.json" \
    --argjson cluster_fail "$CLUSTER_SCOPE_FAIL_COUNT" \
    --argjson cluster_warn "$CLUSTER_SCOPE_WARN_COUNT" \
    --argjson cluster_unknown "$CLUSTER_SCOPE_UNKNOWN_COUNT" \
    --argjson cluster_check_failed "$CLUSTER_SCOPE_CHECK_FAILED_COUNT" \
    --argjson fleet_fail "$FINDINGS" \
    --argjson fleet_warn "$WARNINGS" \
    --argjson fleet_unknown "$UNKNOWNS" \
    --argjson total_vms "$TOTAL_VMS" \
    --argjson total_pass "$TOTAL_PASS" \
    --argjson evidence_completeness_pct "$FLEET_EVIDENCE_PCT" \
    --argjson evidence_gap_count "$EVIDENCE_GAP_COUNT" \
    --argjson qga_ok "${GATE_OK_COUNT[13]:-0}" \
    --argjson qga_warn "${GATE_WARN_COUNT[13]:-0}" \
    --argjson qga_deferred "${GATE_DEFERRED_COUNT[13]:-0}" \
    --argjson deferred_counts "$DEFERRED_COUNTS_JSON" \
    '{version: $version, timestamp: $timestamp, ocp_version: $ocp_version, stream: $stream, namespaces: $_namespaces[0], cluster_scope: {findings: $_cluster_findings[0], fail_count: $cluster_fail, warn_count: $cluster_warn, unknown_count: $cluster_unknown, check_failed_count: $cluster_check_failed}, vms: $_vms[0], not_applicable_vms: $_na[0], unidentified_vms: $_unidentified[0], summary: {total_vms: $total_vms, fail: $fleet_fail, warn: $fleet_warn, unknown: $fleet_unknown, pass: $total_pass, evidence_completeness_pct: $evidence_completeness_pct, evidence_gap_count: $evidence_gap_count, qga_channel: {ok: $qga_ok, warn: $qga_warn, deferred: $qga_deferred}, deferred_counts: $deferred_counts}}'
  rm -rf "$_doc_tmpdir"
elif [ "$JSON_MODE" = "ndjson" ]; then
  printf '%s' "$UNIDENTIFIED_VMS" \
    | jq -cRn 'inputs | split("/") | {type: "unidentified", namespace: .[0], name: .[1]}'
  jq -c -n \
    --argjson total_vms "$TOTAL_VMS" \
    --argjson fail "$FINDINGS" \
    --argjson warn "$WARNINGS" \
    --argjson unknown "$UNKNOWNS" \
    --argjson pass "$TOTAL_PASS" \
    --argjson evidence_completeness_pct "$FLEET_EVIDENCE_PCT" \
    --argjson evidence_gap_count "$EVIDENCE_GAP_COUNT" \
    --argjson qga_ok "${GATE_OK_COUNT[13]:-0}" \
    --argjson qga_warn "${GATE_WARN_COUNT[13]:-0}" \
    --argjson qga_deferred "${GATE_DEFERRED_COUNT[13]:-0}" \
    --argjson deferred_counts "$DEFERRED_COUNTS_JSON" \
    '{type: "summary", total_vms: $total_vms, fail: $fail, warn: $warn, unknown: $unknown, pass: $pass, evidence_completeness_pct: $evidence_completeness_pct, evidence_gap_count: $evidence_gap_count, qga_channel: {ok: $qga_ok, warn: $qga_warn, deferred: $qga_deferred}, deferred_counts: $deferred_counts}'
fi

# Write summary to output-dir if set
if [ -n "$OUTPUT_DIR" ] && [ "$JSON_MODE" = "doc" ]; then
  _cluster_json="[]"
  if [ "${#JSON_FINDINGS_CLUSTER[@]}" -gt 0 ]; then
    _cluster_json=$(printf '%s\n' "${JSON_FINDINGS_CLUSTER[@]}" | jq -s '.')
  fi
  _vms_json="[]"
  if [ "${#JSON_FINDINGS_VMS[@]}" -gt 0 ]; then
    _vms_json=$(printf '%s\n' "${JSON_FINDINGS_VMS[@]}" | jq -s '.')
  fi
  jq -n \
    --arg version "1.0" \
    --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson total_vms "$TOTAL_VMS" \
    --argjson fail "$FINDINGS" \
    --argjson warn "$WARNINGS" \
    --argjson unknown "$UNKNOWNS" \
    --argjson pass "$TOTAL_PASS" \
    --argjson evidence_completeness_pct "$FLEET_EVIDENCE_PCT" \
    --argjson evidence_gap_count "$EVIDENCE_GAP_COUNT" \
    --argjson qga_ok "${GATE_OK_COUNT[13]:-0}" \
    --argjson qga_warn "${GATE_WARN_COUNT[13]:-0}" \
    --argjson qga_deferred "${GATE_DEFERRED_COUNT[13]:-0}" \
    --argjson deferred_counts "$DEFERRED_COUNTS_JSON" \
    '{version: "1.0", timestamp: $timestamp, summary: {total_vms: $total_vms, fail: $fail, warn: $warn, unknown: $unknown, pass: $pass, evidence_completeness_pct: $evidence_completeness_pct, evidence_gap_count: $evidence_gap_count, qga_channel: {ok: $qga_ok, warn: $qga_warn, deferred: $qga_deferred}, deferred_counts: $deferred_counts}}' \
    > "$OUTPUT_DIR/summary.json"
fi

# The one VM asked about is not Windows, so nothing here can block it, not even
# a cluster-wide finding: those only matter to Windows guests.
if [ -n "$VM" ] && [ "$TOTAL_VMS" -eq 0 ] \
   && [ "${#JSON_NOT_APPLICABLE[@]}" -eq "${#NAMESPACES[@]}" ]; then
  exit 0
fi

if [ "$FINDINGS" -gt 0 ]; then
  exit 1
fi

# --fail-on-unknown and --require-guest-evidence. Off by default, as in analyze.py: UNKNOWN is no failure.
# A caller without a reader, such as the MTV hook, needs them, because it sees only the exit code.
# --strict is something else: it turns WARN into FAIL.
if [ "$(_blocking_unknowns)" -gt 0 ]; then
  if [ "$JSON_MODE" = "" ]; then
    [ "$FAIL_ON_UNKNOWN" -eq 1 ] && [ "$CHECKS_FAILED" -gt 0 ] && \
      say_red "EXIT 1: $CHECKS_FAILED check(s) could not run (--fail-on-unknown)."
    [ "$REQUIRE_GUEST_EVIDENCE" -eq 1 ] && [ "$GUEST_EVIDENCE_MISSING" -gt 0 ] && \
      say_red "EXIT 1: $GUEST_EVIDENCE_MISSING check(s) have no guest evidence (--require-guest-evidence)."
  fi
  exit 1
fi
exit 0
