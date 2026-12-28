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
  # Master remediation plan Phase 4: Gate 21 checks whether a virtio-win
  # driver source was EVER attached for a virtio/scsi-bus boot disk --
  # distinct from Gate 15 (grades the version of an ALREADY guest-confirmed
  # driver) and Gate 1 (grades the boot disk's bus choice itself).
  [21]="0x7B"
  # wave-b-gate23: migrated VM, boot disk already virtio, no evidence of a
  # successful boot on it (KCS-7143678) -- distinct from Gate 1 (bus choice)
  # and Gate 21 (source ever attached at all).
  [23]="0x7B"
  # wave-c-gate24: AMD hv-tlbflush memory corruption (KCS-7147022). All four
  # stop codes the article documents; 0x4E is ALSO an independent
  # KCS-7132511 (microcode, Gate 8) cause -- the two are unrelated.
  [24]="0x3B,0xA,0x19,0x4E"
  [25]="0x7A,0x1A,0x50,0xEF"
  [26]="0x1A,0x7A,0x50,0xEF"
  # Gate 20 (alert coverage) is deliberately stop-code-agnostic: it reports
  # which alerts are blind, not which BSOD a VM is at risk of. Restricting it
  # to a stop-code list would hide the coverage gap during exactly the targeted
  # investigations where knowing an alert never fires matters most.
  # N11: "" here reads as "no stop codes map to this gate", which
  # gate_enabled()'s [ -z "$codes" ] check treats as DISABLED under
  # --stop-code -- the exact opposite of "always on". "*" is gate_enabled()'s
  # dedicated always-on sentinel (checked before the empty-string branch).
  [20]="*"
  # Gate 27 (panic device) is about the evidence after a crash, whatever the stop code.
  [27]="*"
  # Gate 28 (Ceph RBD without rxbounce): no source names a stop code.
  [28]=""
)

# Windows-VM detection contract (see CLAUDE.md "Windows-VM Detection"). Defined
# once here because two call sites in this file need it -- the per-VM loop and
# Gate 20's alert-coverage count. Those must agree by construction: if Gate 20
# counted a different VM population than the audit itself, its "N of M Windows
# VMs are invisible to alerts" figure would be measuring the wrong M.
# Structured OS metadata first; the name heuristic is a fallback only.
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
    --verbose) VERBOSE=1; shift ;;
    --no-color) NO_COLOR_FLAG=1; shift ;;
    --summary-only) SUMMARY_ONLY=1; shift ;;
    --suggest-annotate) SUGGEST_ANNOTATE=1; shift ;;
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
                          19, 21, 23), --only-gate runs precisely the gates you list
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

# N-06 (Wave 7, R-47): guest-OS-support axis, orthogonal to the host-stream
# thresholds above. See evaluate_guest_os_driver_compatibility in
# scripts/lib/driver-verdict.sh and shared/virtio-win-guest-os-support.json.
SHARED_OS_SUPPORT_CONFIG="$SCRIPT_DIR/../shared/virtio-win-guest-os-support.json"
CONTAINER_OS_SUPPORT_CONFIG="/usr/share/bsod-detection/shared/virtio-win-guest-os-support.json"
OS_SUPPORT_FILE=""
if [ -f "$SHARED_OS_SUPPORT_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  OS_SUPPORT_FILE="$SHARED_OS_SUPPORT_CONFIG"
elif [ -f "$CONTAINER_OS_SUPPORT_CONFIG" ] && command -v jq >/dev/null 2>&1; then
  OS_SUPPORT_FILE="$CONTAINER_OS_SUPPORT_CONFIG"
fi

# wave-d-known-bad (Gate 21 extension, KCS-7118237): known-bad virtio-win
# containerDisk image digests. A THIRD axis, independent of both
# SHARED_CONFIG (host-stream version floors) and OS_SUPPORT_FILE (guest-OS
# certification tiers) above -- "is this specific digest a confirmed-broken
# build", regardless of what version it reports or what guest OS it targets.
# Mirrors REQUIRED_HYPERV_JSON's pattern just below: resolve once into a JSON
# array string, falling back to a hardcoded single-entry default (M6 parity
# with plugins/bsod_driver_checks.py's _DEFAULT_KNOWN_BAD_IMAGES) if neither
# shared/ nor the container path is readable.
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

# wave-c-gate24: KCS-7147022 AMD tlbflush kernel/OCP fix-floor thresholds.
# shellcheck disable=SC2034  # read by scripts/lib/gates/gate-24.sh, sourced
# via a dynamic glob loop shellcheck's -x can't statically trace (same
# pattern as KNOWN_BAD_IMAGES_JSON above); CI lints scripts/*.sh and
# scripts/lib/gates/*.sh as separate shellcheck invocations, so this needs
# the disable comment even though a combined local run won't flag it.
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

# R-12 (v0.19.0 unified review U-11): the required Hyper-V feature SET, from
# the same shared/template-baseline.json that bsod_template_checks.py consumes.
# Gates 17/19 previously tested only `hyperv == null` -- a presence check -- so
# a template or preference declaring nothing but `{relaxed: true}` passed bash
# while Python WARNed on the five missing required features. Criticality, not
# presence: synictimer/vpindex/synic are the timer enlightenments tied to
# CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration.
BASELINE_CONFIG="$SCRIPT_DIR/../shared/template-baseline.json"
BASELINE_CONTAINER="/usr/share/bsod-detection/shared/template-baseline.json"
REQUIRED_HYPERV_JSON='["relaxed","vapic","spinlocks","vpindex","synic","synictimer"]'
for _bl in "$BASELINE_CONFIG" "$BASELINE_CONTAINER"; do
  if [ -f "$_bl" ] && command -v jq >/dev/null 2>&1; then
    _bl_val=$(jq -c '.required_hyperv_features // empty' "$_bl" 2>/dev/null)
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
# wave-c-gate24: the FULL z-stream version (e.g. "4.20.37"), distinct from
# OCP_VER above (major.minor only) -- KCS-7147022's OCP fix floors are
# per-PATCH ("4.20.37", not "4.20"), the same full-string precision
# analyze.py's detect_ocp_version()/check_amd_tlbflush already use.
OCP_VERSION=""
STREAM=""
STREAM_FAIL=""
STREAM_WARN=""
STREAM_MAX=""
STREAM_NOTE=""
STREAM_IMAGE_FIXED=""  # month from which this stream's virtio-win images have the fixes
STREAM_OCP=""          # listed release whose limits apply; differs from OCP_VER when that is not listed
if command -v oc >/dev/null 2>&1; then
  OCP_VERSION=$(oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null)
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

# Shared weighted risk scoring (M-14) -- same model + same config file as
# insights-rules/plugins/risk_scoring.py.
# shellcheck source=SCRIPTDIR/lib/risk-scoring.sh
source "$SCRIPT_DIR/lib/risk-scoring.sh"

# Title, reason and fix for each message, and the text summary built from them.
# shellcheck source=SCRIPTDIR/lib/finding-text.sh
source "$SCRIPT_DIR/lib/finding-text.sh"
# shellcheck source=SCRIPTDIR/lib/audit-report.sh
source "$SCRIPT_DIR/lib/audit-report.sh"

# F-05: Thanos/Prometheus query helper for Gate 11's storage-latency verdict.
# shellcheck source=SCRIPTDIR/lib/prom-query.sh
source "$SCRIPT_DIR/lib/prom-query.sh"

# v0.29.0: per-gate modules. Each defines gate_NN_evaluate_vm() and is a verbatim
# extraction of the block that used to sit inline in the per-VM loop -- see any
# gate-NN.sh header for why the move deliberately changed nothing else.
#
# Sourced by explicit glob rather than an enumerated list so adding a gate file
# does not also require editing this line; scripts/ci/validate-gate-modules.py
# holds the set honest in the other direction (every gate the script dispatches
# must have a module, and vice versa).
for _gate_lib in "$SCRIPT_DIR"/lib/gates/gate-*.sh; do
  [ -f "$_gate_lib" ] || continue
  # shellcheck source=/dev/null
  source "$_gate_lib"
done
unset _gate_lib

# Storage-latency thresholds for Gate 11 (KCS-7132512), same source of truth as
# the Prometheus alerts and cnv-storage-latency-calibrate.sh. Seconds per I/O
# operation -- NOT the millisecond scale the Python analyzer's guest-side
# early-warning rule uses; the two are deliberately different (see
# shared/storage-latency-thresholds.json's _units).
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

# --- --only-gate filtering helper (R-50) ---
# Independent of --stop-code: names exact gate NUMBERS rather than stop codes,
# so it does not pull in every gate that happens to share a stop code (0x7B
# alone spans gates 1, 2, 14, 15, 17, 19, 21, 23) and it is NOT exempted by Gate 20's
# stop-code "*" always-on sentinel -- that sentinel exists only so --stop-code
# doesn't accidentally disable the stop-code-agnostic alert-coverage gate; it
# has no bearing on an explicit "run exactly these gates" request. Validated
# eagerly (unknown gate numbers rejected here) so a typo fails fast with a
# clear message instead of silently running zero gates.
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
  # --only-gate is evaluated FIRST and independently of --stop-code below --
  # it is a hard allowlist. A gate absent from it is skipped even if
  # --stop-code (or Gate 20's "*" always-on sentinel) would otherwise enable
  # it, because an explicit "only run gate N" request means exactly that.
  if [ "${#ONLY_GATES[@]}" -gt 0 ] && [ -z "${ONLY_GATES[$gate]:-}" ]; then
    return 1
  fi
  if [ "${#ACTIVE_STOP_CODES[@]}" -eq 0 ]; then
    return 0
  fi
  local codes="${GATE_STOP_CODES[$gate]:-}"
  # N11: "*" is the always-on sentinel (currently only Gate 20) -- must be
  # checked BEFORE the empty-string-means-disabled branch below, or a gate
  # meant to be stop-code-agnostic is silently disabled by any --stop-code use.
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

# gate_skip_reason <gate_number>: human-readable reason a --verbose run prints
# next to a gate that gate_enabled() decided to skip. Two independent filters
# can cause a skip (--only-gate and --stop-code), so this mirrors
# gate_enabled()'s own precedence (only-gate checked first) rather than
# hardcoding one wording -- see the callers, all of which used to hardcode
# "(stop-code filter excludes 0xNN)" and would have printed that misleading
# text for a gate --only-gate excluded instead.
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

# Risk tier via the SHARED weighted model (shared/risk-scoring.json), identical
# to insights-rules/plugins/risk_scoring.py. Cross-layer agreement is pinned by
# shared/risk-tier-test-vectors.json.
#
# The previous implementation counted FAILs/WARNs and only "approximated" the
# Python thresholds -- measured on identical finding sets the two disagreed on
# 3 of 4 representative cases, in both directions, while printing the same
# CRITICAL/HIGH/MEDIUM/LOW vocabulary to operators (M-14).
#
# Falls back to the old count-based heuristic ONLY if the shared library or
# jq is unavailable, and that fallback deliberately biases upward.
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
# R-49 follow-up: FINDINGS/WARNINGS/UNKNOWNS keep accumulating through the
# entire per-VM loop, so by the time the final --json doc is built they hold
# FLEET-WIDE totals, not cluster-scope's own. The main JSON emission used to
# reuse them directly for cluster_scope.fail_count/warn_count/unknown_count
# too -- live-observed on a real 20-VM run: cluster_scope.findings listed
# only 4 (all-WARN) cluster-scope findings, yet cluster_scope.warn_count
# read 128 (the fleet grand total, identical to summary.warn) and
# cluster_scope.unknown_count read 40 despite EVERY cluster-scope finding
# shown being a WARN. Snapshotted into these three right after cluster-scope
# checks finish (see "END CLUSTER-SCOPE CHECKS" below, the same place
# JSON_FINDINGS_CLUSTER is captured) so cluster_scope's own counts in JSON
# output stay scoped to cluster_scope.findings, independent of what the
# per-VM loop does afterward. Declared 0 here (not just at the capture
# site) so --per-vm-only runs -- which skip the cluster-scope block
# entirely -- report 0, matching JSON_FINDINGS_CLUSTER's own empty-array
# default rather than being unset under `set -u`.
CLUSTER_SCOPE_FAIL_COUNT=0
CLUSTER_SCOPE_WARN_COUNT=0
CLUSTER_SCOPE_UNKNOWN_COUNT=0
CLUSTER_SCOPE_CHECK_FAILED_COUNT=0
# R-21: count of [ OK ] verdicts, for the evidence-completeness denominator.
# FINDINGS/WARNINGS/UNKNOWNS were already tracked; passes were not, because
# nothing needed "how many checks actually reached a verdict" until evidence
# completeness became its own reported axis. Declared HERE, with its siblings,
# rather than beside TOTAL_PASS further down -- under `set -u` the cluster-scope
# gates call ok() long before that later block executes.
PASSES=0
# Issue K (v0.19.0 peer-review, gitlab-issue-drafts-open-after-remediation.md):
# fleet-wide running totals mirroring each VM's own _vm_assessed/_vm_total
# (see the per-VM evidence-completeness comment below), so a single fleet
# percentage can be reported alongside the existing per-VM ones without a
# second pass over the VM list. Weighted by checks-per-VM (not a simple
# average of per-VM percentages), so a VM with more reachable checks
# contributes proportionally more to the fleet figure -- consistent with the
# per-VM formula's own "of what we tried to assess" framing at fleet scale.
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
# Gate-level OK counters (per-VM only, same guard as GATE_WARN_COUNT below).
# Added alongside GATE_WARN_COUNT so per-gate "how many VMs actually passed
# this specific check" (e.g. Gate 13's live QGA channel) can be reported
# directly instead of derived-by-subtraction, which would silently break if a
# gate ever grows a fourth outcome. See the "QGA LIVE CHANNEL" summary block.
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
    # N11: "*" is gate_enabled()'s always-on sentinel (currently only Gate
    # 20), never a real stop code -- never let it leak into a finding's
    # stop_code field/JSON output.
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
      # Required evidence was missing or uninterpretable -- the gate could not
      # reach a verdict. Deliberately NOT counted as a WARN (it is not a risk
      # finding) and NOT as OK (it is not a pass). Does not affect the exit
      # code, but MUST be visible in the summary: exit 0 with UNKNOWNs present
      # does not mean migration-safe.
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
      # M4: an unrecognized severity must FAIL LOUDLY, never vanish.
      #
      # This case statement previously had no default branch, so a typo'd
      # severity printed NOTHING while still reaching rs_add below -- inflating
      # the VM's risk tier with a finding invisible in the report and in every
      # counter. Mirrors the Python half, where RuleResult now coerces an
      # unrecognized severity to FAIL at construction rather than letting the
      # scoring and reporting layers disagree.
      FT_TITLE="(unrecognized severity $severity) ${FT_TITLE:-$message}"
      _print_finding 31 "FAIL" "$gate" "(unrecognized severity $severity) $message"
      severity="FAIL"
      FINDINGS=$((FINDINGS+1))
      ;;
  esac

  [ "$severity" != "OK" ] && report_add "$severity" "$gate" "$kcs" "$stop_code"

  # L-11: the per-finding jq fork only happens when JSON is actually consumed.
  # NOTE: only the JSON construction below is skipped in text mode. Scoring
  # (rs_add), gate-WARN tracking and the counters further down must run on
  # EVERY invocation -- returning early here would silently disable risk tiers
  # and cluster-wide pattern detection for every non-JSON run.
  local finding_json=""
  if _json_needed; then
    finding_json=$(jq -n \
      --argjson gate "$gate" \
      --arg severity "$severity" \
      --arg stop_code "$stop_code" \
      --arg message "$message" \
      --arg kcs "$kcs" \
      --arg confidence "$confidence" \
      --arg title "$FT_TITLE" --arg why "$FT_WHY" --arg fix "$FT_FIX" --arg reason "$reason" \
      '{gate: $gate, severity: $severity, stop_code: $stop_code, title: $title, why: $why, fix: $fix, message: $message, kcs: $kcs, confidence: $confidence}
       + (if $reason == "" then {} else {reason: $reason} end)')
  fi

  if [ "$JSON_MODE" = "ndjson" ] && [ "$severity" != "OK" ]; then
    local ndjson_obj
    ndjson_obj=$(jq -c -n \
      --arg type "finding" \
      --arg namespace "$CURRENT_VM_NS" \
      --arg vm "$CURRENT_VM_NAME" \
      --argjson gate "$gate" \
      --arg severity "$severity" \
      --arg stop_code "$stop_code" \
      --arg message "$message" \
      --arg kcs "$kcs" \
      --arg confidence "$confidence" \
      --arg title "$FT_TITLE" --arg why "$FT_WHY" --arg fix "$FT_FIX" --arg reason "$reason" \
      '{type: $type, namespace: $namespace, vm: $vm, gate: $gate, severity: $severity, stop_code: $stop_code, title: $title, why: $why, fix: $fix, message: $message, kcs: $kcs, confidence: $confidence}
       + (if $reason == "" then {} else {reason: $reason} end)')
    echo "$ndjson_obj"
  fi

  if [ "$severity" != "OK" ] && [ -n "$finding_json" ]; then
    CURRENT_VM_FINDINGS+=("$finding_json")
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

  # Track per-gate OK counts (per-VM only), same guard as GATE_WARN_COUNT
  # above. Lets summary blocks report a specific gate's own pass rate (e.g.
  # Gate 13's live QGA channel) without assuming a gate has exactly two
  # possible outcomes.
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
# _gate6_livemigrate_verdict <source-description>
# R-03 (v0.19.0 unified review U-02): grade an EFFECTIVE evictionStrategy of
# LiveMigrate against the VMI's LiveMigratable status condition.
#
# Shared by both paths that can produce that effective value -- an explicit
# spec.template.spec.evictionStrategy, and an unset field inheriting the
# HyperConverged/KubeVirt cluster default. KubeVirt resolves the default onto
# the VMI either way, so both carry the identical blocked-drain problem. The
# first cut of this fix wired the condition into the explicit branch only, and
# a live run immediately exposed the gap: win11-oversocket (evictionStrategy
# unset, inheriting LiveMigrate, LiveMigratable=False) was still reported OK
# while BSODRisk_EvictionBlocked fired on it.
#
# Reads: _vmi_present, _lm_status, _lm_reason, v (VM name) from the caller's
# per-VM scope.
# Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
# and therefore cannot see the call/read site.
# shellcheck disable=SC2329
_gate6_livemigrate_verdict() {
  local _src="${1:-explicit}" _lm_msg
  if [ "${_vmi_present:-0}" != "1" ]; then
    # Stopped VM: DEFER the migratability sub-check rather than emit UNKNOWN.
    # A stopped VM has no pod to evict, so the hazard this gate detects (the
    # VM blocks a node drain) is inapplicable at
    # assessment time, not merely unmeasured. Gates 11 and 13 already use this
    # idiom for the same reason, and deferrals are surfaced in the "DEFERRED
    # CHECKS (VM not running -- start VMs and rerun)" summary section -- visible
    # without inflating the UNASSESSED count that --fail-on-unknown blocks on.
    #
    # (Emitting UNKNOWN here would also make a clean audit harder to reach.
    # Until v0.28.0 Gate 11 emitted UNKNOWN unconditionally for running VMs, so
    # a fully clean audit was impossible by construction; F-05 gave Gate 11 a
    # real verdict, but the argument for deferring here stands on its own --
    # "not running" is a known state, not missing evidence.)
    #
    # The spec field itself IS checkable while stopped and is still graded --
    # evictionStrategy=None remains a FAIL for a stopped VM.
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
ok() {
  local gate="${CURRENT_GATE:-0}" kcs="${CURRENT_KCS:-}" stop="${CURRENT_STOP_CODE:-}"
  PASSES=$((PASSES+1))
  emit_finding "OK" "$gate" "$*" "$kcs" "$stop"
}

# defer_note <gate> <message>: a gate's check is genuinely inapplicable right
# now (e.g. a runtime-only signal like QGA when the VM is stopped) -- NOT a
# pass (nothing was verified) and NOT evidence-missing/UNKNOWN (a stopped VM
# is a known, expected state, not a collection failure). Distinct from both:
# prints inline so the per-VM block is never silently blank, bumps
# GATE_DEFERRED_COUNT for the fleet-level "DEFERRED CHECKS" rollup, but
# deliberately does NOT touch PASSES/FINDINGS/WARNINGS/UNKNOWNS, rs_add
# scoring, or JSON findings -- see unknown()'s comment above: reporting a pass
# on evidence that was never (and could not have been) collected is the
# damaging failure mode this framework guards against, and that guard applies
# here too even though this isn't technically an UNKNOWN.
#
# Consumed by scripts/lib/gates/gate-13.sh, which shellcheck lints separately
# and therefore cannot see the call site (same pattern as
# _gate6_livemigrate_verdict above).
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
  # N11: use argument COUNT, not bash's ${3:-default} (which cannot
  # distinguish "arg 3 omitted" from "arg 3 explicitly passed as ''"). Gate
  # 20 deliberately calls `set_gate 20 "" ""` to override the map lookup with
  # an explicit "no stop code" -- with ${3:-...}, that empty string is
  # indistinguishable from "not passed" and falls through to
  # GATE_STOP_CODES[20], which is now the "*" always-on sentinel. Every Gate
  # 20 finding would otherwise get a literal stop_code of "*".
  if [ "$#" -ge 3 ]; then
    CURRENT_STOP_CODE="$3"
  else
    CURRENT_STOP_CODE="${GATE_STOP_CODES[$1]:-}"
  fi
}

# _gate20_suggest_cmd <ns> <name> <os_label> <template_prefix>
# Issue I: factored out of Gate 20's cluster-scope --suggest-annotate loop so
# the SAME suggestion logic (and the exact same N24 oc-patch-not-oc-annotate
# fix it carries) is reachable from both the cluster-scope aggregate list AND
# the new per-VM finding below -- a suggestion an operator can act on directly
# from the VM's own output, not only by cross-referencing a separate
# cluster-scope list.
_gate20_suggest_cmd() {
  local _sa_ns="$1" _sa_name="$2" _sa_os_label="$3" _sa_tmpl_prefix="$4"
  local _sa_value="" _sa_source=""
  if echo "$_sa_os_label" | grep -qiE '^(windows|win.*)$'; then
    _sa_value="$_sa_os_label"; _sa_source="from existing vm.kubevirt.io/os label"
  elif echo "$_sa_tmpl_prefix" | grep -qiE '^(windows|win.*)$'; then
    _sa_value="$_sa_tmpl_prefix"; _sa_source="from vm.kubevirt.io/template label prefix"
  else
    _sa_value="windows"; _sa_source="GENERIC FALLBACK -- VERIFY the exact edition/version against the guest before applying"
  fi
  note "    oc patch vm $_sa_name -n $_sa_ns --type=merge -p '{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"vm.kubevirt.io/os\":\"$_sa_value\"}}}}}'   # $_sa_source"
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

# Create output directory if requested
if [ -n "$OUTPUT_DIR" ]; then
  mkdir -p "$OUTPUT_DIR" 2>/dev/null || { say_red "Cannot create output directory: $OUTPUT_DIR"; exit 2; }
fi

# --- Pre-compute cluster-scoped data (gates 8, 9, 12) once ---
# Avoids O(VMs x nodes) API amplification per M-1.
AMD_MICROCODE_FIX="0xb002151"
AMD_MICROCODE_FIX_DEC=$((0xb002151))
CACHED_NODES_JSON=""
CACHED_AMD_RISK=0
CACHED_CPU_VENDOR_AMD=0
CACHED_AMD_FAMILY1A_NODES=""
CACHED_AMD_INFO=""
# Count of AMD nodes whose cpu-family label is missing. Gate 8 cannot assess
# the KCS-7132511 (0x4E) Family 1Ah risk for these -- it must NOT report [ OK ].
CACHED_AMD_UNKNOWN_FAMILY=0
# wave-c-gate24: per-node "name=value" maps (same CACHED_TSC_LABELS format),
# consumed by gate-24.sh (KCS-7147022 AMD tlbflush) to resolve a specific
# VM's scheduled node (VMI status.nodeName) to its AMD-vendor flag and
# status.nodeInfo.kernelVersion -- both already present in CACHED_NODES_JSON,
# no second `oc get node` call needed.
CACHED_NODE_AMD_FLAG=""
CACHED_NODE_KERNEL_VERSIONS=""
CACHED_CLUSTER_EVICTION=""
CACHED_CLUSTER_EVICTION_SOURCE=""
# Probe microcode via oc debug (opt-out with BSOD_SKIP_MICROCODE_PROBE=1 for air-gapped/CI)
SKIP_MICROCODE_PROBE="${BSOD_SKIP_MICROCODE_PROBE:-0}"

probe_node_microcode() {
  local node="$1"
  local raw=""
  # Must-gather has already read the nodes. An unreadable file gives UNKNOWN, as a failed probe does.
  if [ -n "${BSOD_MICROCODE_DIR:-}" ]; then
    awk 'NF { v = $NF } END { print v }' "$BSOD_MICROCODE_DIR/$node/microcode_version.txt" 2>/dev/null
    return
  fi
  # shellcheck disable=SC2016
  raw=$(timeout 45 oc debug "node/${node}" --quiet -- \
    bash -c \
    'cat /host/sys/devices/system/cpu/cpu0/microcode/version 2>/dev/null || grep -m1 -i microcode /host/proc/cpuinfo 2>/dev/null | awk "{print \$NF}" || true' \
    2>/dev/null | tr -d '\r' | tail -n1 | tr -d '[:space:]')
  echo "$raw"
}

# H3 (v0.16.0): distinguish "the API returned nothing" from "the API call
# failed". Every cluster fetch used to be
#     $(oc get ... 2>/dev/null || echo '{"items":[]}')
# which discards the error text AND substitutes a well-formed empty result. A
# gate reading that empty result cannot tell a healthy cluster with no AMD
# nodes from a cluster it was never allowed to read -- so an expired token or a
# missing ClusterRoleBinding produced `[ OK ]` verdicts and exit 0. Confirmed:
# `--cluster-scope-only` against a dead API server returned exit 0 with SIX
# `[ OK ]` lines, and an RBAC-restricted run reported
# `[ OK ] arch-capabilities check passed (... amd_nodes=0)` -- a KCS-7125237
# (0x5D) check passing *because* it could not read the nodes.
#
# This is the same false-PASS class the UNKNOWN severity contract exists to
# eliminate, one layer below the rules: the contract was enforced meticulously
# above the data layer and not at all within it.
#
# _oc_fetch sets <var> to the JSON on success, or to '{"items":[]}' plus a
# companion <var>_ERR=1 on failure. Gates MUST consult the _ERR flag before
# concluding anything from an empty result -- see _require_evidence below.
# R-23 (v0.19.0 unified review U-21): cluster-scope fetches that a fleet caller
# may inject from a warm cache instead of re-fetching per VM.
#
# cnv-mtv-plan-gate.sh spawns a FRESH audit process per VM, and every one of
# them re-fetched the worker node list, the Windows templates, the cluster
# instancetypes and the cluster preferences -- data that is identical for every
# VM in the wave. At 500-1000 VM wave scale that is thousands of redundant
# apiserver calls and minutes of wall-clock on the migration-blocking path.
#
# ALLOWLIST, not a blanket cache. Namespace-scoped and status-bearing fetches
# (CACHED_VM_LIST_JSON, CACHED_VMI_LIST_JSON) are deliberately excluded: VMI
# status carries LiveMigratable and phase, which Gate 6 and Gate 13 read and
# which genuinely change between VMs in a wave. Serving those from a stale
# snapshot would reintroduce a verdict drawn from evidence that no longer holds.
_OC_CACHEABLE=" CACHED_NODES_JSON CACHED_TEMPLATES_JSON CACHED_CLUSTER_INSTANCETYPES_JSON CACHED_CLUSTER_PREFERENCES_JSON CACHED_SCOPE_VM_JSON CACHED_PV_JSON CACHED_STORAGECLASSES_JSON "

# F-06: BSOD_CLUSTER_CACHE_DIR is a PUBLIC contract, so it must be safe when
# a caller other than cnv-mtv-plan-gate.sh sets it.
#
# The shipped caller is safe by construction -- `mktemp -d` plus a trap, so the
# cache cannot outlive one gate run. But that is a property of ONE caller, not
# of this variable, and the variable is exported and advertised in CHANGELOG.md
# as the way "a fleet caller [can] warm those fetches once". An operator
# building their own wave loop who points it at a persistent directory (the
# obvious reading) previously got node labels, templates, instancetypes and the
# cluster VM list served from an arbitrarily old snapshot -- including after an
# `oc` context switch to a DIFFERENT cluster, where every cached answer is not
# merely stale but describes the wrong fleet entirely.
#
# The cache is therefore stamped with the identity of what produced it, and
# rejected when either component disagrees:
#
#   server -- read from the kubeconfig (`oc whoami --show-server`), a local
#             read with no apiserver round-trip. Catches the context switch,
#             which is the dangerous case: every cached answer then describes
#             the wrong fleet, not merely an older one.
#   age    -- catches a same-cluster cache that is simply too old to trust.
#             BSOD_CLUSTER_CACHE_TTL (default 900s) also bounds the window in
#             which a rebuilt-but-identically-addressed cluster can serve wrong
#             answers, which the server URL alone cannot detect.
#
# The QUERY is handled by the key rather than the stamp: the cache filename
# includes a checksum of the actual `oc` argument vector, so if a fetch's
# arguments ever change (a new label selector, a different resource) the key
# changes with them and the old file is simply never read. That closes the
# "same variable name, different question" drift without a tool-version string
# here -- which would have added a second thing to remember at release time,
# and this file has no TOOL_VERSION today. `cksum` is POSIX and always present;
# the key only has to separate a handful of query strings, not resist attack.
#
# Validation runs ONCE per process, not per fetch.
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

# --- F-03: per-VM object index, O(1) per lookup -----------------------------
#
# CACHED_VM_INDEX/CACHED_VMI_INDEX were built once (correctly, and commented as
# an O(1) optimisation) but every per-VM read piped the WHOLE index through a
# fresh jq. So the intended O(1) lookup was O(N), up to four times per VM --
# O(N^2) overall, on the migration-blocking path, at exactly the 500-1000 VM
# scale R-23 was written for.
#
# Measured against the mock cluster with no network in the path: 50 -> 400 VMs
# took 6.1s -> 89.9s (8x the VMs, ~15x the time), with per-VM cost climbing
# from 0.121s to 0.225s. Isolating one lookup class: 400 single-key jq passes
# over the resulting 1.69 MB index cost 39.9s on their own.
#
# The index is now a directory of per-VM files built in ONE jq pass, so a
# lookup is a file read instead of a full-document parse. The split is
# lossless: JSON escapes tabs and newlines inside strings, so no VM object can
# contain a literal one, and `name<TAB>compact-json` per line round-trips
# exactly (verified against objects carrying tabs, quotes and newlines).
#
# The write loop uses printf redirection, a shell builtin -- no fork per VM,
# which would have given back most of the win.
# The root and its cleanup trap MUST be established in the main shell.
# _index_build is called inside a command substitution, and an EXIT trap set
# there fires when that SUBSHELL exits -- which would delete the index the
# instant it was built, leaving every VM reporting "cannot read VM". Creating
# it here, at top level, is what makes the trap cover the real process.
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
  cat "$__dir/$__name.json"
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

  # Warm-cache hit: skip the API entirely. The key covers the `oc` arguments,
  # so a changed query can never be answered from a file written for the old
  # one (F-06).
  __cache=$(_oc_cache_path "$__var" "$@")
  if [ -n "$__cache" ] && [ -s "$__cache" ]; then
    printf -v "$__var" '%s' "$(cat "$__cache")"
    printf -v "${__var}_ERR" '%s' '0'
    return 0
  fi

  # R-24 (v0.19.0 unified review U-22): retry TRANSIENT failures.
  #
  # There was no retry anywhere, so a single 429 or 5xx during a fleet audit
  # turned that fetch into a permanent UNKNOWN for the whole run -- and under
  # --fail-on-unknown (used by unattended gates) that BLOCKS a migration wave on a
  # blip. Retrying is the correct response to a rate-limit or an apiserver
  # rolling restart; it is emphatically NOT the correct response to an RBAC
  # denial or a bad request, which will fail identically every time and whose
  # UNKNOWN is a true finding the operator needs to see immediately.
  #
  # BSOD_OC_RETRIES=0 disables retry entirely (offline fixture harnesses set
  # this so mock-oc failure scenarios stay instantaneous and deterministic).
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
    # Retry only what a retry can plausibly fix. Anything matching a permanent
    # authz/validation error is returned immediately.
    # F-11 (found live): LOCAL misconfiguration is permanent too. A kubeconfig
    # with no usable credentials makes `oc` fail instantly with "Missing or
    # incomplete configuration info", which matched none of the patterns above,
    # so every fetch burned its full retry budget on a condition no retry can
    # fix: 38s instead of 1s against a real cluster with a broken token. The
    # audit still reported correctly -- this is purely wasted wall-clock on the
    # migration-blocking path, and it only shows up with a real `oc` binary,
    # which is why the fixture harness never saw it.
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
  # R-23: warm the cache for subsequent per-VM invocations. Only successful
  # fetches are written -- caching a failure would turn one transient outage
  # into a whole wave's worth of UNKNOWNs, the opposite of R-24's intent.
  if [ -n "$__cache" ]; then
    mkdir -p "$BSOD_CLUSTER_CACHE_DIR" 2>/dev/null && \
      printf '%s' "$__out" > "$__cache" 2>/dev/null || true
  fi
  return 0
}

# _require_evidence <err-flag> <what> -- emit [UNKN] and return 1 when the
# evidence behind a check was never readable. Callers use it as:
#   if _require_evidence "$CACHED_NODES_JSON_ERR" "worker nodes"; then ok "..."; fi
_require_evidence() {
  local __err="${1:-0}" __what="$2"
  if [ "$__err" = "1" ]; then
    unknown "$__what could not be read from the cluster -- this check could not be evaluated (see ACQUISITION ERRORS above). Absence of evidence is not evidence of absence."
    return 1
  fi
  return 0
}

ACQUISITION_ERRORS=""
# R-13: records which nodes had their AMD family inferred from host-model-cpu
# rather than an explicit cpu-family label, so the Gate 8 output can say so.
CACHED_AMD_FAMILY_SOURCE=""

if command -v oc >/dev/null 2>&1; then
  # F-06: validate/purge the cluster cache HERE, in the main shell, before any
  # fetch consults it.
  #
  # This was originally called from _oc_cache_path, which is always invoked as
  # `__cache=$(_oc_cache_path ...)` -- a command substitution that captures
  # stdout. The discard notice (an `info`, i.e. an echo) was therefore captured
  # INTO the cache path, producing a two-line $__cache and a broken redirect on
  # the next write. Found only by running against a real cluster: under the
  # mock, `oc whoami --show-server` always returned the same "unknown", so a
  # cold cache never disagreed with a warm one and the discard branch never ran
  # in the same process as a subsequent cache write.
  #
  # Once per process, in the main shell, is also simply the right place for it:
  # it is a whole-cache decision, not a per-key one.
  _cache_identity_ok
  _oc_fetch CACHED_NODES_JSON "worker nodes" -- get nodes -l node-role.kubernetes.io/worker
  CACHED_SCHEDULABLE_NODES=$(echo "$CACHED_NODES_JSON" | jq -r '.items[].metadata.name')
  for node in $CACHED_SCHEDULABLE_NODES; do
    node_json=$(echo "$CACHED_NODES_JSON" | jq --arg n "$node" '.items[] | select(.metadata.name == $n)')
    is_amd=$(echo "$node_json" | jq -r '
      [.metadata.labels | to_entries[]
       | select(.key | test("cpu-vendor.*AMD"; "i"))] | length')
    # wave-c-gate24: record this node's kernelVersion and AMD flag regardless
    # of is_amd (kernel version is needed for every node a Windows VM might
    # be scheduled on; the AMD flag gates whether KCS-7147022 even applies).
    _g24_kernel_version=$(echo "$node_json" | jq -r '.status.nodeInfo.kernelVersion // ""')
    CACHED_NODE_KERNEL_VERSIONS="${CACHED_NODE_KERNEL_VERSIONS}${node}=${_g24_kernel_version}"$'\n'
    if [ "${is_amd:-0}" -gt 0 ]; then
      CACHED_NODE_AMD_FLAG="${CACHED_NODE_AMD_FLAG}${node}=1"$'\n'
      CACHED_CPU_VENDOR_AMD=1
      # R-13 (v0.19.0 unified review U-06): derive the AMD family from a label
      # KubeVirt ACTUALLY EMITS.
      #
      # This read only `cpu-family.*node.kubevirt.io`, which KubeVirt has never
      # emitted -- a full label census on CNV 4.18.8 and 4.21.13 returned
      # cpu-feature, cpu-model, cpu-model-migration, cpu-vendor, host-model-cpu,
      # host-model-required-features, hyperv and machine-type, and nothing
      # containing "family". CACHED_AMD_RISK could therefore never be set, which
      # made the ENTIRE Gate 8 microcode block -- including the already-written,
      # already-opt-out-guarded `probe_node_microcode()` oc-debug probe -- dead
      # code on every stock cluster. Gate 8 emitted [UNKN] on 100% of AMD nodes.
      #
      # Three of the six v0.19.0 reviews recommended ADDING a microcode probe;
      # one (Gemini-3.1-Pro) correctly pointed out it already existed. The real
      # defect was never the probe -- it was the gate in front of it.
      #
      # host-model-cpu.node.kubevirt.io/<model> IS emitted (observed:
      # EPYC-Milan, EPYC-Rome) and is sufficient to RULE OUT Family 1Ah, which
      # is the common case. Zen mapping: Rome=17h, Milan/Genoa=19h, Turin=1Ah.
      # KCS-7132511 concerns "AMD Family 1Ah Models 00h-0Fh" (verified against
      # the source PDF), so only Turin-class parts are exposed.
      #
      # FAIL-SAFE: an UNRECOGNISED model must stay "unknown" (-> [UNKN]), never
      # be cleared. A future EPYC codename is exactly the case that must not be
      # silently passed.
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
        CACHED_AMD_RISK=1
        CACHED_AMD_FAMILY1A_NODES="${CACHED_AMD_FAMILY1A_NODES}${node}"$'\n'
      elif [ "$cpu_family" = "unknown" ]; then
        CACHED_AMD_UNKNOWN_FAMILY=$((CACHED_AMD_UNKNOWN_FAMILY+1))
        CACHED_AMD_INFO="${CACHED_AMD_INFO}node $node: AMD node without cpu-family label -- cannot assess 0x4E risk; label node or verify microcode manually\n"
      fi
    fi
  done

  # TSC frequency labels (gate 12). KubeVirt never emits a bare
  # "scheduling.node.kubevirt.io/tsc-frequency" key -- confirmed live
  # 2026-08-13, the frequency is always in the KEY suffix (presence-style,
  # same convention as cpu-vendor.node.kubevirt.io/AMD=true), so a lookup for
  # that exact key can never match a real cluster and always fell through to
  # "no TSC frequency labels found", masking a genuine live mismatch. Prefer
  # cpu-timer.node.kubevirt.io/tsc-frequency (one per node, value IS the
  # frequency, unambiguous); fall back to the scheduling label only when a
  # node carries exactly one distinct suffix (more than one means this node
  # is schedulable against multiple TSC buckets via tsc-scalable=true, and we
  # cannot tell which one is its own).
  CACHED_TSC_LABELS=$(echo "$CACHED_NODES_JSON" | jq -r '
    .items[] | . as $n |
    ($n.metadata.labels["cpu-timer.node.kubevirt.io/tsc-frequency"] // "") as $direct |
    ([$n.metadata.labels | keys[] | select(startswith("scheduling.node.kubevirt.io/tsc-frequency-")) | ltrimstr("scheduling.node.kubevirt.io/tsc-frequency-")] | unique) as $sched |
    (if $direct != "" then $direct elif ($sched | length) == 1 then $sched[0] else "" end) as $val |
    ($n.metadata.name + "=" + $val)' 2>/dev/null | grep -v '=$')

  # CPU and memory hotplug limits (used by Gate 14 per-VM and Gate 18)
  # and the default CPU model (Gates 4 and 6)
  # and the KubeVirt version (Gate 27)
  if gate_enabled 4 || gate_enabled 6 || gate_enabled 14 || gate_enabled 18 || gate_enabled 27; then
    _oc_fetch CACHED_KUBEVIRT_JSON "KubeVirt configuration" -- get kubevirt -n openshift-cnv
  fi

  # Volumes and storage classes (Gate 28)
  if gate_enabled 28 && [ -z "$VM_FILE" ] && [ "$CLUSTER_SCOPE_ONLY" -eq 0 ]; then
    _oc_fetch CACHED_PV_JSON "persistent volumes" -- get pv
    _oc_fetch CACHED_STORAGECLASSES_JSON "storage classes" -- get storageclass
  fi

  # Pre-cache cluster-default eviction strategy (used by Gate 6 per-VM)
  CACHED_CLUSTER_EVICTION=$(oc get hyperconverged kubevirt-hyperconverged -n openshift-cnv \
    -o jsonpath='{.spec.virtualization.evictionStrategy}' 2>/dev/null)
  if [ -n "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION_SOURCE="hco-v1"
  fi
  if [ -z "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION=$(oc get hyperconverged kubevirt-hyperconverged -n openshift-cnv \
      -o jsonpath='{.spec.evictionStrategy}' 2>/dev/null)
    [ -n "$CACHED_CLUSTER_EVICTION" ] && CACHED_CLUSTER_EVICTION_SOURCE="hco-v1beta1"
  fi
  if [ -z "$CACHED_CLUSTER_EVICTION" ]; then
    CACHED_CLUSTER_EVICTION=$(oc get kubevirt -n openshift-cnv \
      -o jsonpath='{.items[0].spec.configuration.evictionStrategy}' 2>/dev/null)
    # shellcheck disable=SC2034 # reserved for JSON output / diagnostic context
    [ -n "$CACHED_CLUSTER_EVICTION" ] && CACHED_CLUSTER_EVICTION_SOURCE="kubevirt"
  fi

  # Pre-cache templates, instancetypes, preferences (Gates 17-19)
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
    # N13: fetched unconditionally, NOT under `gate_enabled 18`, for the same
    # reason cluster preferences (below) are unconditional: Gate 18 audits
    # instancetypes as objects, but the per-VM loop also uses this index to
    # resolve a stopped VM's effective domain (sparse specs). Tying
    # the fetch to Gate 18 meant any --stop-code filter excluding
    # 0x20001/0x7B/0x5D silently disabled per-VM instancetype resolution as a
    # side effect, so the same VM audited with and without a stop-code filter
    # could yield different verdicts for reasons unrelated to that filter.
    _oc_fetch CACHED_CLUSTER_INSTANCETYPES_JSON "cluster instancetypes" -- \
      get virtualmachineclusterinstancetype
    CACHED_CLUSTER_INSTANCETYPES_INDEX=$(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || echo '{}')
    # Cluster preferences are fetched unconditionally, NOT under `gate_enabled
    # 19`. Gate 19 audits preferences as objects, but the per-VM loop also uses
    # this index to resolve a stopped VM's effective domain (sparse
    # specs). Tying the fetch to Gate 19 meant any --stop-code filter excluding
    # 0x20001/0x7B/0x5D silently disabled per-VM resolution as a side effect,
    # so the same VM audited with and without a stop-code filter could yield
    # different verdicts for reasons unrelated to that filter.
    _oc_fetch CACHED_CLUSTER_PREFERENCES_JSON "cluster preferences" -- \
      get virtualmachineclusterpreference
    CACHED_CLUSTER_PREFERENCES_INDEX=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq '[.items[] | {key: .metadata.name, value: .}] | from_entries' 2>/dev/null || echo '{}')
  fi
fi

# --- Header ---
if [ "$JSON_MODE" = "" ]; then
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
fi

# --- Cluster-scope report (gates 8, 9 cluster-level, 12) ---
# Suppressed when --per-vm-only is set (plan gate prints these once separately).
if [ "$PER_VM_ONLY" -eq 0 ]; then
  CURRENT_VM_NS="__cluster__"
  CURRENT_VM_NAME=""

  note ""
  note "============ CLUSTER-SCOPE CHECKS ============"

  # --- Shared in-scope VM list (R-14) ---------------------------------------
  # Fetched ONCE for every cluster-scope gate that needs the VM population.
  # Gate 20 previously fetched this itself, after Gate 12 had already run --
  # so Gate 12 had no way to ask "does any in-scope Windows VM use HyperV
  # Reenlightenment?" and had to emit its TSC finding unscored.
  #
  # Also retires the /tmp/.bsod_ac_$$ predictable temp file (CWE-377/59, the
  # only non-mktemp temp path in the gate scripts): the per-namespace results
  # are accumulated in a shell variable instead of a world-writable file whose
  # name is derived from the PID.
  #
  # H3 contract preserved: a namespace whose `oc get vm` FAILED must stay
  # distinguishable from one that genuinely has no VMs -- `jq -s` over an empty
  # stream yields a well-formed {"items":[]}, which previously let an unreadable
  # cluster report "no Windows VMs in scope".
  # F-07: acquired via _oc_fetch, like every other cluster read.
  #
  # These two fetches were the last raw `oc ... 2>/dev/null` reads left in the
  # cluster-scope path, and they sat TWELVE LINES above the ACQUISITION ERRORS
  # banner that exists to report exactly the failure they were discarding. All
  # three of _oc_fetch's guarantees were absent here:
  #
  #   - retry (R-24): a single 429 or apiserver rolling restart became a
  #     permanent UNKNOWN. Under --fail-on-unknown (used by
  #     unattended gates) that BLOCKS a migration wave on a
  #     blip -- the precise scenario R-24 was written to prevent.
  #   - error capture (H3): `2>/dev/null` threw away the `oc` message, so the
  #     operator saw [UNKN] with no cause and no banner. Verified by forcing
  #     ONLY this fetch to fail: the gates reported UNKNOWN and the banner
  #     never printed, because nothing had appended to ACQUISITION_ERRORS.
  #   - caching (R-23): CACHED_SCOPE_VM_JSON is listed in _OC_CACHEABLE but
  #     never reached _oc_cache_path, so the entry was dead configuration --
  #     the cache file was never written OR read. Now genuinely wired for the
  #     -A path.
  #
  # The per-namespace loop deliberately fetches into _scope_doc, which is NOT
  # in _OC_CACHEABLE: one cache key cannot hold N namespaces' results without
  # them colliding. Only the cluster-wide -A form is cacheable, and it is the
  # only one whose result is identical for every per-VM invocation.
  #
  # _oc_fetch substitutes {"items":[]} on failure rather than leaving the var
  # empty, so the H3 contract below still holds: the _ERR flag -- not
  # emptiness -- is what distinguishes "could not read" from "genuinely none".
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
  [ -z "$CACHED_SCOPE_VM_JSON" ] && CACHED_SCOPE_VM_JSON_ERR=1

  # H3: show WHY checks below could not be evaluated. Without this the operator
  # sees a wall of [UNKN] with no cause; the underlying `oc` error text was
  # previously discarded by `2>/dev/null` and never surfaced anywhere.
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

  if gate_enabled 8; then
    set_gate 8 "7132511" "0x4E"
    info "-- Gate 8: AMD microcode version (0x4E PFN_LIST_CORRUPT risk) --"
    if [ "$CACHED_AMD_RISK" -eq 1 ]; then
      while IFS= read -r amd_node; do
        [ -z "$amd_node" ] && continue
        if [ "$SKIP_MICROCODE_PROBE" = "1" ]; then
          unknown_info "node $amd_node: AMD Family 1Ah -- microcode probe skipped (BSOD_SKIP_MICROCODE_PROBE=1); verify >= $AMD_MICROCODE_FIX manually -- this is a hardware-vendor firmware/BIOS update, not a Red Hat or kernel fix (KCS-7132511)"
          continue
        fi
        mc_raw=$(probe_node_microcode "$amd_node")
        if [ -z "$mc_raw" ] || echo "$mc_raw" | grep -qiE 'UNAVAILABLE|error|denied|forbidden'; then
          unknown "node $amd_node: AMD Family 1Ah -- could not read microcode via oc debug; verify >= $AMD_MICROCODE_FIX manually -- this is a hardware-vendor firmware/BIOS update, not a Red Hat or kernel fix (KCS-7132511)"
          continue
        fi
        mc_norm="${mc_raw#0[xX]}"
        if ! printf '%d' "0x${mc_norm}" >/dev/null 2>&1; then
          unknown "node $amd_node: AMD Family 1Ah -- unparseable microcode '$mc_raw'; verify >= $AMD_MICROCODE_FIX manually"
          continue
        fi
        mc_dec=$(printf '%d' "0x${mc_norm}")
        if [ "$mc_dec" -lt "$AMD_MICROCODE_FIX_DEC" ]; then
          flag "node $amd_node: AMD microcode 0x${mc_norm} < $AMD_MICROCODE_FIX -- PFN_LIST_CORRUPT (0x4E) risk. Fix: check with your hardware vendor for a firmware/BIOS update that includes this microcode version -- not a Red Hat or kernel-side fix (KCS-7132511)"
        else
          ok "node $amd_node: AMD microcode 0x${mc_norm} >= $AMD_MICROCODE_FIX"
        fi
      done < <(printf '%s' "$CACHED_AMD_FAMILY1A_NODES")
    elif [ "${CACHED_AMD_UNKNOWN_FAMILY:-0}" -gt 0 ]; then
      # Do NOT report [ OK ] here. AMD nodes are present but their cpu-family
      # label is missing, so Family 1Ah cannot be ruled in or out -- an
      # unlabelled Family 1Ah node would otherwise pass this gate silently.
      # Absence of the label is not absence of the 0x4E risk (KCS-7132511).
      unknown_info "${CACHED_AMD_UNKNOWN_FAMILY} AMD node(s) present but cpu-family label missing -- cannot determine Family 1Ah / 0x4E exposure. Verify microcode >= $AMD_MICROCODE_FIX manually, or label the node(s) (KCS-7132511)"
    else
      if _require_evidence "${CACHED_NODES_JSON_ERR:-0}" "worker node list"; then
        if [ -n "$CACHED_AMD_FAMILY_SOURCE" ]; then
          ok "no AMD Family 1Ah nodes detected -- family inferred from host-model-cpu label(s): $(printf '%s' "$CACHED_AMD_FAMILY_SOURCE" | tr '\n' ' ' | sed 's/ $//'). KCS-7132511 (0x4E) applies only to Family 1Ah (EPYC Turin)"
        else
          ok "no AMD Family 1Ah nodes detected (or no worker nodes schedulable)"
        fi
      fi
    fi
    if [ -n "$CACHED_AMD_INFO" ]; then
      while IFS= read -r info_line; do
        [ -n "$info_line" ] && info "  [INFO] $info_line"
      done < <(printf '%b' "$CACHED_AMD_INFO")
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 8: [SKIP] ($(gate_skip_reason 8)) --"
  fi

  if gate_enabled 9; then
    set_gate 9 "7125237" "0x5D"
    info "-- Gate 9 (cluster): AMD nodes present --"
    if [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
      # v0.17.0 (F3): this is a pointer to the per-VM check below
      # (warn_strict() at Gate 9's per-VM block), not itself a finding --
      # every AMD fleet has AMD nodes by definition, so warn() here meant NO
      # AMD fleet could ever reach a clean cnv-mtv-plan-gate.sh verdict, even
      # one where every VM had arch-capabilities correctly disabled. The real
      # risk signal is unaffected: the per-VM warn_strict() below still
      # fires/fails exactly as before for a VM that is actually non-compliant.
      info "AMD worker nodes detected -- per-VM arch-capabilities check follows below"
    else
      if _require_evidence "${CACHED_NODES_JSON_ERR:-0}" "worker node list"; then
        ok "no AMD worker nodes detected (arch-capabilities check not required)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 9 (cluster): [SKIP] ($(gate_skip_reason 9)) --"
  fi

  if gate_enabled 12; then
    set_gate 12 "" "0x101"
    info "-- Gate 12: TSC frequency consistency across nodes --"
    if [ -n "$CACHED_TSC_LABELS" ]; then
      tsc_values=$(echo "$CACHED_TSC_LABELS" | cut -d= -f2 | sort -u)
      tsc_count=$(echo "$tsc_values" | wc -l)
      if [ "$tsc_count" -gt 1 ]; then
        warn "TSC frequency mismatch across nodes (found $tsc_count distinct values) -- live-migration 0x101 risk"
        [ "$JSON_MODE" = "" ] && echo "$CACHED_TSC_LABELS" | head -5 | while read -r line; do echo "    $line"; done
      else
        ok "TSC frequency consistent across labeled nodes"
      fi
    else
      # R-14 (v0.19.0 unified review U-07): absent TSC labels used to be an
      # unscored `info` line. That is the ROOT CAUSE of the Gate 6 finding
      # (R-03/U-02): KubeVirt refuses to live-migrate a VMI with HyperV
      # Reenlightenment when no node exposes a tsc-frequency scheduling label,
      # reporting LiveMigratable=False / NoTSCFrequencyNotLiveMigratable.
      # Measured live, that blocked 19 of 20 running Windows VMIs across two
      # clusters -- while this gate printed the cause on screen with no severity
      # and contributed nothing to the verdict.
      #
      # Scored only when it actually bites: Reenlightenment ships in the stock
      # Red Hat Windows templates, so on a Windows fleet this is close to
      # universal, but a cluster with no such VM has no exposure and must not be
      # warned. Counted over the audit's own Windows-VM population so the
      # severity and the explanation agree.
      _g12_reenl=0
      if [ -n "${CACHED_SCOPE_VM_JSON:-}" ]; then
        _g12_reenl=$(echo "$CACHED_SCOPE_VM_JSON" | jq "[.items[]
          | $_WIN_VM_JQ_SELECT
          | select(.spec.template.spec.domain.features.hyperv.reenlightenment != null)] | length" 2>/dev/null)
      fi
      if [ "${_g12_reenl:-0}" -gt 0 ]; then
        warn "no tsc-frequency scheduling labels on any worker node, and ${_g12_reenl} Windows VM(s) in scope use HyperV Reenlightenment -- KubeVirt reports those VMIs LiveMigratable=False (NoTSCFrequencyNotLiveMigratable), so a node drain cannot migrate them. See Gate 6 for the per-VM consequence: with evictionStrategy=LiveMigrate the VM blocks the drain. Fix by exposing TSC frequency on the nodes, or set evictionStrategy=LiveMigrateIfPossible"
      else
        info "  no TSC frequency labels found on worker nodes (tsc-frequency scheduling labels not set; no in-scope Windows VM uses HyperV Reenlightenment, so no live-migration exposure)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 12: [SKIP] ($(gate_skip_reason 12)) --"
  fi

  # --- Gate 17: Legacy template compliance audit ---
  if gate_enabled 17; then
    set_gate 17 "7132519,7144828,7025407" "0x20001,0x7B"
    info "-- Gate 17: Legacy template compliance (openshift namespace) --"
    if [ -n "$CACHED_TEMPLATES_JSON" ] && [ "$CACHED_TEMPLATES_JSON" != '{"items":[]}' ]; then
      # M-15: `select(GENERATOR)` emits its input once per TRUTHY output of the
      # generator, so `select(.metadata.labels | keys[] | test(...))` counted a
      # template once per matching label -- a template labelled for both
      # win2k19 and win2k22 counted as two. The same applies to `.objects[]?`.
      # Verdicts were unaffected (numerator and denominator inflated together)
      # but the customer-facing counts were not: Gate 19 reported 77/140 on a
      # cluster with 20 preferences. `any(GEN; COND)` yields exactly one
      # boolean per item.
      _WIN_TMPL_FILTER='select(any(.metadata.labels // {} | keys[];
                                   test("os\\.template\\.kubevirt\\.io/win")))'
      win_templates=$(echo "$CACHED_TEMPLATES_JSON" | jq "[.items[] | $_WIN_TMPL_FILTER] | length")
      # R-12: missing ANY required feature counts, not just an absent block.
      no_hyperv_count=$(echo "$CACHED_TEMPLATES_JSON" | jq --argjson req "$REQUIRED_HYPERV_JSON" "[.items[]
        | $_WIN_TMPL_FILTER
        | select(any(.objects[]? | select(.kind == \"VirtualMachine\");
                     ((.spec.template.spec.domain.features.hyperv // {}) | keys) as \$have
                     | any(\$req[]; . as \$f | (\$have | index(\$f)) == null)))] | length")
      non_virtio_count=$(echo "$CACHED_TEMPLATES_JSON" | jq "[.items[]
        | $_WIN_TMPL_FILTER
        | select(any(.objects[]? | select(.kind == \"VirtualMachine\");
                     .spec.template.spec.domain.devices.disks[0].disk.bus != \"virtio\"))] | length")
      if [ "${no_hyperv_count:-0}" -gt 0 ]; then
        warn "${no_hyperv_count}/${win_templates} Windows template(s) missing one or more REQUIRED Hyper-V enlightenments (need: $(echo "$REQUIRED_HYPERV_JSON" | jq -r 'join(", ")')) -- 0x20001 risk; missing timer features (vpindex/synic/synictimer) also risk CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration"
      fi
      if [ "${non_virtio_count:-0}" -gt 0 ]; then
        warn "${non_virtio_count}/${win_templates} Windows template(s) with non-virtio boot disk (0x7B risk)"
      fi
      if [ "${no_hyperv_count:-0}" -eq 0 ] && [ "${non_virtio_count:-0}" -eq 0 ]; then
        ok "${win_templates} Windows template(s) compliant"
      fi
    else
      if _require_evidence "${CACHED_TEMPLATES_JSON_ERR:-0}" "Windows templates"; then
        ok "no Windows templates found in openshift namespace (or templates not collected)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 17: [SKIP] ($(gate_skip_reason 17)) --"
  fi

  # --- Gate 18: InstanceType compliance audit ---
  if gate_enabled 18; then
    set_gate 18 "7150614" "0x7B"
    info "-- Gate 18: InstanceType vCPU limit --"
    if [ "$INSTANCETYPE_GA" != "true" ]; then
      info "  [SKIP] InstanceType API not GA for stream $STREAM (OCP < 4.14)"
    elif [ -n "$CACHED_CLUSTER_INSTANCETYPES_JSON" ] && [ "$CACHED_CLUSTER_INSTANCETYPES_JSON" != '{"items":[]}' ]; then
      it_count=$(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq '.items | length')
      # The same calculation as Gate 14, as if each vCPU is a socket. With CPU hotplug
      # the result is the same for other topologies. Gate 14 checks the real one of each VM.
      _g18_over=() _g18_projected=no
      while IFS=$'\x1f' read -r _g18_cpu _g18_names; do
        [ -n "$_g18_cpu" ] || continue
        read -r _ _g18_max _ _ _g18_kind < <(_g14_size_limits \
          "{\"spec\":{\"template\":{\"spec\":{\"domain\":{\"cpu\":$_g18_cpu}}}}}" null "${CACHED_KUBEVIRT_JSON:-null}" 2>/dev/null)
        [ "${_g18_max:-0}" -gt 255 ] || continue
        [ "$_g18_kind" = "yes" ] && _g18_projected=yes
        # shellcheck disable=SC2206  # Kubernetes names have no spaces or wildcards
        _g18_over+=($_g18_names)
      done < <(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq -r '[.items[] | {name: .metadata.name,
          cpu: ({sockets: (.spec.cpu.guest // 1), cores: 1, threads: 1, maxSockets: .spec.cpu.maxSockets} | tojson)}]
        | group_by(.cpu)[] | "\(.[0].cpu)\u001f\(map(.name) | join(" "))"')
      if [ "${#_g18_over[@]}" -eq 0 ]; then
        ok "${it_count} instancetype(s) checked -- none can give a VM more than 255 vCPUs"
      elif [ "$_g18_projected" = "no" ] || _require_evidence "${CACHED_KUBEVIRT_JSON_ERR:-0}" \
          "the KubeVirt configuration (needed to calculate the largest vCPU count of instancetypes for KCS-7150614)"; then
        warn "${#_g18_over[@]}/${it_count} instancetype(s) can give a VM more than 255 vCPUs including CPU hotplug: ${_g18_over[*]} -- Windows may not find its boot disk (INACCESSIBLE_BOOT_DEVICE, KCS-7150614)"
      fi
    else
      if _require_evidence "${CACHED_CLUSTER_INSTANCETYPES_JSON_ERR:-0}" "cluster instancetypes"; then
        ok "no cluster instancetypes found"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 18: [SKIP] ($(gate_skip_reason 18)) --"
  fi

  # --- Gate 19: Preference compliance audit ---
  if gate_enabled 19; then
    set_gate 19 "7132519,7144828,7025407,7125237" "0x20001,0x7B,0x5D"
    info "-- Gate 19: Preference compliance audit --"
    if [ "$INSTANCETYPE_GA" != "true" ]; then
      info "  [SKIP] Preference API not GA for stream $STREAM (OCP < 4.14)"
    elif [ -n "$CACHED_CLUSTER_PREFERENCES_JSON" ] && [ "$CACHED_CLUSTER_PREFERENCES_JSON" != '{"items":[]}' ]; then
      # Detect Windows preferences by legacy os.template.kubevirt.io/win* label OR
      # new common-instancetypes instancetype.kubevirt.io/os-type=windows label
      # M-15: any(), not a bare generator -- see the Gate 17 comment. A
      # preference labelled for several Windows versions used to be counted
      # once per label, which is how Gate 19 reported 77/140 on a 20-preference
      # cluster. Defined once here and reused so the count and the per-check
      # filters cannot diverge.
      _WIN_PREF_FILTER='select(
        any(.metadata.labels // {} | keys[]; test("os\\.template\\.kubevirt\\.io/win"))
        or ((.metadata.labels // {} | .["instancetype.kubevirt.io/os-type"] // "") | test("^windows$";"i"))
      )'
      win_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[] | $_WIN_PREF_FILTER] | length")
      if [ "${win_prefs:-0}" -gt 0 ]; then
        # R-12: same completeness check as Gate 17 and bsod_template_checks.py.
        PREFS_WITHOUT_HYPERV_JSON=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq -c --argjson req "$REQUIRED_HYPERV_JSON" "[.items[]
          | $_WIN_PREF_FILTER
          | select(((.spec.features.preferredHyperv // {}) | keys) as \$have
                   | any(\$req[]; . as \$f | (\$have | index(\$f)) == null)) | .metadata.name]")
        no_hyperv_prefs=$(jq 'length' <<<"$PREFS_WITHOUT_HYPERV_JSON")
        non_virtio_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[]
          | $_WIN_PREF_FILTER
          | select(.spec.devices.preferredDiskBus != \"virtio\")] | length")
        # R-07 (v0.19.0 unified review U-03): the arch-capabilities sub-check is
        # gated on CACHED_CPU_VENDOR_AMD, which is derived from the WORKER NODE
        # LIST. When that list was unreadable (RBAC denial, API outage) the
        # counter stays 0 -- indistinguishable from "no AMD nodes present" --
        # so no_arch_cap_prefs stayed 0 and execution fell through to
        # `ok "N Windows preference(s) compliant"`, clearing a KCS-7125237
        # (0x5D) risk on evidence that was never collected.
        #
        # _require_evidence below already guards CACHED_CLUSTER_PREFERENCES_JSON_ERR,
        # but nothing guarded the NODE list this branch actually depends on.
        # Same class as H3's false-PASS-from-missing-evidence.
        no_arch_cap_prefs=0
        _g19_archcap_unknown=0
        if [ "${CACHED_NODES_JSON_ERR:-0}" -ne 0 ]; then
          _g19_archcap_unknown=1
          unknown "arch-capabilities compliance of ${win_prefs} Windows preference(s) cannot be assessed -- the worker node list was unreadable, so AMD-vendor presence is unknown (KCS-7125237, 0x5D)"
        elif [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
          no_arch_cap_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[]
            | $_WIN_PREF_FILTER
            | select(([.spec.cpu.preferredCPUFeatures // [] | .[] | .name // .] | map(ascii_downcase) | index(\"arch-capabilities\")) == null)] | length")
        fi
        if [ "${no_hyperv_prefs:-0}" -gt 0 ]; then
          flag "${no_hyperv_prefs}/${win_prefs} Windows preference(s) missing one or more REQUIRED preferredHyperv features (need: $(echo "$REQUIRED_HYPERV_JSON" | jq -r 'join(", ")')) -- absent or partial enlightenments risk 0x20001, and missing timer features (vpindex/synic/synictimer) risk CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration. Preferences: $(jq -r '(.[:5] | join(", ")) + (if length > 5 then " and \(length - 5) more" else "" end)' <<<"$PREFS_WITHOUT_HYPERV_JSON")"
        fi
        if [ "${non_virtio_prefs:-0}" -gt 0 ]; then
          warn "${non_virtio_prefs}/${win_prefs} Windows preference(s) without preferredDiskBus=virtio (0x7B risk)"
        fi
        if [ "${no_arch_cap_prefs:-0}" -gt 0 ] && [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
          warn "${no_arch_cap_prefs}/${win_prefs} Windows preference(s) missing arch-capabilities on AMD cluster (0x5D risk)"
        fi
        # R-07: only claim "compliant" when every sub-check actually ran. With
        # the node list unreadable the arch-capabilities dimension is UNKNOWN,
        # not clean, so a blanket compliance verdict would be unfounded.
        if [ "${no_hyperv_prefs:-0}" -eq 0 ] && [ "${non_virtio_prefs:-0}" -eq 0 ] \
           && [ "${no_arch_cap_prefs:-0}" -eq 0 ] && [ "$_g19_archcap_unknown" -eq 0 ]; then
          ok "${win_prefs} Windows preference(s) compliant"
        fi
      else
        ok "no Windows-labeled cluster preferences found"
      fi
    else
      if _require_evidence "${CACHED_CLUSTER_PREFERENCES_JSON_ERR:-0}" "cluster preferences"; then
        ok "no cluster preferences found"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 19: [SKIP] ($(gate_skip_reason 19)) --"
  fi

  # --- Gate 20: Prometheus alert coverage (T3) ---
  # Two shipped alerts select Windows VMs with
  #   kubevirt_vmi_info{os=~"windows|win.*"}
  # (BSODRisk_MemoryPressure, BSODRisk_EvictionBlocked). That `os` label is
  # populated from the VMI's vm.kubevirt.io/os annotation, which KubeVirt
  # inherits from spec.template.metadata.annotations. Nothing creates it: VMs
  # built from raw manifests, Terraform, or some MTV paths simply have no `os`
  # label on the metric at all, so the selector excludes them and the alerts
  # never fire for those VMs -- silently, with no error anywhere.
  #
  # That is the worst failure mode this framework has: an operator who deploys
  # the alerts and sees nothing firing cannot distinguish "healthy" from "not
  # being watched". This gate makes the blind spot visible, which is the same
  # philosophy as the UNKNOWN severity, applied to the alerting layer.
  if gate_enabled 20; then
    set_gate 20 "" ""
    info "-- Gate 20: Prometheus alert coverage (annotation-dependent alerts) --"

    # R-14: this fetch was hoisted to CACHED_SCOPE_VM_JSON (see the
    # cluster-scope prologue) so Gate 12 and Gate 20 measure the SAME VM
    # population -- if they disagreed, Gate 20's "N of M Windows VMs are
    # invisible to alerts" figure would be counting a different M than the
    # gate that produced the finding.
    _ac_all_json="$CACHED_SCOPE_VM_JSON"
    _ac_fetch_failed="$CACHED_SCOPE_VM_JSON_ERR"

    if [ "$_ac_fetch_failed" -eq 1 ] || [ -z "$_ac_all_json" ]; then
      unknown "could not list VirtualMachines to assess alert coverage -- cannot determine whether BSODRisk_MemoryPressure / BSODRisk_EvictionBlocked can see this fleet"
    else
      # Prometheus label matchers are fully anchored, so os=~"windows|win.*"
      # is ^(windows|win.*)$. Presence of the annotation is NOT sufficient --
      # a value like "server2022" is present yet still unmatched. Test the
      # regex the alert actually applies.
      _ac_total=$(echo "$_ac_all_json" | jq "[.items[] | $_WIN_VM_JQ_SELECT] | length" 2>/dev/null)
      _AC_BLIND_JQ=".items[] | $_WIN_VM_JQ_SELECT
        | select(((.spec.template.metadata.annotations[\"vm.kubevirt.io/os\"] // \"\")
                  | test(\"^(windows|win.*)\$\")) | not)"
      # The alerts also select a VM whose guest agent reports Windows. Drop those
      # VMs from the list. If the VMIs cannot be read, the VMs stay on it.
      if [ -n "$(echo "$_ac_all_json" | jq -r "[$_AC_BLIND_JQ][0].metadata.name // empty" 2>/dev/null)" ]; then
        _ac_vmis=""
        if [ "$ALL_NAMESPACES" -eq 1 ]; then
          _oc_fetch _ac_vmis "VMIs across all namespaces" -- get vmi -A
        else
          for _scope_ns in "${NAMESPACES[@]}"; do
            _scope_doc=""
            _oc_fetch _scope_doc "VMIs in namespace $_scope_ns (cluster-scope)" -- get vmi -n "$_scope_ns"
            _ac_vmis="$_ac_vmis$_scope_doc"$'\n'
          done
        fi
        _ac_all_json=$(jq --slurpfile vmis <(printf '%s' "$_ac_vmis" | jq -c '.items[]?
            | select((.status.phase // "Running") | IN("Running", "Unknown"))
            | select(.status.guestOSInfo.id == "mswindows") | .metadata | .namespace + "/" + .name' 2>/dev/null) '
          (reduce $vmis[] as $k ({}; .[$k] = true)) as $seen
          | .items |= map(select($seen[.metadata.namespace + "/" + .metadata.name] | not))' <<<"$_ac_all_json")
      fi
      _ac_blind_list=$(echo "$_ac_all_json" | jq -r "$_AC_BLIND_JQ
        | .metadata.namespace + \"/\" + .metadata.name" 2>/dev/null)
      _ac_blind=0
      [ -n "$_ac_blind_list" ] && _ac_blind=$(printf '%s\n' "$_ac_blind_list" | grep -c .)

      if [ "${_ac_total:-0}" -eq 0 ]; then
        ok "no Windows VMs in scope -- alert coverage not applicable"
      elif [ "$_ac_blind" -gt 0 ]; then
        warn "${_ac_blind}/${_ac_total} Windows VM(s) are INVISIBLE to annotation-dependent alerts: no vm.kubevirt.io/os annotation matching 'windows|win.*' on spec.template.metadata, and no guest agent reports Windows, so BSODRisk_MemoryPressure + BSODRisk_EvictionBlocked cannot fire for them. Fix: annotate spec.template.metadata.annotations['vm.kubevirt.io/os']"
        _ac_shown=0
        while IFS= read -r _ac_vm; do
          [ -z "$_ac_vm" ] && continue
          if [ "$_ac_shown" -ge 10 ]; then
            info "    ... and $((_ac_blind - 10)) more"
            break
          fi
          info "    uncovered: $_ac_vm"
          _ac_shown=$((_ac_shown+1))
        done <<< "$_ac_blind_list"

        # F11 (v0.17.0): dry-run only -- prints the exact command an operator
        # would run, never executes it (this framework's established
        # no-autonomous-mutation-on-customer-clusters policy). The suggested
        # value prefers evidence already on the VM itself: the
        # vm.kubevirt.io/os LABEL (a different field from the missing
        # ANNOTATION Gate 20 is warning about -- a VM can carry one without
        # the other) or, failing that, the OS-identifying prefix of its
        # vm.kubevirt.io/template label (OCP template names follow
        # "<os-id>-<workload>-<size>", e.g. "windows2k22-server-medium" ->
        # "windows2k22", which is already a valid alert-matching value).
        # Neither is guaranteed accurate for every VM (e.g. one that only
        # matched Windows-VM detection via its hyperv feature block or its
        # name), so the generic "windows" fallback is explicitly flagged for
        # manual verification rather than presented as equally confident.
        if [ "$SUGGEST_ANNOTATE" -eq 1 ]; then
          note "  -- Gate 20: --suggest-annotate (dry-run; commands are NOT executed) --"
          # N.B. deliberately '|'-joined, NOT @tsv: bash's `read` collapses
          # consecutive tab/space/newline delimiters even under a custom
          # IFS=$'\t' (they remain classified as IFS whitespace regardless),
          # so a VM with an empty vm.kubevirt.io/os label -- the common case,
          # since that field is exactly what's being defaulted here --
          # shifted the template-label field left into the os-label
          # position, misattributing the suggestion's source. '|' is not an
          # IFS-whitespace character, so empty fields between delimiters are
          # preserved. Field values themselves cannot contain '|' (Kubernetes
          # label/name value charset excludes it).
          echo "$_ac_all_json" | jq -r "
            $_AC_BLIND_JQ
            | [
                .metadata.namespace,
                .metadata.name,
                (.metadata.labels[\"vm.kubevirt.io/os\"] // \"\"),
                ((.spec.template.metadata.labels[\"vm.kubevirt.io/template\"]
                   // .metadata.labels[\"vm.kubevirt.io/template\"] // \"\") | split(\"-\")[0])
              ] | join(\"|\")" 2>/dev/null | while IFS='|' read -r _sa_ns _sa_name _sa_os_label _sa_tmpl_prefix; do
            [ -z "$_sa_name" ] && continue
            # N24 (v0.17.0, F11 live-cluster validation on cluster-f5rfz):
            # `oc annotate vm ...` -- what an earlier version of this
            # suggestion printed -- only ever patches the VM's own
            # TOP-LEVEL metadata.annotations. Gate 20's check (and the
            # underlying alert-label problem) is about
            # spec.template.metadata.annotations, a completely different
            # field that becomes the running VMI's labels; `oc annotate`
            # has no syntax for a nested path. Applying the old suggested
            # command against a real coverage gap on cluster-f5rfz left the
            # VM listed as uncovered afterward -- a syntactically valid but
            # functionally no-op suggestion. `oc patch --type=merge` on
            # spec.template.metadata.annotations is required instead; merge
            # semantics add/overwrite only the named key, preserving any
            # other annotations already there (e.g.
            # kubevirt.io/pci-topology-version). Factored into
            # _gate20_suggest_cmd (Issue I) so the per-VM finding below can
            # reach the identical logic.
            _gate20_suggest_cmd "$_sa_ns" "$_sa_name" "$_sa_os_label" "$_sa_tmpl_prefix"
          done
        fi
      else
        ok "the alerts can select all ${_ac_total} Windows VM(s), by annotation or guest agent"
      fi
    fi

    # Node-label exposure gates BSODRisk_AMDNodeRequiresMicrocodeVerification
    # and BSODRisk_HeterogeneousCPUMigration, both of which read
    # kube_node_labels. kube-state-metrics only emits label_* series for
    # allowlisted labels; OCP 4.14+ defaults to nodes=[*], but that default can
    # be overridden in the cluster-monitoring-config ConfigMap.
    # The determinant is the OCP version: 4.14+ ships nodes=[*] as the CMO
    # default, and there is no supported user-facing knob to narrow it. On
    # older releases node labels are NOT exported unless configured, so both
    # alerts are blind out of the box.
    if ! [[ "$OCP_VER" =~ ^[0-9]+\.[0-9]+$ ]]; then
      unknown "OCP version could not be determined -- cannot tell whether kube-state-metrics exports node labels; if it does not, BSODRisk_AMDNodeRequiresMicrocodeVerification and BSODRisk_HeterogeneousCPUMigration never fire. Verify with: kube_node_labels{label_cpu_vendor_node_kubevirt_io_amd=\"true\"}"
    elif ! version_gte "$OCP_VER" 4.14; then
      warn "OCP ${OCP_VER} predates the kube-state-metrics nodes=[*] label default (4.14+) -- kube_node_labels likely carries no label_cpu_vendor_node_kubevirt_io_* series, so BSODRisk_AMDNodeRequiresMicrocodeVerification and BSODRisk_HeterogeneousCPUMigration silently never fire. Upgrade to OCP 4.14 or later"
    else
      ok "OCP ${OCP_VER} exports node labels by default (kube-state-metrics nodes=[*]) -- node-label-dependent alerts can evaluate"
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 20: [SKIP] ($(gate_skip_reason 20)) --"
  fi

  [ $((FINDINGS + WARNINGS + UNKNOWNS)) -gt 0 ] || note "  no problems found"
  info "============ END CLUSTER-SCOPE CHECKS ============"

  # Capture cluster-scope findings for JSON
  JSON_FINDINGS_CLUSTER=("${CURRENT_VM_FINDINGS[@]}")
  CURRENT_VM_FINDINGS=()

  # R-49 follow-up: snapshot the cluster-scope-only severity counts HERE,
  # before the per-VM loop below has a chance to keep incrementing
  # FINDINGS/WARNINGS/UNKNOWNS on top of them. See the declaration comment
  # above for the live-observed symptom this fixes.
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
    # Same --slurpfile-over-argv fix as the main JSON_MODE=doc block below
    # (ARG_MAX guard, 2026-08-05) -- this path has no per-VM findings
    # (`vms: []` always), but cluster-scope findings are still an unbounded
    # list under `oc` control, not this script's, so it gets the same
    # file-based treatment rather than assuming it stays small forever.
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
  # R-08 (v0.19.0 unified review U-04): --fail-on-unknown must be enforced on
  # THIS exit path too. The global enforcement lives at the very bottom of the
  # script, which --cluster-scope-only never reaches -- so the flag parsed
  # cleanly, appeared in --help, and silently did nothing in this mode.
  #
  # That combination is not hypothetical: cnv-mtv-plan-gate.sh runs exactly
  # `$BSOD_CHECK_CMD $STRICT_FLAG --cluster-scope-only --json "$TARGET_NS"`, so an
  # unattended migration gate asking to block on unassessed checks was silently
  # not blocking on the cluster-scope half of its own audit.
  if [ "$(_blocking_unknowns)" -gt 0 ]; then
    [ "$JSON_MODE" = "" ] && say_red "EXIT 1: $(_blocking_unknowns) cluster check(s) could not run, so the cluster was not fully checked."
    exit 1
  fi
  exit 0
fi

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
      # N21 (v0.16.0): this is "we could not look", not "we found a risk" --
      # use unknown() (UNKN), not flag() (FAIL), matching the UNKNOWN severity
      # contract's own stated philosophy.
      unknown "cannot read VM $VM in namespace $current_ns"
      continue
    fi
    # Wrap single VM in items array for consistent handling
    CACHED_VM_LIST_JSON=$(echo "$CACHED_VM_LIST_JSON" | jq '{items: [.]}')
  elif [ "$ALL_VMS" -eq 1 ]; then
    # H3 follow-up (v0.16.0 #1): this namespace-scoped fetch previously used
    # the raw `oc get ... 2>/dev/null || echo '{"items":[]}'` pattern H3
    # eliminated everywhere else -- an RBAC-restricted or unreachable
    # namespace silently reported "0 VMs found" and moved on, indistinguishable
    # from a namespace that genuinely has none. _oc_fetch/_require_evidence
    # (below) make that acquisition failure visible instead of swallowing it.
    # shellcheck disable=SC2086
    _oc_fetch CACHED_VM_LIST_JSON "VMs in namespace $current_ns" -- get vm -n "$current_ns" $local_selector
    vms=$(echo "$CACHED_VM_LIST_JSON" | jq -r '.items[].metadata.name')
  else
    # shellcheck disable=SC2086
    _oc_fetch CACHED_VM_LIST_JSON "VMs in namespace $current_ns" -- get vm -n "$current_ns" $local_selector
    vms=$(echo "$CACHED_VM_LIST_JSON" | jq -r ".items[] | $_WIN_VM_JQ_SELECT | .metadata.name")
  fi

  # Batch-fetch VMIs for this namespace (eliminates per-VM oc get vmi calls).
  # H3 follow-up (v0.16.0 #1): converted to _oc_fetch so CACHED_VMI_LIST_JSON_ERR
  # distinguishes "no VMIs in this namespace" from "the VMI list could not be
  # read" (e.g. RBAC allows `get virtualmachines` but not
  # `get virtualmachineinstances`). Every downstream consumer of
  # CACHED_VMI_INDEX_DIR below must treat a missing entry as ambiguous (could be a
  # stopped VM, or could be evidence we never got to see) whenever
  # CACHED_VMI_LIST_JSON_ERR=1, and use _require_evidence before concluding OK.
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
      # The VM list itself could not be read -- "0 VMs" here means "we could
      # not look", not "there are none". Surface it as UNKNOWN and move on
      # rather than silently treating the namespace as empty (H3 follow-up).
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

  # Pre-index VMs by name for genuinely O(1) lookups (F-03). One jq pass
  # writes one file per VM; each per-VM read below is then a file read rather
  # than a full re-parse of the whole namespace.
  CACHED_VM_INDEX_DIR=$(_index_build "vm" "$CACHED_VM_LIST_JSON")

  CACHED_VMI_INDEX_DIR=$(_index_build "vmi" "$CACHED_VMI_LIST_JSON")

  # M-10: namespaced preferences/instancetypes for this namespace. A VM selects
  # between the namespaced and cluster-scoped object via spec.preference.kind /
  # spec.instancetype.kind; resolution below is kind-aware and must be able to
  # reach both. Requires read on virtualmachinepreferences/-instancetypes (see
  # tekton/rbac.yaml) -- an empty index is indistinguishable from "none exist",
  # which is why a kind-aware miss is reported explicitly rather than ignored.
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

  for v in $vms; do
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
    _guest_class=$(printf '%s' "$spec" | jq -r --argjson vmi "${_vmi_json:-null}" \
      --arg non_win "$_NON_WIN_OS_HINT_RE" "$_GUEST_CLASS_JQ guest_class(\$vmi)")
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

    # Instancetype/preference resolution. A VM that references either one has a
    # sparse spec on every OCP version (seen live on 4.18.62, which an earlier
    # version check wrongly assumed expands it), so the reference alone decides.
    # M-10: `kind` is read alongside `name`. It selects between the namespaced
    # (VirtualMachinePreference) and cluster-scoped (VirtualMachineClusterPreference)
    # object. Previously only `name` was read and the lookup always hit the
    # CLUSTER index -- so a VM using a namespaced preference either failed to
    # resolve, or, if a cluster preference happened to share the name, resolved
    # against the wrong object and the gates reported on a config the VM does
    # not have. KubeVirt defaults an omitted kind to the cluster-scoped form.
    # N13: `kind` is read alongside `name` for instancetype too, mirroring the
    # preference fix above -- an omitted kind defaults to the cluster-scoped
    # VirtualMachineClusterInstancetype form.
    # Unit separator, not tab: `read` treats tabs as whitespace and drops empty
    # fields, which shifts every later value into the wrong variable.
    IFS=$'\x1f' read -r vm_it_name vm_it_kind vm_pref_name vm_pref_kind < <(echo "$spec" | jq -r '
      [(.spec.instancetype.name // ""), (.spec.instancetype.kind // ""),
       (.spec.preference.name // ""), (.spec.preference.kind // "")] | join("\u001f")')
    # shellcheck disable=SC2034  # reserved for summary output
    RESOLVED_FROM_VMI=0
    # Bus of a disk that KubeVirt adds for a volume without one: the preference's, or SATA.
    # Empty when the preference could not be read.
    auto_disk_bus=sata

    if [ -n "$vm_it_name" ] || [ -n "$vm_pref_name" ]; then
      # Prefer the VMI, which holds the fully resolved domain.
      vmi_spec=$(_index_get "$CACHED_VMI_INDEX_DIR" "$v")
      if [ -n "$vmi_spec" ] && [ "$vmi_spec" != "null" ]; then
        # Merge VMI domain into spec for downstream gates
        spec=$(echo "$spec" | jq --argjson vmi "$vmi_spec" '
          .spec.template.spec.domain = ($vmi.spec.domain // .spec.template.spec.domain)')
        # shellcheck disable=SC2034
        RESOLVED_FROM_VMI=1
      else
        # VMI not running; resolve from cached instancetypes/preferences.
        # Preference is resolved FIRST (even though instancetype is applied
        # second) because the preference's `cpu.preferredCPUTopology` (if
        # set) determines HOW the instancetype's `cpu.guest` count is
        # projected into sockets/cores/threads below.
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

        # N13: instancetype resolution. Previously `vm_it_name` was
        # extracted but never resolved, so a stopped VM referencing an
        # instancetype always fell through to the sparse spec's cpu/memory
        # defaults (sockets=1, cores=1, threads=1) regardless of the
        # instancetype's actual cpu.guest -- Gate 14 (socket cap) and the
        # multiqueue-relevant gates silently evaluated the wrong vCPU
        # count.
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
            # Do not fall through silently: the VM is stopped AND its
            # instancetype is unreadable, so nothing downstream reflects
            # the VM's real vCPU/memory topology. Gates that follow will
            # see a sparse spec's cpu/memory defaults.
            set_gate 0
            if [ -n "$VM_FILE" ] && [ "$_def_err" -eq 0 ]; then
              unknown_info "${_it_scope} instancetype '$vm_it_name' does not exist on this cluster -- the VM's CPU count and memory were not checked"
            else
              unknown "VM $v references ${_it_scope} instancetype '$vm_it_name' which could not be read (VM is stopped, so there is no VMI to expand it) -- the gates below evaluate a sparse spec's default vCPU/memory topology and cannot rule out risks the instancetype's real cpu.guest/memory.guest would supply. Grant read on virtualmachineinstancetypes/virtualmachineclusterinstancetypes"
            fi
          fi
          if [ -n "$it_spec" ] && [ "$it_spec" != "null" ] && [ "$it_spec" != "{}" ]; then
            # Apply instancetype-resolved topology to empty fields. KubeVirt
            # projects cpu.guest into sockets/cores/threads per the
            # preference's cpu.preferredCPUTopology -- default "sockets"
            # (cpu.guest vCPUs each become a socket) absent an explicit
            # preference, so this is the field Gate 14's 2-socket Desktop
            # cap actually depends on. memory.guest maps directly to
            # domain.memory.guest.
            spec=$(echo "$spec" | jq --argjson it "$it_spec" --argjson pref "$pref_spec" '
              (($pref.cpu.preferredCPUTopology // "sockets") | ascii_downcase) as $topo |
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
              # wave-d-panic (Gate 27, KCS-7149179): preferredPanicDeviceModel
              # only fills in when the VM spec itself declared NO
              # panicDevices at all -- preference semantics fill gaps, never
              # override. Mirrors parsers/vm_spec.py::_apply_preference_defaults
              # exactly.
              | if (.spec.template.spec.domain.devices.panicDevices // [] | length) == 0 and ($pref.devices.preferredPanicDeviceModel // "") != "" then
                .spec.template.spec.domain.devices.panicDevices = [{model: $pref.devices.preferredPanicDeviceModel}]
              else . end')
        fi
      fi
    fi

    # H3 follow-up (v0.16.0 #1): whether the vCPU/socket topology about to be
    # extracted below is confirmed by a readable source, or is a sparse-spec
    # default that depended on the VMI list and that list could not be read.
    # Only ambiguous when ALL of: this VM
    # references an instancetype/preference (so topology isn't in its own raw
    # spec), the VMI merge above did NOT resolve it (RESOLVED_FROM_VMI=0 --
    # true both for a genuinely stopped VM and for "we couldn't tell"), AND
    # the VMI list fetch itself failed. Gates 10/14 must not report an
    # OK/resolved vCPU count derived from this ambiguous topology.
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
    mapfile -t _F < <(echo "$spec" | jq -r --arg autobus "$auto_disk_bus" '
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
      # R-11: the Python vm_spec.annotations map is {**meta, **tmeta}; the
      # Gate 7 migration-source dimension must see the same set, and
      # MTV/Forklift commonly annotate the top-level VM, not the template.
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
      # [5] WSL/nested-virt annotation hit count
      ($ann | to_entries | map(select((.key+.value)|test("wsl|nested|hyper-?v";"i"))) | length),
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
      # [18] virtio-win driver source attached? (Gate 21 / master remediation
      # plan Phase 4): matches a volume whose containerDisk.image OR own
      # name contains "virtio-win"/"virtiowin" (case-insensitive, hyphen
      # optional) -- image NAME match, not a specific registry host/tag/
      # digest, so this also recognizes customer-mirrored copies. Mirrors
      # insights-rules/parsers/vm_spec.py::_VIRTIO_WIN_SOURCE_RE exactly.
      ([$t.spec.volumes[]? | select(((.containerDisk.image // "") + " " + (.name // "")) | test("virtio.?win";"i"))] | length > 0 | tostring),
      # [19] migration-source annotation count (R-11 / KCS-7132519).
      # Gate 7 previously tested ONLY the nested/WSL hint, collapsing two
      # materially different risk states into one WARN. KCS-7132519 is
      # specifically about VMware-MIGRATED guests running WSL/Hyper-V, so the
      # compound condition is the one the article describes. Key-only token
      # match, mirroring bsod_enlightenment_checks.py::check_wsl_nested_virt.
      ($allann | to_entries | map(select(.key | ascii_downcase
        | (contains("forklift") or contains("vmware") or contains("migration") or contains("mtv")))) | length),
      # [20] Gate 20 per-VM component (Issue I): the RAW spec.template.metadata
      # annotation value, distinct from _F[0] OS hint -- _F[0] falls back to
      # the vm.kubevirt.io/template LABEL when the annotation is absent, but
      # that fallback is exactly what makes _F[0] unsuitable here: KubeVirt
      # VMI (and therefore kubevirt_vmi_info os label that
      # BSODRisk_MemoryPressure/BSODRisk_EvictionBlocked select on) is
      # populated from the ANNOTATION only, never the template label. A VM
      # that resolves _F[0] via the label fallback still has NO annotation and
      # is therefore still alert-blind -- Gate 20 must see that distinction.
      # NOTE: this jq program is embedded in a bash single-quoted string --
      # no apostrophes/single-quotes in these comments, or bash closes the
      # string early (confirmed live: broke every downstream gate).
      ($ann["vm.kubevirt.io/os"] // ""),
      # [21] vm.kubevirt.io/os LABEL (top-level metadata, not the template
      # metadata) -- suggest-annotate first-choice suggestion source,
      # mirrors the cluster-scope block existing suggestion query below.
      (.metadata.labels["vm.kubevirt.io/os"] // ""),
      # [22] vm.kubevirt.io/template label prefix (fallback suggestion
      # source): template-level label first, then the VM own top-level
      # label -- same fallback order as the cluster-scope suggest-annotate
      # query below.
      (($lbl["vm.kubevirt.io/template"] // .metadata.labels["vm.kubevirt.io/template"] // "") | split("-")[0]),
      # [23] virtio-scsi disk count (wave-a-scsi): bus=="scsi" disks, for the
      # ADVISORY virtio-scsi multiqueue path in Gate 10. KCS-7136486 names
      # virtio-blk only -- this is a separate, lower-confidence count, never
      # merged with [7].
      ([$dev.disks[]? | select((.disk.bus // .lun.bus) == "scsi")] | length),
      # [24] tlbflush three-state (wave-c-hyperv-parse / Gate 24,
      # KCS-7147022): "absent" | "enabled" | "disabled". NOTE: this file
      # already states the no-apostrophes/no-single-quotes rule for this jq
      # program above -- obey it here too. Deliberately not using the jq
      # ALTERNATIVE OPERATOR (//) to test .enabled: that operator treats a
      # literal false as falsy too, so a naive fallback-to-true read would
      # silently turn an EXPLICIT {enabled: false} back into enabled.
      # Compare directly against false instead; mirrors
      # parsers/hyperv_features.py split_hyperv_features/hyperv_feature_state.
      ($d.features.hyperv.tlbflush) as $tlb |
      (if $tlb == null then "absent"
       elif ($tlb.enabled == false) then "disabled"
       else "enabled" end),
      # [25] ALL real-disk (not cdrom) devices, name=bus pairs (pipe-
      # separated) -- wave-c-sata / Gate 25 (KCS-7144736). Distinct from [15]
      # (BOOT disk only, used by Gate 1 staging-risk check): the SATA-bus
      # latency finding applies to every attached disk, since a data disk
      # left on SATA (e.g. after an MTV Raw Copy Mode migration) shares the
      # same emulation-latency exposure even when the boot disk is already
      # virtio. cdrom devices are EXCLUDED (select(.cdrom == null)): KubeVirt
      # tooling conventionally attaches the virtio-win driver ISO as a SATA
      # cdrom (see tests/fixtures/gates/good, and Gate 21, which recommends
      # having one attached) -- KCS-7144736 is about ongoing I/O latency on
      # a persistent disk, not a one-time driver-install mount. Mirrors
      # parsers/vm_spec.py VMDisk.device_type exactly.
      # NOTE: this jq program is embedded in a bash single-quoted string --
      # no apostrophes/single-quotes in these comments, or bash closes the
      # string early.
      ([$dev.disks[]? | select(.cdrom == null) | "\(.name)=\(.disk.bus // .lun.bus // "unset")"] | join("|")),
      # [26] panic device model(s) (wave-d-panic / Gate 27, KCS-7149179),
      # pipe-separated -- spec intent (already preference-merged above,
      # mirroring vm_spec.py::_apply_preference_defaults). Empty string
      # means no panicDevices configured at all -- the common, correct
      # default today, since this device is opt-in even once GA.
      ([$dev.panicDevices[]? | .model // ""] | join("|")),
      # [27] virtio-win source containerDisk.image RAW string (wave-d-known-bad
      # / Gate 21 extension, KCS-7118237) -- the first volume matching the
      # SAME virtio-win detection used for [18] above. Mirrors
      # parsers/vm_spec.py _parse_domain virtio_win_source_image exactly:
      # empty when no source is attached, OR when the only match was a bare
      # volume-NAME match with no containerDisk.image at all (nothing to
      # check a digest against in that case).
      ([$t.spec.volumes[]? | select(((.containerDisk.image // "") + " " + (.name // "")) | test("virtio.?win";"i")) | .containerDisk.image // ""] | map(select(. != "")) | first // "")
    ')
    # The running guest agent knows the Windows version; labels can be missing or old.
    # MTV sets none on imported VMs. Same rule in insights-rules/parsers/vm_spec.py.
    # Windows 11 still calls itself "Windows 10 Pro" here; only its build (22000+) is right.
    os=$(jq -r '.status.guestOSInfo // {} | select(.id == "mswindows")
      | ((.kernelRelease // "0" | tonumber? // 0) >= 22000) as $win11
      | first(.prettyName, .name, .version | strings | select(test("windows.*([0-9]|xp)"; "i")))
      | if $win11 then sub("windows 10"; "Windows 11"; "i") else . end
      | gsub("[[:cntrl:]]"; "") | .[:80]' <<<"${_vmi_json:-null}" 2>/dev/null)
    os="${os:-${_F[0]}}"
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
    # Which of the OS label and the OS annotation identify this VM?
    _os_from=$(printf '%s' "$spec" | jq -r '
      def names_windows: any((. // "") | test("win"; "i"); .);
      .metadata.labels as $l | .spec.template.metadata as $t
      | [ (if ([$l["vm.kubevirt.io/os"], $l["vm.kubevirt.io/template"], $t.labels["vm.kubevirt.io/template"]]
             | any(names_windows)) then "label" else empty end),
          (if ($t.annotations["vm.kubevirt.io/os"] | names_windows) then "annotation" else empty end)
        ] | join("+")')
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

    # Slice VMI from cached list (1 fork: existence + guest OS info + node name)
    # Unit separator: an absent guest agent leaves the middle field empty.
    # A VMI also exists while the VM waits for a node; that is not running.
    # Same rule as is_running in insights-rules/parsers/vm_spec.py.
    IFS=$'\x1f' read -r _vmi_found _vmi_guest_os _vmi_node_name _vm_wait < <(
      _index_get "$CACHED_VMI_INDEX_DIR" "$v" | jq -r '
        . as $vmi | ($vmi.status.phase // "Running") as $phase
        | if $vmi == null then ["no", "", "", ""]
          elif $phase | IN("Running", "Unknown") then
            ["yes", ($vmi.status.guestOSInfo.id // ""), ($vmi.status.nodeName // ""), ""]
          elif $phase | IN("Succeeded", "Failed") then ["no", "", "", ""]
          else ["no", "", "",
            (first($vmi.status.conditions[]? | select(.type == "PodScheduled" and .status == "False") | .message // empty)
             // "it is in the \($phase) phase" | sub("\\.? preemption:.*"; "") | gsub("[\n\u001f]"; " "))]
          end | join("\u001f")' 2>/dev/null)
    # No file -> no output -> empty; that is the old "no" branch.
    [ -z "$_vmi_found" ] && _vmi_found="no"
    vmi_exists=""
    # Consumed by scripts/lib/gates/*.sh, which shellcheck lints separately
    # and therefore cannot see the call/read site.
    # shellcheck disable=SC2034
    [ "$_vmi_found" = "yes" ] && vmi_exists="yes"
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

    # Track evidence gaps per VM (guest-side data not collected).
    # L-16: only meaningful when the gates that gather that evidence actually
    # ran. Under --stop-code, gates 15/16 may be filtered out entirely, in which
    # case guest evidence was never sought and reporting a "gap" for every VM is
    # noise, not signal.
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
      # N2: a VM whose only findings are UNKNOWN (evidence missing/uninterpretable)
      # must never be counted as PASS or reported "all checks passed" -- that
      # would be the exact "PASS on absent evidence" the severity contract
      # (v0.15.0 Phase 2) was built to eliminate, recurring one layer downstream.
      NS_UNKNOWN_COUNT["$current_ns"]=$(( ${NS_UNKNOWN_COUNT["$current_ns"]:-0} + 1 ))
    else
      TOTAL_PASS=$((TOTAL_PASS+1))
      NS_PASS_COUNT["$current_ns"]=$(( ${NS_PASS_COUNT["$current_ns"]:-0} + 1 ))
    fi

    # Per-VM verdict line with risk tier
    _vm_tier=$(risk_tier "$local_new_findings" "$local_new_warnings")

    # R-21 (v0.19.0 unified review U-18): EVIDENCE COMPLETENESS as its own axis.
    #
    # UNKNOWN no longer contributes to the tier (see
    # shared/risk-scoring.json's _why_unknown_is_zero), which is what makes the
    # tier discriminate again -- but it also means the tier alone can no longer
    # tell an operator that a VM was barely assessed. The two facts are now two
    # numbers, and the GUARD is that they are always printed together: a tier is
    # never emitted without its evidence percentage beside it.
    #
    # Denominator is the checks this VM actually reached, so it reads as "of
    # what we tried to assess, how much did we manage to".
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

    # Issue K: accumulate into the fleet-wide totals declared above.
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
    if [ "${#CURRENT_VM_FINDINGS[@]}" -gt 0 ] || [ "$JSON_MODE" = "doc" ]; then
      vm_record=$(jq -n \
        --arg namespace "$current_ns" \
        --arg name "$v" \
        --arg os_hint "$os" \
        --argjson findings "$(printf '%s\n' "${CURRENT_VM_FINDINGS[@]:-}" | jq -s '.')" \
        --argjson evidence_completeness "$_vm_evidence" \
        --argjson assessed_count "$_vm_assessed" \
        --argjson unassessed_count "$local_new_unknowns" \
        --argjson check_failed_count "$((CHECKS_FAILED - local_checks_failed_before))" \
        --argjson guest_evidence_missing_count "$((GUEST_EVIDENCE_MISSING - local_guest_missing_before))" \
        --arg tier "$_vm_tier" \
        --argjson fail_count "$local_new_findings" \
        --argjson warn_count "$local_new_warnings" \
        --argjson running "$([ -n "$vmi_exists" ] && echo true || echo false)" --arg waiting_reason "$_vm_wait" \
        '{namespace: $namespace, name: $name, os_hint: $os_hint, running: $running, waiting_reason: $waiting_reason, findings: $findings, evidence_completeness: $evidence_completeness, assessed_count: $assessed_count, unassessed_count: $unassessed_count, check_failed_count: $check_failed_count, guest_evidence_missing_count: $guest_evidence_missing_count, tier: $tier, fail_count: $fail_count, warn_count: $warn_count}')
      JSON_FINDINGS_VMS+=("$vm_record")
    fi

    # Write per-VM output file if --output-dir is set
    if [ -n "$OUTPUT_DIR" ]; then
      mkdir -p "$OUTPUT_DIR/$current_ns" 2>/dev/null || true
      if [ "${#CURRENT_VM_FINDINGS[@]}" -gt 0 ]; then
        printf '%s\n' "${CURRENT_VM_FINDINGS[@]}" | jq -s \
          --arg namespace "$current_ns" \
          --arg name "$v" \
          --arg os_hint "${os:-}" \
          --argjson fail_count "$local_new_findings" \
          --argjson warn_count "$local_new_warnings" \
          '{namespace: $namespace, name: $name, os_hint: $os_hint, fail_count: $fail_count, warn_count: $warn_count, findings: .}' \
          > "$OUTPUT_DIR/$current_ns/${v}.json" 2>/dev/null || true
      fi
    fi

    _IN_VM_LOOP=0
    _POSSIBLE_WINDOWS=0
  done
done

# Clear progress indicator before summary
[ "$JSON_MODE" = "" ] && [ -t 2 ] && printf '\r\033[K' >&2

# Issue K: fleet-wide evidence-completeness aggregate, from the running totals
# accumulated per-VM above. Same shape as each VM's own _vm_evidence: 0 when
# nothing was assessed (no VMs, or every check on every VM was UNKNOWN),
# never a divide-by-zero.
if [ "$FLEET_CHECKS_TOTAL" -gt 0 ]; then
  FLEET_EVIDENCE_PCT=$(( FLEET_ASSESSED_TOTAL * 100 / FLEET_CHECKS_TOTAL ))
else
  FLEET_EVIDENCE_PCT=0
fi

# R-49: build the deferred-per-gate JSON object once here (shared by every
# JSON emission site below) from GATE_DEFERRED_COUNT, e.g. {"6":2,"11":10,
# "13":10}. Computed unconditionally (cheap even when JSON isn't requested)
# so every JSON producer path reads the SAME object instead of each
# reimplementing its own bash-array-to-jq conversion -- the exact class of
# drift this project's own multi-implementation contracts (Windows-VM
# detection, TSC labels) have been bitten by before.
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

  # ARG_MAX guard (found live against cluster-thdjk, 2026-08-05, deploying
  # Issue K's exporter for the first time as a real in-cluster Pod): passing
  # a fleet-sized _vms_json/_cluster_json to jq via --argjson puts the ENTIRE
  # blob on the process's argv, which shares the kernel's single ARG_MAX
  # budget with envp -- and Kubernetes auto-injects a `<SVC>_SERVICE_HOST`/
  # `_PORT` pair for every Service the pod's namespace can see (openshift-cnv
  # carries dozens from the CNV operator alone). At a 68-VM real fleet this
  # combination hit "/usr/bin/jq: Argument list too long", jq exited
  # non-zero, command substitution produced an empty string, and
  # collect_once() correctly treated that as a hard collection failure --
  # this is silent data loss on a live audit run, not a cosmetic bug.
  # --slurpfile reads the same JSON from a FILE instead of argv, which has
  # no such limit; each temp file holds only this run's own findings and is
  # removed immediately after jq reads it.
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

# Opt-in non-zero exit when a check could not be evaluated. Which UNKNOWN results
# count depends on their reason: see _blocking_unknowns.
#
# DEFAULT OFF, deliberately. UNKNOWN is not a failure -- it is "we could not
# look" -- and analyze.py's module docstring documents the same contract for
# the Python layer ("UNKNOWN-severity findings do NOT affect the exit code").
# Changing that globally would break cross-layer parity and every existing
# caller that reads exit 0 as "no confirmed failures".
#
# But an unattended caller, such as the MTV hook, decides on the exit code alone,
# with nobody to read the UNKNOWN count. `--strict` does not help there: it
# promotes WARN to FAIL, not UNKNOWN.
#
# So the strictness lives with the consumer that needs it, not in the contract.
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
