#!/usr/bin/env bash
#
# cnv-mtv-plan-gate.sh
# -----------------------------------------------------------------------------
# Run the Windows-BSOD risk audit across every VM in an MTV
# (Migration Toolkit for Virtualization / forklift) Plan, and print one report:
# the result, a line per VM, every problem with its fix, and the next steps.
#
# Delegates the actual per-VM checks to cnv-win-bsod-audit.sh
# (expected in the same directory) so the gate logic stays in one place.
#
# VM lookups use .spec.vms[].targetName when the Plan renames a VM on
# import, falling back to .name otherwise -- looking up only by the source
# name would leave a renamed VM permanently misreported as PENDING even
# after a successful import. The summary table/CSV show the resolved
# target-namespace name (the actual in-cluster resource and the join key
# consumed by cnv-mtv-fleet-readiness.sh / analyze.py --wave-map), with a
# "source -> target" label only when a rename occurred.
#
# Wave model: MTV Plans have no native "wave" field. This wrapper treats the
# Plan as the wave unit by default, and will instead use a wave label/annotation
# on the Plan if present (override the key with WAVE_KEY).
#
# VMs that are not imported yet are checked from the MTV inventory, with the
# same rules as the MTV hook (cnv-mtv-source-check.sh), and marked "source VM".
# If the inventory cannot be read they stay PENDING.
#
# Usage:
#   ./cnv-mtv-plan-gate.sh <plan-name> [plan-namespace] [--csv file]
#       [--json file] [--strict] [--fail-on-unknown] [--require-guest-evidence]
#       [--verbose]
#
# --verbose adds every check with its full message. It audits each VM a second
# time for that; the result and the exit code come from the first run.
#
# A VM whose audit crashes, times out or returns unusable output is reported as
# ERROR and blocks: a check that did not run is never a pass. VMs known to run
# something other than Windows are NOT_APPLICABLE and never block.
#
# Env overrides (mainly for testing / air-gapped review):
#   MTV_PLAN_JSON   path to a Plan JSON file to use instead of calling oc
#   BSOD_CHECK_CMD  command to run per VM (default: ./cnv-win-bsod-audit.sh)
#   WAVE_KEY        label/annotation key on the Plan holding the wave id
#   MTV_NAMESPACE   namespace MTV runs in (default: openshift-mtv)
#
# Requires: oc (logged in), jq.
# Exit: 0 = no blocking result, 1 = blocked (any FAIL or ERROR, a check
# that could not run with --fail-on-unknown, or missing guest files with
# --require-guest-evidence), 2 = usage error.
# -----------------------------------------------------------------------------
# NOTE: -e is intentionally omitted so individual VM checks can fail
# without aborting the full plan gate. Results are classified per-VM.
set -uo pipefail

usage() {
  cat <<EOF
Usage: $(basename "$0") <plan-name> [plan-namespace] [options]

  --csv <file>       Also write one row per VM to a CSV file
  --json <file>      Also write the results to a JSON file
  --strict           Count warnings that matter for migration as failures
  --fail-on-unknown  Block the plan when a check could not run, for example
                     because a read was denied
  --require-guest-evidence
                     Block the plan when files from inside a guest are missing
  --verbose          Also show every check with its full message (slower)
  -h, --help         Show this help

The plan namespace defaults to openshift-mtv.
EOF
}
usage_error() { echo "ERROR: $1" >&2; usage >&2; exit 2; }

PLAN=""
PLAN_NS=""
CSV_OUT=""
JSON_OUT=""
STRICT_FLAG=""
FAIL_ON_UNKNOWN=0
REQUIRE_GUEST_EVIDENCE=0
VERBOSE=0
ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --csv|--json)
      case "${2:-}" in ""|-*) usage_error "$1 needs a file name" ;; esac
      if [ "$1" = "--csv" ]; then CSV_OUT="$2"; else JSON_OUT="$2"; fi
      shift 2 ;;
    --strict) STRICT_FLAG="--strict"; shift ;;
    --fail-on-unknown) FAIL_ON_UNKNOWN=1; shift ;;
    --require-guest-evidence) REQUIRE_GUEST_EVIDENCE=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --help|-h) usage; exit 0 ;;
    -*) usage_error "unknown option '$1'" ;;
    *)
      if [ -z "$PLAN" ]; then PLAN="$1"
      elif [ -z "$PLAN_NS" ]; then PLAN_NS="$1"
      else usage_error "unexpected argument '$1'"; fi
      shift ;;
  esac
done
[ -n "$PLAN" ] || usage_error "a plan name is required"
PLAN_NS="${PLAN_NS:-openshift-mtv}"
# Also honor BSOD_STRICT env (set by fleet-readiness or operator). N12:
# must check the VALUE, not merely PRESENCE -- `[ -n "${BSOD_STRICT:-}" ]`
# is true for BSOD_STRICT=false too, silently promoting warnings to hard
# failures on a value that explicitly asked to opt OUT of --strict.
if [ "${BSOD_STRICT:-}" = "true" ] && [ -z "$STRICT_FLAG" ]; then
  STRICT_FLAG="--strict"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BSOD_CHECK_CMD="${BSOD_CHECK_CMD:-$SCRIPT_DIR/cnv-win-bsod-audit.sh}"
WAVE_KEY="${WAVE_KEY:-}"

command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 2; }

# Used by the library.
# shellcheck disable=SC2034
JSON_MODE="" USE_COLOR=1
# shellcheck disable=SC2034
if [ -n "${NO_COLOR:-}" ] || ! [ -t 1 ]; then USE_COLOR=0; fi
# shellcheck source=scripts/lib/audit-report.sh
source "$SCRIPT_DIR/lib/audit-report.sh" || { echo "missing $SCRIPT_DIR/lib/audit-report.sh" >&2; exit 2; }

# shellcheck source=scripts/lib/prom-query.sh
source "$SCRIPT_DIR/lib/prom-query.sh" || { echo "missing $SCRIPT_DIR/lib/prom-query.sh" >&2; exit 2; }

# --- fetch the Plan ----------------------------------------------------------
if [ -n "${MTV_PLAN_JSON:-}" ]; then
  plan=$(cat "$MTV_PLAN_JSON") || { echo "cannot read MTV_PLAN_JSON=$MTV_PLAN_JSON" >&2; exit 2; }
else
  command -v oc >/dev/null 2>&1 || { echo "oc is required (or set MTV_PLAN_JSON)" >&2; exit 2; }
  # The second try, with the short name, lets oc print why the Plan cannot be read.
  plan=$(oc get plan.forklift.konveyor.io "$PLAN" -n "$PLAN_NS" -o json 2>/dev/null) \
    || plan=$(oc get plan "$PLAN" -n "$PLAN_NS" -o json) \
    || { echo "could not fetch Plan '$PLAN' in namespace '$PLAN_NS'" >&2; exit 1; }
fi

TARGET_NS=$(echo "$plan" | jq -r '.spec.targetNamespace // "unknown"')
WARM=$(echo "$plan"      | jq -r 'if .spec.warm == true then "warm" else "cold" end')

# Wave: from label/annotation if WAVE_KEY given and present, else the plan name.
WAVE="$PLAN"
if [ -n "$WAVE_KEY" ]; then
  w=$(echo "$plan" | jq -r --arg k "$WAVE_KEY" '
    (.metadata.labels[$k] // .metadata.annotations[$k] // empty)')
  [ -n "$w" ] && WAVE="$w"
fi

echo "=============================================================="
echo " MTV plan check: $PLAN (namespace $PLAN_NS)"
echo " ${WARM^} migration to namespace $TARGET_NS, wave $WAVE"

# --- R-23: warm a cluster-scope cache shared by every per-VM invocation -------
# Each per-VM run below is a FRESH audit process that would otherwise re-fetch
# the worker node list, Windows templates, cluster instancetypes and cluster
# preferences -- identical for every VM in the wave. At 500-1000 VM scale that
# is thousands of redundant apiserver calls on the migration-blocking path.
#
# The cache is per-run and lives in $WORK (already trap-cleaned), so it cannot
# outlive the gate or be reused across waves against a changed cluster.
# Namespace/status-bearing fetches are NOT cached -- see _OC_CACHEABLE in
# cnv-win-bsod-audit.sh for why VMI status must stay live.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; pq_cleanup' EXIT
export BSOD_CLUSTER_CACHE_DIR="$WORK/cache"
mkdir "$BSOD_CLUSTER_CACHE_DIR"
ERR_FILE="$WORK/stderr"
: > "$WORK/vms.ndjson"      # one JSON record per VM, for --json
echo '[]' > "$WORK/cluster.json"

# Feeds the shared report (scripts/lib/audit-report.sh).
# shellcheck disable=SC2034  # used by the library
NAMESPACES=("$TARGET_NS") _IN_VM_LOOP=1 CURRENT_VM_NS="" CURRENT_VM_NAME="" TOTAL_VMS=0
# shellcheck disable=SC2034
declare -a EXEC_VM_NAMES=() EXEC_VM_NS=() EXEC_VM_WAIT=()

# One line per finding: severity, gate, title, why, fix, kcs, stop code.
JQ_FINDINGS='def lines: .findings[]? | select(.severity | IN("FAIL", "WARN", "UNKNOWN"))
  | [.severity, (.gate // 0), (.title // .message // "no detail"), (.why // ""), (.fix // ""), (.kcs // ""), (.stop_code // "")]
  | map(tostring | gsub("[\u001f\n]"; " ")) | join("\u001f");
def short: [.findings[]? | select(.severity | IN("FAIL", "WARN", "UNKNOWN"))
  | {severity, gate: (.gate // 0), title: (.title // .message // "no detail")}];'
add_findings() {   # stdin: lines from JQ_FINDINGS; the VM is in CURRENT_VM_*
  local sev gate kcs stop
  # shellcheck disable=SC2034  # FT_* are read by report_add
  while IFS=$'\x1f' read -r sev gate FT_TITLE FT_WHY FT_FIX kcs stop; do
    [ -n "$sev" ] && report_add "$sev" "$gate" "$kcs" "$stop"
  done
}
progress() { if [ -t 2 ]; then printf '\r\033[K%s' "$1" >&2; fi; }

# --- source VMs, from the MTV inventory ----------------------------------------
SOURCE_PATH="" SOURCE_TYPE="" SOURCE_ERROR="" SOURCE_ARGS=()
REMOTE_TARGET=0   # 1: the VMs go to another cluster than the one oc is logged in to

# Look up the Plan's providers and connect to the inventory, once.
connect_inventory() {
  local src dst url
  src=$(jq -r '.spec.provider.source | "\(.name) \(.namespace)"' <<<"$plan")
  dst=$(jq -r '.spec.provider.destination | "\(.name) \(.namespace)"' <<<"$plan")
  url=$(oc get provider.forklift.konveyor.io "${dst% *}" -n "${dst#* }" -o jsonpath='{.spec.url}' 2>/dev/null) \
    || { SOURCE_ERROR="cannot read the target provider ${dst% *}"; return; }
  # MTV's own cluster has a provider without a URL. Someone can also add it with its URL.
  if [ -n "$url" ] && [ "${url%/}" != "$(oc whoami --show-server 2>/dev/null)" ]; then
    REMOTE_TARGET=1; SOURCE_ARGS+=(--remote-target)
  fi
  SOURCE_PATH=$(oc get provider.forklift.konveyor.io "${src% *}" -n "${src#* }" \
    -o jsonpath='providers/{.spec.type}/{.metadata.uid}/vms' 2>/dev/null) \
    || { SOURCE_ERROR="cannot read the source provider ${src% *}"; return; }
  SOURCE_TYPE=$(cut -d/ -f2 <<<"$SOURCE_PATH")
  [ -n "$STRICT_FLAG" ] && SOURCE_ARGS+=(--strict)
  pq_connect "forklift-inventory.${MTV_NAMESPACE:-openshift-mtv}.svc:8443" "${MTV_NAMESPACE:-openshift-mtv}" forklift-inventory \
    || SOURCE_ERROR="$PQ_UNAVAILABLE_REASON"
}

# check_source_vm <id> <name> <namespace> <target name> -- print the source
# check's result in the form of an audit report, or return 1 with the reason in
# SOURCE_ERROR or $ERR_FILE.
check_source_vm() {
  local id="$1" vm_file="$WORK/source-vm.json" result
  : > "$ERR_FILE"
  [ -n "$SOURCE_ERROR" ] && { echo "$SOURCE_ERROR" > "$ERR_FILE"; return 1; }
  if [ -z "$id" ]; then
    id=$(pq_get "$SOURCE_PATH" --data-urlencode "name=$2" \
      | jq -r --arg n "$2" --arg ns "$3" '[.[] | select(.name == $n and ($ns == "" or .namespace == $ns)) | .id // .uid] | if length == 1 then .[0] else empty end' 2>/dev/null)
  fi
  [ -n "$id" ] && pq_get "$SOURCE_PATH/$id" > "$vm_file"
  if [ -z "$id" ] || ! jq -e '.name' "$vm_file" >/dev/null 2>&1; then
    echo "the MTV inventory did not return this VM" > "$ERR_FILE"; return 1
  fi
  printf '%s' "$plan" > "$WORK/plan.json"
  result=$("$SCRIPT_DIR/cnv-mtv-source-check.sh" --json --workload "$vm_file" --plan "$WORK/plan.json" "${SOURCE_ARGS[@]}")
  if ! jq -e '.status != "ERROR"' <<<"$result" >/dev/null 2>&1; then
    jq -r '.detail // empty' <<<"$result" > "$ERR_FILE" 2>/dev/null; return 1
  fi
  jq -r '.unavailable[]?' <<<"$result" >> "$WORK/unavailable"
  jq --arg vm "$4" '{summary: {},
    vms: (if .status == "NOT_APPLICABLE" then [] else [. + {name: $vm, assessed_count: 1,
      check_failed_count: .check_failed, guest_evidence_missing_count: .guest_evidence_missing}] end),
    not_applicable_vms: (if .status == "NOT_APPLICABLE" then [{name: $vm, os_hint: .guest_os}] else [] end)}' <<<"$result"
}

if [ -z "${MTV_PLAN_JSON:-}" ]; then
  connect_inventory
  if [ "$SOURCE_TYPE" = "openshift" ] && jq -e 'any(.spec.vms[]?; (.hooks // []) | length > 0)' <<<"$plan" >/dev/null; then
    _wrap " " "Note: MTV 2.8 and 2.9 cannot migrate VMs from OpenShift when the plan has hooks. Use MTV 2.10 or later, or remove the hooks."
  fi
fi

# plan_preferences -- print the cluster preferences the VMs of this plan use or
# can get from MTV, one per line. Returns 1 if that cannot be told for every VM.
plan_preferences() {
  local mtv_ns="${MTV_NAMESPACE:-openshift-mtv}" vms rows target name ns id obj
  local pref='.spec.preference // {} | select((.kind // "" | ascii_downcase | startswith("virtualmachinepreference")) | not) | .name // empty'
  printf '%s' "$plan" > "$WORK/plan.json"
  vms=$(oc get vm -n "$TARGET_NS" -o json 2>/dev/null) || return 1
  jq -r --slurpfile plan "$WORK/plan.json" "[\$plan[0].spec.vms[]? | .targetName // .name] as \$names
    | .items[] | select(.metadata.name | IN(\$names[])) | $pref" <<<"$vms" || return 1
  # The VMs that are not imported yet.
  rows=$(jq -r --slurpfile plan "$WORK/plan.json" '[.items[].metadata.name] as $have | $plan[0].spec.vms[]?
    | select((.targetName // .name // "") | IN($have[]) | not)
    | [(.targetName // .name // ""), .name // "", .namespace // "", .id // ""] | join("\u001f")' <<<"$vms") || return 1
  [ -n "$rows" ] || return 0
  [ -z "$SOURCE_ERROR" ] || return 1
  if [ "$SOURCE_TYPE" = "openshift" ]; then
    while IFS=$'\x1f' read -r target name ns id; do   # the VM keeps its preference
      if [ -n "$id" ]; then obj=$(pq_get "$SOURCE_PATH/$id")
      else obj=$(pq_get "$SOURCE_PATH" --data-urlencode "name=$name" | jq -c --arg n "$name" --arg ns "$ns" \
        '[.[] | select(.name == $n and ($ns == "" or .namespace == $ns))] | if length == 1 then .[0] else empty end' 2>/dev/null); fi
      jq -e '(.object // .).spec | type == "object"' >/dev/null 2>&1 <<<"$obj" || return 1
      jq -r "(.object // .) | $pref" <<<"$obj"
    done <<<"$rows"
  else   # MTV picks one from its list for this source type
    obj=$(oc get configmap "forklift-$SOURCE_TYPE-osmap" -n "$mtv_ns" -o json 2>/dev/null) || return 1
    jq -er '.data | select(length > 0) | .[]' <<<"$obj" || return 1
  fi
}

# --- cluster settings: checked once for the whole plan ------------------------
CLUSTER_FAIL=0
CLUSTER_WARN=0
CLUSTER_UNKNOWN=0
CLUSTER_CHECK_FAILED=0
CLUSTER_ERROR=0
CLUSTER_ERROR_TEXT=""
if [ "$REMOTE_TARGET" -eq 1 ]; then
  # The settings of this cluster say nothing about the VMs. Rerunning does not change that, so it never blocks.
  CLUSTER_UNKNOWN=1
  cluster_out=$(jq -n '{findings: [{severity: "UNKNOWN", gate: 0, title: "Settings of the target cluster were not checked",
    why: "The VMs go to another cluster than the one you are logged in to. Checks that depend on the release (Gates 14, 15 and 27) use the release of this cluster.",
    fix: "Log in to the target cluster and run cnv-win-bsod-audit.sh --cluster-scope-only -A. After the migration, check the VMs there with cnv-win-bsod-audit.sh."}]}')
  CURRENT_VM_NS="__cluster__"
  add_findings < <(jq -r "$JQ_FINDINGS lines" <<<"$cluster_out")
  jq -c "$JQ_FINDINGS short" <<<"$cluster_out" > "$WORK/cluster.json"
elif [ -z "${MTV_PLAN_JSON:-}" ]; then
  progress "Checking cluster settings..."
  cluster_out=$("$BSOD_CHECK_CMD" $STRICT_FLAG --cluster-scope-only --json "$TARGET_NS" 2>"$ERR_FILE")
  cluster_rc=$?
  row=$(printf '%s' "$cluster_out" | jq -r 'select((.summary | type) == "object") | .cluster_scope | select(type == "object") | [.fail_count, .warn_count, .unknown_count, (.check_failed_count // .unknown_count)] | map(tonumber) | map(tostring) | join(" ")' 2>/dev/null)
  if [ "$cluster_rc" -gt 1 ] || [ -z "$row" ]; then
    CLUSTER_ERROR=1
    CLUSTER_ERROR_TEXT="exit $cluster_rc"
    [ -s "$ERR_FILE" ] && CLUSTER_ERROR_TEXT="$CLUSTER_ERROR_TEXT: $(tail -1 "$ERR_FILE")"
    progress ""
    echo "ERROR: the audit of the cluster settings did not finish ($CLUSTER_ERROR_TEXT)" >&2
  else
    read -r CLUSTER_FAIL CLUSTER_WARN CLUSTER_UNKNOWN CLUSTER_CHECK_FAILED <<<"$row"
    [ "$cluster_rc" -ne 0 ] && [ "$CLUSTER_FAIL" -eq 0 ] && CLUSTER_FAIL=1
    # Gate 19 checks every preference on the cluster. One that no VM of this plan
    # can use must not block the plan.
    bad_prefs=$(jq -c '.cluster_scope.preferences_without_hyperv // []' <<<"$cluster_out")
    if [ "$CLUSTER_FAIL" -gt 0 ] && [ "$bad_prefs" != "[]" ] && used_prefs=$(plan_preferences) \
       && jq -en --argjson bad "$bad_prefs" --arg used "$used_prefs" '$bad - ($used | split("\n")) == $bad' >/dev/null; then
      cluster_out=$(jq --argjson bad "$bad_prefs" '
        def unused: .gate == 19 and .severity == "FAIL";
        .cluster_scope.findings |= map(if unused then .severity = "WARN"
          | .why = "No VM in this plan uses them, so they do not block it. " + (.why // "") else . end)' <<<"$cluster_out")
      n=$(jq '[.cluster_scope.findings[] | select(.severity == "FAIL")] | length' <<<"$cluster_out")
      CLUSTER_WARN=$((CLUSTER_WARN + CLUSTER_FAIL - n)); CLUSTER_FAIL="$n"
    fi
    CURRENT_VM_NS="__cluster__"
    add_findings < <(printf '%s' "$cluster_out" | jq -r "$JQ_FINDINGS .cluster_scope | lines")
    printf '%s' "$cluster_out" | jq -c "$JQ_FINDINGS .cluster_scope | short" > "$WORK/cluster.json"
    line=$(printf '%s' "$cluster_out" | jq -r '. as $c | select((.ocp_version // "") != "")
      | " OCP \(.ocp_version)" + (if (.stream // "") != "" then " (\(.stream))" else "" end)
      + (if (.stream_ocp_version // "") | . != "" and . != $c.ocp_version then ", not known to this tool yet: driver limits of \(.stream_ocp_version)" else "" end)
      + (if (.newest_virtio_win // "") != "" then ", virtio-win in the cluster image: \(.newest_virtio_win)" else "" end)')
    progress ""
    [ -n "$line" ] && echo "$line"
  fi
fi
echo "=============================================================="

# --- iterate plan VMs --------------------------------------------------------
# VM_NAMES holds the *source* name (as MTV/Forklift discovered it on the
# source provider) for display; VM_TARGET_NAMES holds the name the VM will
# actually be created as in TARGET_NS -- .spec.vms[].targetName when the plan
# renames the VM on import, falling back to .name when it doesn't. Looking up
# `oc get vm "$name"` using only the source name (as this script previously
# did) leaves a renamed VM stuck reporting PENDING/"not yet imported" forever
# after a successful import, since the resource only exists under targetName.
mapfile -t VM_NAMES        < <(echo "$plan" | jq -r '.spec.vms[]? | (.name // "")')
mapfile -t VM_TARGET_NAMES < <(echo "$plan" | jq -r '.spec.vms[]? | (.targetName // .name // "")')
mapfile -t VM_IDS          < <(echo "$plan" | jq -r '.spec.vms[]? | (.id   // "")')
mapfile -t VM_SOURCE_NS    < <(echo "$plan" | jq -r '.spec.vms[]? | (.namespace // "")')

if [ "${#VM_NAMES[@]}" -eq 0 ]; then
  echo "Plan lists no VMs (.spec.vms is empty)."; exit 1
fi

# results arrays. R_VM always holds the canonical *target*-namespace
# resource name (never the cosmetic "source -> target" label) since it is
# both what cnv-win-bsod-audit.sh/oc actually looked up and the join key
# consumed downstream (--csv output -> cnv-mtv-fleet-readiness.sh's combined
# CSV -> analyze.py --wave-map, which matches on the VM's real in-cluster
# name). R_SOURCE_VM tracks the original source-provider name separately,
# used only to build the "source -> target" label at print time when a
# rename actually happened.
declare -a R_VM R_SOURCE_VM R_STATUS R_DETAIL R_FAILS R_WARNS R_UNKNOWNS R_GATES
UNKNOWN_CHECKS=0
STOPPED_VMS=""    # not running, and not waiting for a node either
NO_AGENT_VMS=""
COLLECT_VMS=()    # guest files are missing and can be collected now
FAIL_TOTAL=0; WARN_TOTAL=0; PEND_TOTAL=0; PASS_TOTAL=0; UNKNOWN_TOTAL=0
ERROR_TOTAL=0; NA_TOTAL=0
PARTIAL_TOTAL=0        # VMs with at least one unassessed check, whatever their status
CHECK_FAILED_TOTAL=0   # ... because a check could not run
GUEST_MISSING_TOTAL=0  # ... because guest files were not collected
SOURCE_TOTAL=0         # VMs checked before their import

# add_result <target name> <source name> <status> <detail> [fails] [warns] [unknowns] [gates]
# The JSON findings of the VM, if any, are in $findings. $on_source is 1 for a VM
# that was checked before its import.
findings="[]"
on_source=0
declare -a R_ON_SOURCE=()
add_result() {
  R_VM+=("$1"); R_SOURCE_VM+=("$2"); R_STATUS+=("$3"); R_DETAIL+=("$4")
  R_FAILS+=("${5:--}"); R_WARNS+=("${6:--}"); R_UNKNOWNS+=("${7:--}"); R_GATES+=("${8:--}")
  R_ON_SOURCE+=("$on_source")
  jq -c --arg vm "$1" --arg src "$2" --arg status "$3" --arg detail "$4" --argjson on_source "$on_source" \
    '{vm: $vm, source_name: (if $src != "" and $src != $vm then $src else null end), status: $status, detail: $detail, source_vm: ($on_source == 1), findings: .}' \
    <<<"$findings" >> "$WORK/vms.ndjson"
  findings="[]"
}

for i in "${!VM_NAMES[@]}"; do
  name="${VM_NAMES[$i]}"
  target_name="${VM_TARGET_NAMES[$i]:-$name}"
  id="${VM_IDS[$i]}"
  on_source=0
  progress "Checking VM $((i + 1)) of ${#VM_NAMES[@]}: ${target_name:-$id}"

  if [ -z "$target_name" ]; then
    add_result "(id:${id:-?})" "" "UNRESOLVED" "plan VM has only an id; supply target name to check"
    PEND_TOTAL=$((PEND_TOTAL+1)); continue
  fi

  # Does the target VirtualMachine exist yet? Always look up by targetName
  # (falls back to name when the plan doesn't rename) -- looking up by the
  # source name alone would never find a renamed VM even after a successful
  # import, permanently misreporting it as PENDING.
  # Only a successful "not there" is PENDING. A failed lookup (expired login,
  # missing permission, API outage) says nothing about the VM.
  if [ -z "${MTV_PLAN_JSON:-}" ]; then
    # On another cluster it cannot be looked up. A VM with this name here is a different one.
    if [ "$REMOTE_TARGET" -eq 1 ]; then found=""
    elif ! found=$(oc get vm "$target_name" -n "$TARGET_NS" --ignore-not-found -o name 2>"$ERR_FILE"); then
      add_result "$target_name" "$name" "ERROR" "could not look up the VM: $(head -1 "$ERR_FILE")"
      ERROR_TOTAL=$((ERROR_TOTAL+1)); continue
    fi
    if [ -z "$found" ]; then
      if ! out=$(check_source_vm "$id" "$name" "${VM_SOURCE_NS[$i]}" "$target_name"); then
        why=$(head -1 "$ERR_FILE")
        add_result "$target_name" "$name" "PENDING" "not imported yet, and the source VM could not be checked: ${why:-no result}"
        PEND_TOTAL=$((PEND_TOTAL+1)); CHECK_FAILED_TOTAL=$((CHECK_FAILED_TOTAL+1)); continue
      fi
      on_source=1
      rc=$(jq 'if any(.vms[]; .fail_count > 0) then 1 else 0 end' <<<"$out")
    fi
  fi

  # --per-vm-only: cluster settings were already checked once above.
  if [ "$on_source" -eq 0 ]; then
    out=$("$BSOD_CHECK_CMD" $STRICT_FLAG --json --per-vm-only "$TARGET_NS" "$target_name" 2>"$ERR_FILE")
    rc=$?
  fi
  # One line: status, counts, state, gates, detail. No line at all unless the
  # report is complete and covers this VM, which is then an ERROR.
  row=$(printf '%s' "$out" | jq -r --arg vm "$target_name" --argjson rc "$rc" '
    def top($sev): first(.findings[]? | select(.severity == $sev) | .message) // "no detail";
    def gates($sev): [.findings[]? | select(.severity | IN($sev[])) | .gate // 0] | unique | map(select(. != 0));
    def row($status; $detail): [$status, .fail_count, .warn_count, .unassessed_count,
      (if .running == false then (if (.waiting_reason // "") != "" then "waiting" else "stopped" end) else "running" end),
      (.waiting_reason // ""), (gates(["FAIL", "WARN"]) | map(tostring) | join(", ")),
      (if gates(["FAIL", "WARN", "UNKNOWN"]) | index(13) then "no" else "yes" end),
      (if gates(["UNKNOWN"]) | any(. == 15 or . == 16) then "missing" else "" end),
      (.check_failed_count // .unassessed_count), (.guest_evidence_missing_count // 0), $detail];
    select($rc <= 1 and (.summary | type) == "object")
    | ([(.not_applicable_vms // [])[] | select(.name == $vm)][0]) as $na
    | ([.vms[]? | select(.name == $vm)][0]) as $r
    | if $na then ["NOT_APPLICABLE", 0, 0, 0, "", "", "", "", "", 0, 0, "guest is not Windows (\($na.os_hint))"]
      elif $r == null then empty
      else $r
      | if .fail_count > 0 then row("FAIL"; top("FAIL"))
        elif $rc != 0 then empty
        elif .warn_count > 0 then row("WARN"; top("WARN"))
        elif .unassessed_count > 0 then row("UNASSESSED"; top("UNKNOWN"))
        elif .assessed_count > 0 then row("PASS"; "all gates clear")
        else empty end
      end
    | map(tostring | gsub("[\u001f\n]"; " ")) | join("\u001f")' 2>/dev/null)
  IFS=$'\x1f' read -r status fails warns unassessed state wait gates agent files check_failed guest_missing detail <<<"$row"
  [ "$on_source" -eq 1 ] && { state="source"; detail="source VM: $detail"; }

  case "$status" in
    FAIL)           FAIL_TOTAL=$((FAIL_TOTAL+1)) ;;
    WARN)           WARN_TOTAL=$((WARN_TOTAL+1)) ;;
    UNASSESSED)     UNKNOWN_TOTAL=$((UNKNOWN_TOTAL+1)) ;;
    PASS)           PASS_TOTAL=$((PASS_TOTAL+1)) ;;
    NOT_APPLICABLE)
      NA_TOTAL=$((NA_TOTAL+1))
      add_result "$target_name" "$name" "$status" "$detail"; continue ;;
    *)
      detail="audit did not produce a complete result (exit $rc)"
      [ -s "$ERR_FILE" ] && detail="$detail: $(tail -1 "$ERR_FILE")"
      ERROR_TOTAL=$((ERROR_TOTAL+1))
      add_result "$target_name" "$name" "ERROR" "$detail"; continue ;;
  esac
  TOTAL_VMS=$((TOTAL_VMS+1))
  UNKNOWN_CHECKS=$((UNKNOWN_CHECKS + unassessed))
  [ "$unassessed" -gt 0 ] && PARTIAL_TOTAL=$((PARTIAL_TOTAL+1))
  [ "$check_failed" -gt 0 ] && CHECK_FAILED_TOTAL=$((CHECK_FAILED_TOTAL+1))
  [ "$guest_missing" -gt 0 ] && GUEST_MISSING_TOTAL=$((GUEST_MISSING_TOTAL+1))
  [ "$on_source" -eq 1 ] && SOURCE_TOTAL=$((SOURCE_TOTAL+1))
  # shellcheck disable=SC2034  # used by the library
  CURRENT_VM_NS="$TARGET_NS" CURRENT_VM_NAME="$target_name$([ "$on_source" -eq 1 ] && echo " (source VM)")"
  add_findings < <(printf '%s' "$out" | jq -r --arg vm "$target_name" "$JQ_FINDINGS .vms[] | select(.name == \$vm) | lines")
  findings=$(printf '%s' "$out" | jq -c --arg vm "$target_name" "$JQ_FINDINGS first(.vms[] | select(.name == \$vm)) | short")
  # The steps for running VMs, and --verbose, need the imported VM.
  [ "$on_source" -eq 0 ] && { EXEC_VM_NAMES+=("$target_name"); EXEC_VM_NS+=("$TARGET_NS"); EXEC_VM_WAIT+=("$wait"); }
  if [ "$state" = "stopped" ]; then
    STOPPED_VMS="$STOPPED_VMS$target_name"$'\n'
  elif [ "$state" = "running" ] && [ "$agent" = "no" ]; then
    NO_AGENT_VMS="$NO_AGENT_VMS$target_name"$'\n'
  elif [ "$state" = "running" ] && [ "$files" = "missing" ]; then
    COLLECT_VMS+=("$target_name")
  fi
  add_result "$target_name" "$name" "$status" "$detail" "$fails" "$warns" "$unassessed" "${gates:--}"
done
progress ""

# --- overall verdict (used by both the JSON report and the exit code) --------
BLOCK_UNKNOWN=0
BLOCK_GUEST=0
[ "$FAIL_ON_UNKNOWN" -eq 1 ] && [ $((CHECK_FAILED_TOTAL + CLUSTER_CHECK_FAILED)) -gt 0 ] && BLOCK_UNKNOWN=1
[ "$REQUIRE_GUEST_EVIDENCE" -eq 1 ] && [ "$GUEST_MISSING_TOTAL" -gt 0 ] && BLOCK_GUEST=1
if [ $((FAIL_TOTAL + CLUSTER_FAIL + ERROR_TOTAL + CLUSTER_ERROR + BLOCK_UNKNOWN + BLOCK_GUEST)) -gt 0 ]; then
  verdict="FAIL"
elif [ $((WARN_TOTAL + PEND_TOTAL + UNKNOWN_TOTAL + PARTIAL_TOTAL + CLUSTER_WARN + CLUSTER_UNKNOWN)) -gt 0 ]; then
  # UNASSESSED maps to WARN, never PASS -- an unevaluated VM is not a cleared VM.
  verdict="WARN"
else
  verdict="PASS"
fi

# --- the report ----------------------------------------------------------------
# _other_vms <status> <color> <heading> <fix>: VMs without audit results.
_other_vms() {
  local i d fix="$4"
  local -A names=()
  for i in "${!R_VM[@]}"; do
    [ "${R_STATUS[$i]}" = "$1" ] && names[${R_DETAIL[$i]}]="${names[${R_DETAIL[$i]}]:-}${R_VM[$i]}"$'\n'
  done
  [ "${#names[@]}" -gt 0 ] || return
  echo; _say "$2" " $3"
  for d in "${!names[@]}"; do
    echo
    _wrap "     VMs:    " "$(_names "${names[$d]}")"
    _wrap "     Why:    " "$d"
    [ -n "$fix" ] && _wrap "     Fix:    " "$fix"
  done
}

_plan_table() {
  local i vm w=2
  local -a labels=()
  # Names are never cut: the column grows.
  for i in "${!R_VM[@]}"; do
    vm="${R_VM[$i]}"
    # Only show "source -> target" when the plan actually renamed the VM.
    [ -n "${R_SOURCE_VM[$i]}" ] && [ "${R_SOURCE_VM[$i]}" != "$vm" ] && vm="${R_SOURCE_VM[$i]} -> $vm"
    [ "${R_ON_SOURCE[$i]}" = "1" ] && vm="$vm (source VM)"
    labels[i]="$vm"
    [ "${#vm}" -gt "$w" ] && w=${#vm}
  done
  echo
  printf " %-${w}s  %-14s  %-4s  %-4s  %-11s  %s\n" "VM" "STATUS" "FAIL" "WARN" "NOT CHECKED" "GATES TO REVIEW"
  for i in "${!R_VM[@]}"; do
    printf " %-${w}s  %-14s  %-4s  %-4s  %-11s  %s\n" "${labels[$i]}" "${R_STATUS[$i]}" \
      "${R_FAILS[$i]}" "${R_WARNS[$i]}" "${R_UNKNOWNS[$i]}" "${R_GATES[$i]}"
  done
}

_plan_next_steps() {
  local n=0 dir out
  echo; echo " NEXT STEPS"
  [ $((FAIL_TOTAL + CLUSTER_FAIL)) -gt 0 ] && { n=$((n+1)); echo "   $n. Fix the problems under ACTION REQUIRED."; }
  [ $((ERROR_TOTAL + CLUSTER_ERROR)) -gt 0 ] && { n=$((n+1)); echo "   $n. Find out why the audit did not finish. Until then, the plan is blocked."; }
  [ $((WARN_TOTAL + CLUSTER_WARN)) -gt 0 ] && { n=$((n+1)); echo "   $n. Go through the problems under REVIEW."; }
  if [ -n "$STOPPED_VMS" ]; then
    n=$((n+1)); _wrap "   $n. " "Start these VMs if you want them fully checked: $(_names "$STOPPED_VMS"). Some checks, and collecting guest files, need a running VM."
  fi
  if [ -n "$NO_AGENT_VMS" ]; then
    n=$((n+1)); _wrap "   $n. " "Get the guest agent running on: $(_names "$NO_AGENT_VMS"). Guest files cannot be collected without it."
  fi
  if [ "${#COLLECT_VMS[@]}" -gt 0 ]; then
    n=$((n+1))
    dir=$(dirname "$0"); [ -f "$dir/cnv-qga-fleet-collect.sh" ] || dir="./scripts"
    printf -v dir '%q' "$dir/cnv-qga-fleet-collect.sh"
    printf -v out '%q' "${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
    if [ "${#COLLECT_VMS[@]}" -le 10 ]; then
      echo "   $n. Collect files from the VMs in this plan (driver version, leftover devices):"
      echo "      for vm in ${COLLECT_VMS[*]}; do $dir --namespace $TARGET_NS --vm \"\$vm\" --output $out; done"
    else
      echo "   $n. Collect files from every Windows VM in the target namespace (driver version, leftover devices):"
      echo "      $dir --namespace $TARGET_NS --all-windows --output $out"
    fi
  fi
  n=$((n+1)); echo "   $n. Run this check again:"
  printf '      %q' "$0"; printf ' %q' "${ORIG_ARGS[@]}"; echo
}

case "$verdict" in FAIL) result="BLOCKED" ;; WARN) result="REVIEW" ;; *) result="CLEAR" ;; esac
_result_line "$result" "$(_vms "$TOTAL_VMS") checked: $(_need "$FAIL_TOTAL" fixes), $(_need $((WARN_TOTAL + UNKNOWN_TOTAL)) review)"
if [ -n "${MTV_PLAN_JSON:-}" ]; then
  echo "         Cluster settings were not checked, because the plan was read from a file"
elif [ "$REMOTE_TARGET" -eq 1 ]; then
  echo "         The plan goes to another cluster. Its settings were not checked"
elif [ "$CLUSTER_ERROR" -eq 1 ]; then
  echo "         The audit of the cluster settings did not finish ($CLUSTER_ERROR_TEXT)"
elif [ $((CLUSTER_FAIL + CLUSTER_WARN)) -gt 0 ]; then
  echo "         Cluster settings: $CLUSTER_FAIL to fix, $CLUSTER_WARN to review"
fi
[ $((UNKNOWN_CHECKS + CLUSTER_UNKNOWN)) -gt 0 ] && \
  echo "         $((UNKNOWN_CHECKS + CLUSTER_UNKNOWN)) check(s) could not be completed (not the same as passed)"
[ "$BLOCK_UNKNOWN" -eq 1 ] && echo "         This blocks the plan, because --fail-on-unknown is on"
[ "$BLOCK_GUEST" -eq 1 ] && \
  echo "         Guest files are missing for $(_vms "$GUEST_MISSING_TOTAL"). This blocks the plan, because --require-guest-evidence is on"
if [ "$SOURCE_TOTAL" -gt 0 ]; then
  [ "$REMOTE_TARGET" -eq 1 ] && why="" || why=" not imported yet:"
  echo "         $(_vms "$SOURCE_TOTAL")$why checked with the settings of the source VM"
fi
[ -s "$WORK/unavailable" ] && \
  _wrap "         " "Not checked, because this MTV version does not provide it: $(sort -u "$WORK/unavailable" | paste -sd, - | sed 's/,/, /g')"
[ "$ERROR_TOTAL" -gt 0 ] && echo "         $(_vms "$ERROR_TOTAL") could not be audited"
[ "$PEND_TOTAL" -gt 0 ] && echo "         $(_vms "$PEND_TOTAL") not imported yet, or without a name in the plan"
[ "$NA_TOTAL" -gt 0 ] && echo "         $(_vms "$NA_TOTAL") not running Windows"

_plan_table
_other_vms ERROR 31 "AUDIT DID NOT FINISH -- nothing is known about these VMs" "Fix the cause, then run this check again."
_other_vms PENDING 33 "NOT IMPORTED YET" "Fix the cause, then run this check again. Or run it after the import. Before the import you can also run collect-windows-guest-info.ps1 inside the source VM."
_other_vms UNRESOLVED 33 "NO NAME IN THE PLAN" "Add the name of the VM to the plan, then run this check again."
_waiting_vms
print_problems
_other_vms NOT_APPLICABLE 36 "NOT WINDOWS -- these checks do not apply" ""
[ "$verdict" = "PASS" ] || _plan_next_steps

echo
case "$verdict" in
  FAIL) echo " Exit code 1: this plan is blocked. Do not migrate it yet." ;;
  WARN) echo " Exit code 0: nothing blocks this plan. Go through every problem above before migrating." ;;
  *)    echo " Exit code 0: every check passed." ;;
esac
[ -n "$STRICT_FLAG" ] && echo " --strict is on: warnings that matter for migration count as failures."
[ "$VERBOSE" -eq 0 ] && echo " To see every check with its full message, add --verbose."

# --- optional CSV ------------------------------------------------------------
if [ -n "$CSV_OUT" ]; then
  {
    echo "vm,wave,target_namespace,migration_type,status,detail"
    for i in "${!R_VM[@]}"; do
      d=$(printf '%s' "${R_DETAIL[$i]}" | sed 's/"/""/g')
      printf '"%s","%s","%s","%s","%s","%s"\n' \
        "${R_VM[$i]}" "$WAVE" "$TARGET_NS" "$WARM" "${R_STATUS[$i]}" "$d"
    done
  } > "$CSV_OUT"
  echo "CSV written: $CSV_OUT"
fi

# --- optional JSON (for Tekton Results / pipeline integration) ---------------
if [ -n "$JSON_OUT" ]; then
  # From files: the records of a large plan do not fit on a command line.
  jq -n \
    --arg plan "$PLAN" \
    --arg plan_ns "$PLAN_NS" \
    --arg target_ns "$TARGET_NS" \
    --arg wave "$WAVE" \
    --arg migration_type "$WARM" \
    --arg verdict "$verdict" \
    --argjson pass "$PASS_TOTAL" \
    --argjson warn "$WARN_TOTAL" \
    --argjson fail "$FAIL_TOTAL" \
    --argjson pending "$PEND_TOTAL" \
    --argjson unassessed "$UNKNOWN_TOTAL" \
    --argjson error "$ERROR_TOTAL" \
    --argjson not_applicable "$NA_TOTAL" \
    --argjson cluster_error "$CLUSTER_ERROR" \
    --argjson cluster_unassessed "${CLUSTER_UNKNOWN:-0}" \
    --argjson check_failed "$CHECK_FAILED_TOTAL" \
    --argjson guest_evidence_missing "$GUEST_MISSING_TOTAL" \
    --argjson cluster_check_failed "$CLUSTER_CHECK_FAILED" \
    --argjson cluster_fail "${CLUSTER_FAIL:-0}" \
    --argjson cluster_warn "${CLUSTER_WARN:-0}" \
    --slurpfile vms "$WORK/vms.ndjson" \
    --slurpfile cluster "$WORK/cluster.json" \
    '{
      plan: $plan,
      plan_namespace: $plan_ns,
      target_namespace: $target_ns,
      wave: $wave,
      migration_type: $migration_type,
      verdict: $verdict,
      totals: {pass: $pass, warn: $warn, unassessed: $unassessed, fail: $fail, pending: $pending, error: $error, not_applicable: $not_applicable, cluster_error: $cluster_error, cluster_fail: $cluster_fail, cluster_warn: $cluster_warn, cluster_unassessed: $cluster_unassessed, check_failed: $check_failed, guest_evidence_missing: $guest_evidence_missing, cluster_check_failed: $cluster_check_failed},
      cluster_findings: $cluster[0],
      vms: $vms
    }' > "$JSON_OUT"
  echo "JSON written: $JSON_OUT"
fi

# --- every check, with --verbose -------------------------------------------------
# show_checks <first line> <last line> <audit args...>
show_checks() {
  local from="$1" to="$2" text part; shift 2
  text=$("$BSOD_CHECK_CMD" $STRICT_FLAG --verbose "$@" 2>&1)
  part=$(sed -n "/$from/,/$to/p" <<<"$text")
  echo
  if [ -n "$part" ]; then printf '%s\n' "$part"; else echo " Could not show the checks (${*}): $(tail -1 <<<"$text")"; fi
}
if [ "$VERBOSE" -eq 1 ]; then
  echo; echo " ALL CHECKS"
  [ -z "${MTV_PLAN_JSON:-}" ] && [ "$REMOTE_TARGET" -eq 0 ] && show_checks '= CLUSTER-SCOPE CHECKS' '= END CLUSTER-SCOPE' --cluster-scope-only "$TARGET_NS"
  for i in "${!EXEC_VM_NAMES[@]}"; do
    progress "Reading every check of VM $((i + 1)) of ${#EXEC_VM_NAMES[@]}: ${EXEC_VM_NAMES[$i]}"
    out=$(show_checks '^#.* VM: ' '^── ' --per-vm-only "$TARGET_NS" "${EXEC_VM_NAMES[$i]}")
    progress ""
    printf '%s\n' "$out"
  done
  [ "$SOURCE_TOTAL" -gt 0 ] && { echo; echo " Source VMs are not listed here: the report above shows all their results."; }
  echo; _result_line "$result" "The summary is above ALL CHECKS."
fi

[ "$verdict" != "FAIL" ]
