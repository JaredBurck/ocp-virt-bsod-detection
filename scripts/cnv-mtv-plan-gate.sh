#!/usr/bin/env bash
#
# cnv-mtv-plan-gate.sh
# -----------------------------------------------------------------------------
# Run the Windows-BSOD risk audit across every VM in an MTV
# (Migration Toolkit for Virtualization / forklift) Plan, and print a
# per-VM PASS / WARN / FAIL / PENDING summary mapped to migration waves.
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
# Usage:
#   ./cnv-mtv-plan-gate.sh <plan-name> [plan-namespace] [--csv file]
#       [--json file] [--strict] [--fail-on-unknown]
#
# A VM whose audit crashes, times out or returns unusable output is reported as
# ERROR and blocks: a check that did not run is never a pass. VMs known to run
# something other than Windows are NOT_APPLICABLE and never block.
#
# Env overrides (mainly for testing / air-gapped review):
#   MTV_PLAN_JSON   path to a Plan JSON file to use instead of calling oc
#   BSOD_CHECK_CMD  command to run per VM (default: ./cnv-win-bsod-audit.sh)
#   WAVE_KEY        label/annotation key on the Plan holding the wave id
#
# Requires: oc (logged in), jq.
# Exit: 0 = no blocking result, 1 = blocked (any FAIL or ERROR, or anything
# unassessed with --fail-on-unknown), 2 = usage error.
# -----------------------------------------------------------------------------
# NOTE: -e is intentionally omitted so individual VM checks can fail
# without aborting the full plan gate. Results are classified per-VM.
set -uo pipefail

usage() {
  echo "Usage: $(basename "$0") <plan-name> [plan-namespace] [--csv file] [--json file] [--strict] [--fail-on-unknown]"
}
usage_error() { echo "ERROR: $1" >&2; usage >&2; exit 2; }

PLAN=""
PLAN_NS=""
CSV_OUT=""
JSON_OUT=""
STRICT_FLAG=""
FAIL_ON_UNKNOWN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --csv|--json)
      case "${2:-}" in ""|-*) usage_error "$1 needs a file name" ;; esac
      if [ "$1" = "--csv" ]; then CSV_OUT="$2"; else JSON_OUT="$2"; fi
      shift 2 ;;
    --strict) STRICT_FLAG="--strict"; shift ;;
    --fail-on-unknown) FAIL_ON_UNKNOWN=1; shift ;;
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

# --- fetch the Plan ----------------------------------------------------------
if [ -n "${MTV_PLAN_JSON:-}" ]; then
  plan=$(cat "$MTV_PLAN_JSON") || { echo "cannot read MTV_PLAN_JSON=$MTV_PLAN_JSON" >&2; exit 2; }
else
  command -v oc >/dev/null 2>&1 || { echo "oc is required (or set MTV_PLAN_JSON)" >&2; exit 2; }
  plan=$(oc get plan.forklift.konveyor.io "$PLAN" -n "$PLAN_NS" -o json 2>/dev/null) \
    || plan=$(oc get plan "$PLAN" -n "$PLAN_NS" -o json 2>/dev/null) \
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
echo " MTV Plan gate: $PLAN  (ns: $PLAN_NS)"
echo " Target namespace: $TARGET_NS   Migration type: $WARM   Wave: $WAVE"
echo "=============================================================="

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
# This script has no pre-existing scratch dir, so create and trap-clean one.
BSOD_CLUSTER_CACHE_DIR="$(mktemp -d)"
export BSOD_CLUSTER_CACHE_DIR
ERR_FILE="$BSOD_CLUSTER_CACHE_DIR/gate-stderr"
trap 'rm -rf "$BSOD_CLUSTER_CACHE_DIR"' EXIT

# --- print cluster-scope checks once before per-VM loop ----------------------
CLUSTER_FAIL=0
CLUSTER_WARN=0
CLUSTER_UNKNOWN=0
CLUSTER_ERROR=0
if [ -z "${MTV_PLAN_JSON:-}" ]; then
  cluster_out=$("$BSOD_CHECK_CMD" $STRICT_FLAG --cluster-scope-only "$TARGET_NS" 2>&1)
  cluster_rc=$?
  printf '%s\n' "$cluster_out"
  CLUSTER_FAIL=$(printf '%s\n' "$cluster_out" | grep -c '\[FAIL\]' || true)
  CLUSTER_WARN=$(printf '%s\n' "$cluster_out" | grep -c '\[WARN\]' || true)
  CLUSTER_UNKNOWN=$(printf '%s\n' "$cluster_out" | grep -c '\[UNKN\]' || true)
  # The audit prints its "Cluster-scope:" verdict last, so a run without one
  # did not finish, whatever it printed before that.
  if [ "$cluster_rc" -gt 1 ] || ! grep -q 'Cluster-scope:' <<<"$cluster_out"; then
    echo "ERROR: the cluster-scope audit did not complete (exit $cluster_rc)" >&2
    CLUSTER_ERROR=1
  elif [ "$cluster_rc" -ne 0 ] && [ "${CLUSTER_FAIL:-0}" -eq 0 ]; then
    CLUSTER_FAIL=1
  fi
fi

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
declare -a R_VM R_SOURCE_VM R_STATUS R_DETAIL
FAIL_TOTAL=0; WARN_TOTAL=0; PEND_TOTAL=0; PASS_TOTAL=0; UNKNOWN_TOTAL=0
ERROR_TOTAL=0; NA_TOTAL=0
PARTIAL_TOTAL=0   # VMs with at least one unassessed check, whatever their status

add_result() {   # <target name> <source name> <status> <detail>
  R_VM+=("$1"); R_SOURCE_VM+=("$2"); R_STATUS+=("$3"); R_DETAIL+=("$4")
}

for i in "${!VM_NAMES[@]}"; do
  name="${VM_NAMES[$i]}"
  target_name="${VM_TARGET_NAMES[$i]:-$name}"
  id="${VM_IDS[$i]}"

  if [ -z "$target_name" ]; then
    R_VM+=("(id:${id:-?})"); R_SOURCE_VM+=(""); R_STATUS+=("UNRESOLVED")
    R_DETAIL+=("plan VM has only an id; supply target name to check")
    PEND_TOTAL=$((PEND_TOTAL+1)); continue
  fi

  # Does the target VirtualMachine exist yet? Always look up by targetName
  # (falls back to name when the plan doesn't rename) -- looking up by the
  # source name alone would never find a renamed VM even after a successful
  # import, permanently misreporting it as PENDING.
  # Only a successful "not there" is PENDING. A failed lookup (expired login,
  # missing permission, API outage) says nothing about the VM.
  if [ -z "${MTV_PLAN_JSON:-}" ]; then
    if ! found=$(oc get vm "$target_name" -n "$TARGET_NS" --ignore-not-found -o name 2>"$ERR_FILE"); then
      add_result "$target_name" "$name" "ERROR" "could not look up the VM: $(head -1 "$ERR_FILE")"
      ERROR_TOTAL=$((ERROR_TOTAL+1)); continue
    fi
    if [ -z "$found" ]; then
      add_result "$target_name" "$name" "PENDING" "not yet imported -- run guest-side check on source VM"
      PEND_TOTAL=$((PEND_TOTAL+1)); continue
    fi
  fi

  # --per-vm-only: cluster checks were already printed once above.
  out=$("$BSOD_CHECK_CMD" $STRICT_FLAG --json --per-vm-only "$TARGET_NS" "$target_name" 2>"$ERR_FILE")
  rc=$?
  # One line: status, unassessed count, detail. No line at all unless the
  # report is complete and covers this VM, which is then an ERROR.
  row=$(printf '%s' "$out" | jq -r --arg vm "$target_name" --argjson rc "$rc" '
    def top($sev): first(.findings[]? | select(.severity == $sev) | .message) // "no detail";
    select($rc <= 1 and (.summary | type) == "object")
    | ([(.not_applicable_vms // [])[] | select(.name == $vm)][0]) as $na
    | ([.vms[]? | select(.name == $vm)][0]) as $r
    | if $na then ["NOT_APPLICABLE", 0, "guest is not Windows (\($na.os_hint))"]
      elif $r == null then empty
      elif $r.fail_count > 0 then ["FAIL", $r.unassessed_count, ($r | top("FAIL"))]
      elif $rc != 0 then empty
      elif $r.warn_count > 0 then ["WARN", $r.unassessed_count, ($r | top("WARN"))]
      elif $r.unassessed_count > 0 then ["UNASSESSED", $r.unassessed_count, ($r | top("UNKNOWN"))]
      elif $r.assessed_count > 0 then ["PASS", 0, "all gates clear"]
      else empty end
    | map(tostring | gsub("[\t\n]"; " ")) | join("\t")' 2>/dev/null)
  IFS=$'\t' read -r status unassessed detail <<<"$row"

  case "$status" in
    FAIL)           FAIL_TOTAL=$((FAIL_TOTAL+1)) ;;
    WARN)           WARN_TOTAL=$((WARN_TOTAL+1)) ;;
    UNASSESSED)     UNKNOWN_TOTAL=$((UNKNOWN_TOTAL+1)) ;;
    NOT_APPLICABLE) NA_TOTAL=$((NA_TOTAL+1)) ;;
    PASS)           PASS_TOTAL=$((PASS_TOTAL+1)) ;;
    *)
      status="ERROR"; unassessed=0
      detail="audit did not produce a complete result (exit $rc)"
      [ -s "$ERR_FILE" ] && detail="$detail: $(tail -1 "$ERR_FILE")"
      ERROR_TOTAL=$((ERROR_TOTAL+1)) ;;
  esac
  [ "${unassessed:-0}" -gt 0 ] && PARTIAL_TOTAL=$((PARTIAL_TOTAL+1))
  add_result "$target_name" "$name" "$status" "$detail"
done

# --- overall verdict (used by both the JSON report and the exit code) --------
BLOCK_UNKNOWN=0
if [ "$FAIL_ON_UNKNOWN" -eq 1 ] && [ $((PARTIAL_TOTAL + CLUSTER_UNKNOWN)) -gt 0 ]; then
  BLOCK_UNKNOWN=1
fi
if [ $((FAIL_TOTAL + CLUSTER_FAIL + ERROR_TOTAL + CLUSTER_ERROR + BLOCK_UNKNOWN)) -gt 0 ]; then
  verdict="FAIL"
elif [ $((WARN_TOTAL + PEND_TOTAL + UNKNOWN_TOTAL + PARTIAL_TOTAL + CLUSTER_WARN + CLUSTER_UNKNOWN)) -gt 0 ]; then
  # UNASSESSED maps to WARN, never PASS -- an unevaluated VM is not a cleared VM.
  verdict="WARN"
else
  verdict="PASS"
fi

# --- summary table -----------------------------------------------------------
printf '\n%-30s %-6s %-14s %s\n' "VM" "WAVE" "STATUS" "TOP FINDING"
printf '%-30s %-6s %-14s %s\n' "------------------------------" "------" "--------------" "-----------"
for i in "${!R_VM[@]}"; do
  vm="${R_VM[$i]}"
  src="${R_SOURCE_VM[$i]:-}"
  # Only show "source -> target" when the plan actually renamed the VM;
  # keeps the common (no-rename) case exactly as before.
  if [ -n "$src" ] && [ "$src" != "$vm" ]; then
    vm="$src -> $vm"
  fi
  [ "${#vm}" -gt 30 ] && vm="${vm:0:27}..."
  wv="$WAVE";      [ "${#wv}" -gt 6  ] && wv="${wv:0:6}"
  det="${R_DETAIL[$i]}"; [ "${#det}" -gt 60 ] && det="${det:0:57}..."
  printf '%-30s %-6s %-14s %s\n' "$vm" "$wv" "${R_STATUS[$i]}" "$det"
done

echo
echo "Totals: PASS=$PASS_TOTAL  WARN=$WARN_TOTAL  UNASSESSED=$UNKNOWN_TOTAL  FAIL=$FAIL_TOTAL  ERROR=$ERROR_TOTAL  PENDING=$PEND_TOTAL  NOT_APPLICABLE=$NA_TOTAL"
if [ "${CLUSTER_FAIL:-0}" -gt 0 ] || [ "${CLUSTER_WARN:-0}" -gt 0 ] || [ "${CLUSTER_UNKNOWN:-0}" -gt 0 ]; then
  echo "Cluster-scope: FAIL=$CLUSTER_FAIL  WARN=$CLUSTER_WARN  UNASSESSED=$CLUSTER_UNKNOWN"
fi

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
  vm_json="["
  for i in "${!R_VM[@]}"; do
    [ "$i" -gt 0 ] && vm_json+=","
    vm_json+=$(jq -n \
      --arg vm "${R_VM[$i]}" \
      --arg src "${R_SOURCE_VM[$i]:-}" \
      --arg status "${R_STATUS[$i]}" \
      --arg detail "${R_DETAIL[$i]}" \
      '{vm: $vm, source_name: (if $src != "" and $src != $vm then $src else null end), status: $status, detail: $detail}')
  done
  vm_json+="]"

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
    --argjson cluster_fail "${CLUSTER_FAIL:-0}" \
    --argjson cluster_warn "${CLUSTER_WARN:-0}" \
    --argjson vms "$vm_json" \
    '{
      plan: $plan,
      plan_namespace: $plan_ns,
      target_namespace: $target_ns,
      wave: $wave,
      migration_type: $migration_type,
      verdict: $verdict,
      totals: {pass: $pass, warn: $warn, unassessed: $unassessed, fail: $fail, pending: $pending, error: $error, not_applicable: $not_applicable, cluster_error: $cluster_error, cluster_fail: $cluster_fail, cluster_warn: $cluster_warn, cluster_unassessed: $cluster_unassessed},
      vms: $vms
    }' > "$JSON_OUT"
  echo "JSON written: $JSON_OUT"
fi

# --- gate exit code ----------------------------------------------------------
case "$verdict" in
  FAIL)
    echo "GATE: BLOCKED ($FAIL_TOTAL VM FAIL(s), $CLUSTER_FAIL cluster FAIL(s), $((ERROR_TOTAL + CLUSTER_ERROR)) audit ERROR(s)). Resolve before migrating this wave."
    if [ $((ERROR_TOTAL + CLUSTER_ERROR)) -gt 0 ]; then
      echo "  ERROR means the audit itself did not finish, so nothing is known about the VM. Fix the cause and re-run."
    fi
    if [ "$BLOCK_UNKNOWN" -eq 1 ]; then
      echo "  --fail-on-unknown: $PARTIAL_TOTAL VM(s) and $CLUSTER_UNKNOWN cluster check(s) could not be fully assessed."
    fi
    exit 1 ;;
  WARN)
    echo "GATE: REVIEW (warnings, unassessed, or pending VMs). No hard failures."
    [ "$UNKNOWN_TOTAL" -gt 0 ] && echo "  $UNKNOWN_TOTAL VM(s) UNASSESSED -- evidence missing, NOT cleared."
    exit 0 ;;
  *)
    echo "GATE: CLEAR. All checkable VMs passed."
    exit 0 ;;
esac
