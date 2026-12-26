#!/usr/bin/env bash
#
# cnv-mtv-fleet-readiness.sh
# -----------------------------------------------------------------------------
# Run the Windows-BSOD risk audit across EVERY MTV Plan in a namespace
# and roll the results up into a wave-by-wave readiness report suitable for a
# migration steering review.
#
# Delegates each plan to cnv-mtv-plan-gate.sh (same directory), which in turn
# delegates each VM to cnv-win-bsod-audit.sh. This wrapper only
# orchestrates and aggregates -- all gate logic lives in the lower layers.
#
# Usage:
#   ./cnv-mtv-fleet-readiness.sh [plan-namespace] [--csv combined.csv]
#       [--strict] [--fail-on-unknown] [--require-guest-evidence] [--verbose]
#
# --verbose adds the full report of each plan.
#
# Env overrides (mainly for testing / air-gapped review):
#   FLEET_PLAN_DIR  directory of Plan *.json files to use instead of oc
#   BSOD_CHECK_CMD  per-VM checker (passed through to the plan gate)
#   WAVE_KEY        Plan label/annotation key holding the wave id
#
# Requires: oc (logged in) in live mode; the sibling scripts; awk.
# Exit non-zero if ANY wave is BLOCKED.
# -----------------------------------------------------------------------------
# NOTE: -e is intentionally omitted so individual plan gates can fail
# without aborting the fleet readiness report. Results are aggregated per-wave.
set -uo pipefail

usage() {
  cat <<EOF
Usage: $(basename "$0") [plan-namespace] [options]

  --csv <file>       Also write one row per VM to a CSV file
  --strict           Count warnings that matter for migration as failures
  --fail-on-unknown  Block a wave when a check could not run, for example
                     because a read was denied
  --require-guest-evidence
                     Block a wave when files from inside a guest are missing
  --verbose          Also show the full report of each plan
  -h, --help         Show this help

The plan namespace defaults to openshift-mtv.
EOF
}
usage_error() { echo "ERROR: $1" >&2; usage >&2; exit 2; }

PLAN_NS=""
CSV_OUT=""
STRICT_FLAG=""
UNKNOWN_FLAG=""
GUEST_FLAG=""
VERBOSE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --csv)
      case "${2:-}" in ""|-*) usage_error "--csv needs a file name" ;; esac
      CSV_OUT="$2"; shift 2 ;;
    --strict) STRICT_FLAG="--strict"; shift ;;
    --fail-on-unknown) UNKNOWN_FLAG="--fail-on-unknown"; shift ;;
    --require-guest-evidence) GUEST_FLAG="--require-guest-evidence"; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --help|-h) usage; exit 0 ;;
    -*) usage_error "unknown option '$1'" ;;
    *)
      [ -z "$PLAN_NS" ] || usage_error "unexpected argument '$1'"
      PLAN_NS="$1"; shift ;;
  esac
done
PLAN_NS="${PLAN_NS:-openshift-mtv}"
# Also honor BSOD_STRICT env. N12: must check the VALUE, not merely
# PRESENCE -- see the identical fix/comment in cnv-mtv-plan-gate.sh.
if [ "${BSOD_STRICT:-}" = "true" ] && [ -z "$STRICT_FLAG" ]; then
  STRICT_FLAG="--strict"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLAN_GATE="$SCRIPT_DIR/cnv-mtv-plan-gate.sh"
[ -x "$PLAN_GATE" ] || [ -f "$PLAN_GATE" ] || { echo "missing $PLAN_GATE" >&2; exit 2; }
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 2; }

# Used by the library.
# shellcheck disable=SC2034
JSON_MODE="" USE_COLOR=1
# shellcheck disable=SC2034
if [ -n "${NO_COLOR:-}" ] || ! [ -t 1 ]; then USE_COLOR=0; fi
# shellcheck source=scripts/lib/audit-report.sh
source "$SCRIPT_DIR/lib/audit-report.sh" || { echo "missing $SCRIPT_DIR/lib/audit-report.sh" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
COMBINED="$WORK/combined.csv"
: > "$COMBINED"
MAP="$WORK/plan-wave.map"   # lines: wave|plan
: > "$MAP"
# Cluster-scope counts per plan. A plan can be blocked by a cluster setting even
# when every VM passes. That is not in the per-VM CSV rows, so without these
# counts a blocked wave would be reported as REVIEW.
CLUSTER_MAP="$WORK/plan-cluster.map"   # lines: plan|cluster_fail|cluster_warn
: > "$CLUSTER_MAP"

# --- enumerate plans ---------------------------------------------------------
declare -a PLANS
declare -A PLAN_JSON
if [ -n "${FLEET_PLAN_DIR:-}" ]; then
  for f in "$FLEET_PLAN_DIR"/*.json; do
    [ -e "$f" ] || continue
    p="$(basename "$f" .json)"
    PLANS+=("$p"); PLAN_JSON["$p"]="$f"
  done
else
  command -v oc >/dev/null 2>&1 || { echo "oc is required (or set FLEET_PLAN_DIR)" >&2; exit 2; }
  mapfile -t PLANS < <(
    oc get plan.forklift.konveyor.io -n "$PLAN_NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null \
    || oc get plan -n "$PLAN_NS" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null )
fi

if [ "${#PLANS[@]}" -eq 0 ]; then
  echo "No plans found in namespace $PLAN_NS."; exit 1
fi
[ "${#PLANS[@]}" -eq 1 ] && _n="1 plan" || _n="${#PLANS[@]} plans"
echo "=============================================================="
echo " MTV fleet check: namespace $PLAN_NS, $_n"
echo "=============================================================="

# --- run the gate per plan ---------------------------------------------------
for p in "${PLANS[@]}"; do
  pcsv="$WORK/$p.csv"
  pjson="$WORK/$p.json"
  plan_exit=0
  n=$(( ${n:-0} + 1 ))
  [ -t 2 ] && printf '\r\033[KChecking plan %s of %s: %s' "$n" "${#PLANS[@]}" "$p" >&2
  if [ -n "${FLEET_PLAN_DIR:-}" ]; then
    log=$(MTV_PLAN_JSON="${PLAN_JSON[$p]}" \
          BSOD_CHECK_CMD="${BSOD_CHECK_CMD:-}" \
          WAVE_KEY="${WAVE_KEY:-}" \
          BSOD_STRICT="${BSOD_STRICT:-}" \
          bash "$PLAN_GATE" "$p" "$PLAN_NS" --csv "$pcsv" --json "$pjson" $STRICT_FLAG $UNKNOWN_FLAG $GUEST_FLAG 2>&1) || plan_exit=$?
  else
    log=$(BSOD_CHECK_CMD="${BSOD_CHECK_CMD:-}" \
          WAVE_KEY="${WAVE_KEY:-}" \
          BSOD_STRICT="${BSOD_STRICT:-}" \
          bash "$PLAN_GATE" "$p" "$PLAN_NS" --csv "$pcsv" --json "$pjson" $STRICT_FLAG $UNKNOWN_FLAG $GUEST_FLAG 2>&1) || plan_exit=$?
  fi

  [ -t 2 ] && printf '\r\033[K' >&2
  printf '%s\n' "$log" > "$WORK/$p.log"

  # The wave and the cluster counts come from the plan's JSON report. A plan
  # that has none did not finish.
  read -r cluster_fail cluster_warn cluster_unknown cluster_error wave < <(
    jq -r '[.totals.cluster_fail, .totals.cluster_warn, .totals.cluster_unassessed, .totals.cluster_error, .wave] | map(tostring) | join(" ")' "$pjson" 2>/dev/null)
  wave="${wave:-$p}"
  cluster_fail="${cluster_fail:-0}"
  cluster_warn="${cluster_warn:-0}"
  echo "$wave|$p" >> "$MAP"
  # A plan gate that exited non-zero always blocks its wave, even when no row
  # explains why (it crashed, or checks that could not be done block it).
  if [ "$plan_exit" -ne 0 ] && [ "$cluster_fail" -eq 0 ] \
     && ! grep -qE '","(FAIL|ERROR)","' "$pcsv" 2>/dev/null; then
    echo "WARN: plan '$p' was blocked by its own gate (exit $plan_exit) -- counted as a cluster FAIL:" >&2
    printf '%s\n' "$log" | tail -3 | sed 's/^/    /' >&2
    cluster_fail=1
    if [ ! -s "$pjson" ]; then
      printf 'The plan check did not finish: %s\n' "$(tail -1 <<<"$log")" > "$WORK/$p.blocked"
    elif [ "${cluster_error:-0}" -gt 0 ]; then
      echo "The audit of the cluster settings did not finish" > "$WORK/$p.blocked"
    elif [ -n "$GUEST_FLAG" ] && jq -e '.totals.guest_evidence_missing > 0' "$pjson" >/dev/null; then
      echo "Guest files are missing, and --require-guest-evidence is on" > "$WORK/$p.blocked"
    else
      echo "Some checks could not be completed, and --fail-on-unknown is on" > "$WORK/$p.blocked"
    fi
  fi
  echo "$p|$cluster_fail|$cluster_warn|${cluster_unknown:-0}" >> "$CLUSTER_MAP"

  # append data rows (skip the CSV header line)
  if [ -f "$pcsv" ]; then
    grep -v '^vm,wave,' "$pcsv" >> "$COMBINED" 2>/dev/null || true
  fi
done

# --- aggregate by wave -------------------------------------------------------
# CSV fields are all double-quoted; only the trailing "detail" may contain
# commas, so splitting on the literal sequence ","  is safe for wave ($2)
# and status ($5).
declare -a ROWS=()
ANY_BLOCKED=0
T_CFAIL=0
T_CWARN=0
T_CUNK=0
# unique waves, preserving first-seen order
mapfile -t WAVES < <(cut -d'|' -f1 "$MAP" | awk '!seen[$0]++')

for w in "${WAVES[@]}"; do
  # plans in this wave
  plans=$(awk -F'|' -v w="$w" '$1==w{print $2}' "$MAP" | paste -sd',' -)

  # tally statuses for rows whose wave column ($2) == w
  read -r vms pass warn fail pend na < <(
    awk -F'","' -v w="$w" '
      $0 ~ /^"/ && $2==w {
        tot++
        if ($5=="PASS") p++
        # UNASSESSED (gate could not evaluate -- missing evidence) rolls into
        # the review bucket, matching cnv-mtv-plan-gate.sh s verdict mapping.
        # It must never land in PASS, and it must not fall through unbucketed:
        # without this branch the per-status columns silently stop summing to
        # the VMS total, hiding unassessed VMs from wave planning entirely.
        else if ($5=="WARN" || $5=="UNASSESSED") wn++
        # ERROR: the audit did not finish. It blocks, exactly like FAIL.
        else if ($5=="FAIL" || $5=="ERROR") f++
        else if ($5=="PENDING" || $5=="UNRESOLVED") pe++
        else if ($5=="NOT_APPLICABLE") na++
        else other++
      }
      END {
        # Fail loud if a status was seen that no branch recognises -- a silently
        # dropped status is how an unassessed VM becomes an invisible one.
        if (other+0 > 0)
          printf "WARN: %d row(s) with unrecognised status in wave %s\n", other, w > "/dev/stderr"
        printf "%d %d %d %d %d %d\n", tot+0, p+0, wn+0, f+0, pe+0, na+0
      }
    ' "$COMBINED" )

  # sum cluster-scope FAIL/WARN across every plan mapped to this wave -- this
  # is the signal cnv-mtv-plan-gate.sh's own BLOCKED verdict can be
  # based on even when every per-VM row is PASS/WARN (see CLUSTER_MAP above).
  read -r cfail cwarn cunk < <(
    awk -F'|' -v w="$w" '
      NR==FNR { if ($1==w) plans[$2]=1; next }
      ($1 in plans) { cf+=$2; cw+=$3; cu+=$4 }
      END { printf "%d %d %d\n", cf+0, cw+0, cu+0 }
    ' "$MAP" "$CLUSTER_MAP")
  T_CFAIL=$((T_CFAIL + cfail))
  T_CWARN=$((T_CWARN + cwarn))
  T_CUNK=$((T_CUNK + cunk))

  if   [ "$fail" -gt 0 ] || [ "$cfail" -gt 0 ]; then verdict="BLOCKED"; ANY_BLOCKED=1
  elif [ "$warn" -gt 0 ] || [ "$pend" -gt 0 ] || [ $((cwarn + cunk)) -gt 0 ]; then verdict="REVIEW"
  else verdict="CLEAR"; fi

  ROWS+=("$w"$'\x1f'"$plans"$'\x1f'"$vms"$'\x1f'"$pass"$'\x1f'"$warn"$'\x1f'"$fail"$'\x1f'"$pend"$'\x1f'"$na"$'\x1f'"$verdict")
done

# --- fleet totals ------------------------------------------------------------
# N4: mirror the per-wave block's UNASSESSED/other handling exactly (see the
# comment above it). Without this, an UNASSESSED row contributes to $tot but
# to none of PASS/WARN/FAIL/PEND, so an all-UNASSESSED fleet (e.g. every VM
# still stopped, no VMI to assess) summed to all-zero WARN/FAIL/PEND and the
# final verdict below fell through to CLEAR -- migration-ready
# on a fleet that was never actually assessed.
# shellcheck disable=SC2034  # not every total is shown
read -r T_VMS T_PASS T_WARN T_FAIL T_PEND T_NA T_OTHER < <(
  awk -F'","' '
    $0 ~ /^"/ {
      tot++
      if ($5=="PASS") p++
      else if ($5=="WARN" || $5=="UNASSESSED") wn++
      else if ($5=="FAIL" || $5=="ERROR") f++
      else if ($5=="PENDING" || $5=="UNRESOLVED") pe++
      else if ($5=="NOT_APPLICABLE") na++
      else other++
    }
    END {
      if (other+0 > 0)
        printf "WARN: %d row(s) with unrecognised status in fleet totals\n", other > "/dev/stderr"
      printf "%d %d %d %d %d %d %d\n", tot+0, p+0, wn+0, f+0, pe+0, na+0, other+0
    }
  ' "$COMBINED" )

# --- the report ---------------------------------------------------------------
if [ "$ANY_BLOCKED" -eq 1 ]; then fleet="BLOCKED"
elif [ "$T_WARN" -gt 0 ] || [ "$T_PEND" -gt 0 ] || [ $((T_CWARN + T_CUNK)) -gt 0 ] || [ "${T_OTHER:-0}" -gt 0 ]; then fleet="REVIEW"
else fleet="CLEAR"; fi
[ "${#WAVES[@]}" -eq 1 ] && _n="1 wave" || _n="${#WAVES[@]} waves"
_result_line "$fleet" "$(_vms "$T_VMS") in $_n: $(_need "$T_FAIL" fixes), $(_need "$T_WARN" review)"
if [ $((T_CFAIL + T_CWARN + T_CUNK)) -gt 0 ]; then
  echo "         Cluster settings, added up over all plans: $T_CFAIL to fix, $T_CWARN to review, $T_CUNK not checked"
fi

# Names are never cut: the columns grow.
ww=4; pw=5
for row in "${ROWS[@]}"; do
  IFS=$'\x1f' read -r w plans _ <<<"$row"
  [ "${#w}" -gt "$ww" ] && ww=${#w}
  [ "${#plans}" -gt "$pw" ] && pw=${#plans}
done
fmt=" %-${ww}s  %-${pw}s  %-4s  %-4s  %-6s  %-4s  %-7s  %-3s  %s\n"
echo
# shellcheck disable=SC2059  # the format only holds column widths
printf "$fmt" WAVE PLANS VMS PASS REVIEW FAIL WAITING N/A RESULT
for row in "${ROWS[@]}"; do
  IFS=$'\x1f' read -r w plans vms pass warn fail pend na verdict <<<"$row"
  # shellcheck disable=SC2059
  printf "$fmt" "$w" "$plans" "$vms" "$pass" "$warn" "$fail" "$pend" "$na" "$verdict"
done
echo
echo " WAITING: not imported yet and not readable in the MTV inventory, or without a name in the plan. N/A: not Windows."

# _main_problems <plan json files>: the five that matter most, blocking first.
_main_problems() {
  [ $# -gt 0 ] || return
  jq -rs '
    [ .[] | . as $p
      | (.cluster_findings[]? | {severity, gate, title, vm: null}),
        (.vms[] | "\($p.target_namespace)/\(.vm)" as $vm
          | (.findings[]? | {severity, gate, title, vm: $vm}),
            (if .status == "ERROR" then {severity: "FAIL", gate: 0, title: "The audit did not finish", vm: $vm}
             elif .status == "PENDING" then {severity: "WARN", gate: 0, title: "Not imported yet", vm: $vm}
             elif .status == "UNRESOLVED" then {severity: "WARN", gate: 0, title: "No name in the plan", vm: $vm}
             else empty end)) ]
    | group_by([.severity, .gate, .title, .vm == null])
    | map(.[0] + {n: (map(.vm) | unique | length)})
    | sort_by([({"FAIL": 0, "WARN": 1}[.severity] // 2), .vm == null, -.n, .gate])
    | (.[:5][] | (if .gate > 0 then "Gate \(.gate): " else "" end) + .title
        + (if .vm == null then " (cluster settings" else " (\(.n) VM\(if .n == 1 then "" else "s" end)" end)
        + (if .severity == "UNKNOWN" then ", not checked)" else ")" end)),
      (if length > 5 then "... and \(length - 5) more" else empty end)' "$@"
}

[ "$fleet" != "CLEAR" ] && { echo; echo " MAIN PROBLEMS"; }
for row in "${ROWS[@]}"; do
  IFS=$'\x1f' read -r w plans _ _ _ _ _ _ verdict <<<"$row"
  [ "$verdict" = "CLEAR" ] && continue
  echo; echo "   $w"
  files=(); wave_plans=()
  while IFS='|' read -r mw p; do
    [ "$mw" = "$w" ] || continue
    wave_plans+=("$p")
    [ -s "$WORK/$p.json" ] && files+=("$WORK/$p.json")
    [ -s "$WORK/$p.blocked" ] && _wrap "     " "$(cat "$WORK/$p.blocked")"
  done < "$MAP"
  while IFS= read -r line; do _wrap "     " "$line"; done < <(_main_problems "${files[@]}")
  for p in "${wave_plans[@]}"; do
    printf '     Details: %q %q %q%s%s\n' "$(dirname "$0")/cnv-mtv-plan-gate.sh" "$p" "$PLAN_NS" \
      "${STRICT_FLAG:+ $STRICT_FLAG}" "${UNKNOWN_FLAG:+ $UNKNOWN_FLAG}${GUEST_FLAG:+ $GUEST_FLAG}"
  done
done

echo
case "$fleet" in
  BLOCKED) echo " Exit code 1: at least one wave is blocked. Do not migrate it yet." ;;
  REVIEW)  echo " Exit code 0: nothing blocks these plans. Go through every problem before migrating." ;;
  *)       echo " Exit code 0: every check passed." ;;
esac
[ "$VERBOSE" -eq 0 ] && echo " To see the full report of each plan, add --verbose."

if [ "$VERBOSE" -eq 1 ]; then
  for p in "${PLANS[@]}"; do echo; cat "$WORK/$p.log"; done
fi

# --- optional combined CSV ---------------------------------------------------
if [ -n "$CSV_OUT" ]; then
  { echo "vm,wave,target_namespace,migration_type,status,detail"; cat "$COMBINED"; } > "$CSV_OUT"
  echo; echo "CSV written: $CSV_OUT"
fi

[ "$fleet" != "BLOCKED" ]
