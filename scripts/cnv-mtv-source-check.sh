#!/usr/bin/env bash
#
# cnv-mtv-source-check.sh -- BSOD risk check for a VM that has not been migrated.
#
# Checks what MTV knows about one source VM against the target cluster. Used by
# the MTV hook (workload.yml) and by cnv-mtv-plan-gate.sh (MTV inventory).
#
# Usage:
#   ./cnv-mtv-source-check.sh --workload <file> --plan <file> [--json]
#       [--strict] [--require-guest-evidence] [--remote-target]
#
#   --remote-target  The VM goes to a different cluster than the one oc is
#                    logged in to, so this cluster's CPUs say nothing about it.
#
# A check that could not run always blocks. Requires: oc, jq, python3.
# Exit: 0 = not blocked, 1 = blocked, 2 = wrong usage.
set -uo pipefail

usage() { sed -n '8,17p' "$0" | sed 's/^# \{0,1\}//'; }
WORKLOAD="" PLAN_FILE="" JSON=0 REMOTE=0
AUDIT_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --workload) WORKLOAD="${2:-}"; shift 2 || shift ;;
    --plan) PLAN_FILE="${2:-}"; shift 2 || shift ;;
    --json) JSON=1; shift ;;
    --remote-target) REMOTE=1; shift ;;
    --strict|--require-guest-evidence) AUDIT_ARGS+=("$1"); shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "ERROR: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done
[ -n "$WORKLOAD" ] && [ -n "$PLAN_FILE" ] || { echo "ERROR: --workload and --plan are required" >&2; exit 2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT
# shellcheck source=scripts/lib/finding-text.sh
source "$SCRIPT_DIR/lib/finding-text.sh" || exit 1
# shellcheck disable=SC2034  # used by the library
JSON_MODE="" USE_COLOR=0
# shellcheck source=scripts/lib/audit-report.sh
source "$SCRIPT_DIR/lib/audit-report.sh" || exit 1

# finish <status> <message> -- end without results from the audit.
finish() {
  if [ "$JSON" -eq 1 ]; then
    jq -n --arg s "$1" --arg m "$2" --arg vm "${name:-}" --arg os "${guest_os:-}" \
      '{vm: $vm, guest_os: $os, status: $s, detail: $m, check_failed: (if $s == "ERROR" then 1 else 0 end), guest_evidence_missing: 0, findings: []}'
  else
    echo "$1: $2"
  fi
  [ "$1" != "ERROR" ]; exit
}

command -v python3 >/dev/null 2>&1 || finish ERROR "python3 is not installed"
python3 "$SCRIPT_DIR/lib/mtv-source.py" --workload "$WORKLOAD" --plan "$PLAN_FILE" > "$WORK/source.json" 2>"$WORK/err" \
  || finish ERROR "$(tail -1 "$WORK/err")"

IFS=$'\x1f' read -r name guest_os guest_class gates < <(
  jq -r '[.name, .guest_os, .guest_class, .gates] | map(. // "") | join("\u001f")' "$WORK/source.json")
[ "$guest_class" = "other" ] && finish NOT_APPLICABLE "guest is not Windows ($guest_os)"

if [ "$REMOTE" -eq 1 ]; then
  # Gates 4 and 9 look at the nodes of this cluster.
  gates=$(tr ',' '\n' <<<"$gates" | grep -vxE '4|9' | paste -sd,)
  jq '.findings += [{severity: "UNKNOWN", gate: 0, reason: "advisory", kcs: "7125237", stop_code: "0x5D",
      message: "target CPU not checked: the VM goes to a different cluster. Run the plan check while logged in there."}]' \
    "$WORK/source.json" > "$WORK/s2" && mv "$WORK/s2" "$WORK/source.json"
fi

jq '.vm' "$WORK/source.json" > "$WORK/vm.json"
ns=$(jq -r '.metadata.namespace // "source"' "$WORK/vm.json")
BSOD_CHECK_CMD="${BSOD_CHECK_CMD:-$SCRIPT_DIR/cnv-win-bsod-audit.sh}"
"$BSOD_CHECK_CMD" --json --per-vm-only --all-vms --fail-on-unknown "${AUDIT_ARGS[@]}" \
  --only-gate "$gates" --vm-file "$WORK/vm.json" "$ns" "$name" > "$WORK/audit.json" 2>"$WORK/err"
rc=$?
if [ "$rc" -gt 1 ] || ! jq -e --arg n "$name" '(.summary | type) == "object" and
     (any(.vms[]?; .name == $n) or any(.not_applicable_vms[]?; .name == $n))' "$WORK/audit.json" >/dev/null 2>&1; then
  finish ERROR "the audit did not finish (exit $rc): $(tail -1 "$WORK/err")"
fi

# Title, reason and fix of each finding, written for a VM that has not moved yet.
IFS= read -r source < <(jq -r .source "$WORK/source.json")
while IFS=$'\x1f' read -r gate reason FT_TITLE FT_WHY FT_FIX message; do
  [ -n "$FT_TITLE" ] || finding_text "$gate" "$message"
  source_text "$source" "$gate" "$message" "$reason"
  printf '%s\x1f%s\x1f%s\n' "$FT_TITLE" "$FT_WHY" "$FT_FIX"
done < <(jq -rs --arg n "$name" '(.[0].findings + ([.[1].vms[]? | select(.name == $n)][0].findings // []))[]
  | [.gate, .reason, .title, .why, .fix, .message] | map(. // "" | tostring | gsub("[\u001f\n]"; " ")) | join("\u001f")' \
  "$WORK/source.json" "$WORK/audit.json") \
  | jq -R 'split("\u001f") | {title: .[0], why: .[1], fix: .[2]}' | jq -s . > "$WORK/text.json"

jq -s --argjson rc "$rc" --slurpfile text "$WORK/text.json" '
  .[0] as $s | .[1] as $a
  | ([$a.vms[]? | select(.name == $s.name)][0]) as $r
  | ([$a.not_applicable_vms[]? | select(.name == $s.name)][0]) as $na
  | ($s.findings + ($r.findings // []) | to_entries | map(.value + $text[0][.key])) as $f
  | {vm: $s.name, target_name: $s.target_name, target_namespace: $s.target_namespace, source: $s.source,
     guest_os: ($s.guest_os | if . == "" then ($r.os_hint // $na.os_hint // "") else . end),
     status: (if $r == null then "NOT_APPLICABLE"
              elif $rc != 0 or any($f[]; .severity == "FAIL") then "FAIL"
              elif any($f[]; .severity == "WARN") then "WARN"
              elif any($f[]; .severity == "UNKNOWN") then "UNASSESSED" else "PASS" end),
     blocked: ($rc != 0),
     check_failed: ($r.check_failed_count // 0),
     guest_evidence_missing: ($r.guest_evidence_missing_count // 0),
     unavailable: $s.unavailable,
     fail_count: ([$f[] | select(.severity == "FAIL")] | length),
     warn_count: ([$f[] | select(.severity == "WARN")] | length),
     unassessed_count: ([$f[] | select(.severity == "UNKNOWN")] | length),
     findings: $f}
  | .detail = (if .status == "NOT_APPLICABLE" then "guest is not Windows (\(.guest_os))"
               else (([.findings[] | select(.severity == "FAIL")] + [.findings[] | select(.reason == "check-failed")]
                      + [.findings[] | select(.severity == "WARN")] + .findings)[0].title // "source VM settings are fine") end)
' "$WORK/source.json" "$WORK/audit.json" > "$WORK/result.json" || finish ERROR "could not combine the results"

if [ "$JSON" -eq 1 ]; then
  cat "$WORK/result.json"
else
  jq -r '"BSOD check of source VM \(.vm) (\(.source), guest: \(.guest_os | if . == "" then "not identified" else . end))"' "$WORK/result.json"
  while IFS=$'\x1f' read -r severity gate title why fix kcs stop_code; do
    [ "$severity" = "UNKNOWN" ] && severity="NOT CHECKED"
    [ "$gate" = "0" ] && gate="" || gate="Gate $gate: "
    echo; _wrap "  [$severity] " "$gate$title"
    [ -n "$why" ] && _wrap "      Why: " "$why"
    [ -n "$fix" ] && _wrap "      Fix: " "$fix"
    [ -n "$kcs$stop_code" ] && _wrap "      Ref: " "${kcs:+KCS-${kcs//,/, KCS-}}${stop_code:+${kcs:+, }stop code ${stop_code//,/, }}"
  done < <(jq -r '.findings | sort_by({"FAIL": 0, "WARN": 1}[.severity] // 2)[] | [.severity, .gate, .title, .why, .fix, .kcs, .stop_code] | map(. // "" | tostring) | join("\u001f")' "$WORK/result.json")
  echo
  jq -r '
    (.unavailable[] | "  Not available in this MTV version: \(.)"),
    (if .guest_evidence_missing > 0 then "  Guest drivers not checked: no evidence from inside the guest." else empty end),
    "Result: \(.status)\(if .blocked then " -- migration blocked" else "" end)"' "$WORK/result.json"
fi
exit "$rc"
