#!/usr/bin/env bash
#
# stub-bsod-check.sh
# -----------------------------------------------------------------------------
# Minimal stand-in for scripts/cnv-win-bsod-audit.sh used only by
# tests/test_fleet_readiness.sh (via BSOD_CHECK_CMD) to drive
# cnv-mtv-plan-gate.sh / cnv-mtv-fleet-readiness.sh through canned
# cluster-scope and per-VM outcomes without needing a live cluster or the
# real audit script's full gate logic.
#
# Understands the same two call shapes cnv-mtv-plan-gate.sh actually uses:
#   stub-bsod-check.sh [--strict] --cluster-scope-only --json <namespace>
#   stub-bsod-check.sh [--strict] --json --per-vm-only <namespace> <vm-name>
#
# The canned text is converted to the audit's JSON report,
# which is what the plan gate reads. Canned output is read from $STUB_FIXTURES_DIR:
#   cluster/<namespace>.txt   -- findings for --cluster-scope-only
#   vm/<namespace>/<vm>.txt   -- findings for --per-vm-only
#   vm/<namespace>/<vm>.raw   -- printed verbatim instead (broken-audit tests);
#                                an optional <vm>.rc holds the exit code
# Missing fixture files are treated as a clean "[ OK ]" result (no output).
# Exit code mirrors the real audit script's contract: 1 if any "[FAIL]" line
# was printed, 0 otherwise (callers grep the printed text for their own
# FAIL/WARN counts; the exit code is a secondary/defensive signal).
# -----------------------------------------------------------------------------
set -uo pipefail

MODE=""
NS=""
VM=""
for arg in "$@"; do
  case "$arg" in
    --strict|--json|--verbose) ;;
    --cluster-scope-only) MODE="cluster" ;;
    --per-vm-only) MODE="vm" ;;
    *)
      if [ -z "$NS" ]; then NS="$arg"; elif [ -z "$VM" ]; then VM="$arg"; fi
      ;;
  esac
done

FIXTURES_DIR="${STUB_FIXTURES_DIR:?STUB_FIXTURES_DIR must be set}"

out=""
case "$MODE" in
  cluster)
    f="$FIXTURES_DIR/cluster/$NS.txt"
    [ -f "$f" ] && out="$(cat "$f")"
    ;;
  vm)
    raw="$FIXTURES_DIR/vm/$NS/$VM"
    if [ -f "$raw.raw" ]; then
      cat "$raw.raw"
      exit "$(cat "$raw.rc" 2>/dev/null || echo 0)"
    fi
    f="$FIXTURES_DIR/vm/$NS/$VM.txt"
    if [ -f "$f" ]; then out="$(cat "$f")"; else out="  [ OK ] all gates clear (stub default)"; fi
    ;;
  *)
    echo "stub-bsod-check.sh: unrecognized invocation: $*" >&2
    exit 2
    ;;
esac

if [ "$MODE" = "vm" ]; then
  printf '%s\n' "$out" | jq -Rn --arg ns "$NS" --arg vm "$VM" '
    {"FAIL": "FAIL", "WARN": "WARN", "UNKN": "UNKNOWN", " OK ": "OK"} as $sev
    | [inputs | capture("\\[(?<t>FAIL|WARN|UNKN| OK )\\] (?<message>.*)")
       | {severity: $sev[.t], message}] as $f
    | def n($s): [$f[] | select(.severity == $s)] | length;
      {vms: [{namespace: $ns, name: $vm, findings: [$f[] | select(.severity != "OK")],
              fail_count: n("FAIL"), warn_count: n("WARN"), unassessed_count: n("UNKNOWN"),
              assessed_count: (n("FAIL") + n("WARN") + n("OK"))}],
       not_applicable_vms: [], summary: {total_vms: 1}}'
else
  printf '%s\n' "$out" | jq -Rn '
    {"FAIL": "FAIL", "WARN": "WARN", "UNKN": "UNKNOWN"} as $sev
    | [inputs | capture("\\[(?<t>FAIL|WARN|UNKN)\\] (?<message>.*)") | {severity: $sev[.t], message}] as $f
    | def n($s): [$f[] | select(.severity == $s)] | length;
      {cluster_scope: {findings: $f, fail_count: n("FAIL"), warn_count: n("WARN"), unknown_count: n("UNKNOWN")}, vms: [], summary: {}}'
fi
if printf '%s\n' "$out" | grep -q '\[FAIL\]'; then
  exit 1
fi
exit 0
