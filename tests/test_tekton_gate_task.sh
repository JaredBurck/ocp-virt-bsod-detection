#!/usr/bin/env bash
# Runs the real script from tekton/bsod-gate-task.yaml against a stub plan gate:
# Results stay under Tekton's size limit at any plan size, and the full report
# goes to the workspace, or to the log when there is no usable workspace.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export WORK
PASSED=0 FAILED=0
check() {  # check <description> <command...>
  local desc="$1"; shift
  if "$@"; then echo "PASS: $desc"; PASSED=$((PASSED + 1))
  else echo "FAIL: $desc"; FAILED=$((FAILED + 1)); fi
}

# Tekton replaces $(results.NAME.path) in the script text before running it.
python3 - "$WORK" <<'PY'
import re, sys, yaml
work = sys.argv[1]
task = yaml.safe_load(open("tekton/bsod-gate-task.yaml"))["spec"]
script = task["steps"][0]["script"]
script = re.sub(r"\$\(results\.([a-z-]+)\.path\)", rf"{work}/results/\1", script)
script = script.replace("/scripts/cnv-mtv-plan-gate.sh", f"{work}/plan-gate")
script = script.replace("/tmp/gate-report.json", f"{work}/gate-report.json")
assert "$(" not in re.sub(r"\$\((jq|cat) ", "", script), "unreplaced Tekton variable"
open(f"{work}/step.sh", "w").write(script)
declared = {r["name"] for r in task["results"]}
used = set(re.findall(rf"{re.escape(work)}/results/([a-z-]+)", script))
assert declared == used, f"declared {declared} but the script writes {used}"
PY
check "the script writes exactly the declared Results" test $? -eq 0

cat > "$WORK/plan-gate" <<'STUB'
#!/usr/bin/env bash
echo "$*" > "$WORK/gate-args"
while [ $# -gt 0 ]; do [ "$1" = "--json" ] && out="$2"; shift; done
[ "$VM_COUNT" = "none" ] && exit 1
jq -n --argjson n "$VM_COUNT" '{verdict: "FAIL",
  totals: {fail: $n, warn: 0, unassessed: 0},
  vms: [range($n) | {vm: "win-\(.)", status: "FAIL", detail: ("x" * 200)}]}' > "$out"
exit 1
STUB
chmod +x "$WORK/plan-gate"

run_step() {  # run_step <vm-count> <bound> <report-dir>
  rm -rf "$WORK/results" "$WORK/gate-report.json"; mkdir -p "$WORK/results"
  VM_COUNT="$1" REPORT_BOUND="$2" REPORT_DIR="$3" BSOD_STRICT=true \
    BSOD_REQUIRE_GUEST_EVIDENCE="${GUEST:-false}" \
    PLAN_NAME=p PLAN_NAMESPACE=n bash "$WORK/step.sh" > "$WORK/log" 2>&1
  step_rc=$?
}
results_size() { cat "$WORK"/results/* | wc -c; }
report_vms() { jq '.vms | length' "$1"; }

mkdir -p "$WORK/ws"
for n in 12 500; do
  rm -f "$WORK/ws/"*
  run_step "$n" true "$WORK/ws"
  check "$n VMs: Results are small ($(results_size) bytes)" test "$(results_size)" -lt 1024
  check "$n VMs: the workspace has the whole report" \
    test "$(report_vms "$WORK/ws/bsod-gate-report.json")" = "$n"
  check "$n VMs: a failing gate still fails the step" test "$step_rc" -eq 1
done

log_report() { sed -n '/BEGIN BSOD GATE REPORT/,/END BSOD GATE REPORT/p' "$WORK/log" | sed '1d;$d'; }
run_step 500 false ""
check "no workspace: the whole report is in the log" test "$(log_report | jq '.vms | length')" = 500

run_step 12 true "$WORK/does-not-exist"
check "unusable workspace: the report falls back to the log" test "$(log_report | jq '.vms | length')" = 12
check "unusable workspace: the verdict is unchanged" test "$(cat "$WORK/results/verdict")" = FAIL

check "a check that could not run blocks" grep -q -- '--fail-on-unknown' "$WORK/gate-args"
check "guest evidence is optional by default" test "$(grep -c -- '--require-guest-evidence' "$WORK/gate-args")" = 0
GUEST=true run_step 12 true "$WORK/ws"
check "require-guest-evidence reaches the gate" grep -q -- '--require-guest-evidence' "$WORK/gate-args"

run_step none true "$WORK/ws"
check "no report at all: the verdict is FAIL" test "$(cat "$WORK/results/verdict")" = FAIL

echo "test_tekton_gate_task.sh: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
