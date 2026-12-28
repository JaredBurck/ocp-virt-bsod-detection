#!/usr/bin/env bash
#
# test_audit_failure_handling.sh
# -----------------------------------------------------------------------------
# A check that did not run must never read as a pass, a VM that is not Windows
# must never block, and a mistyped option must never be ignored.
#   (a) plan gate: crashed, truncated or empty audits block (C1)
#   (b) plan gate and fleet readiness reject unknown options (M5)
#   (c) audit: Windows, other and unidentified guests (H1)
#   (d) audit: warnings on stderr do not corrupt fetched JSON (H4)
#   (e) audit: running VM without a guest agent, and sparse specs on OCP 4.18
#   (f) audit: --vm-report-dir fails if a report is missing
#
# Requires jq. No cluster needed.
# -----------------------------------------------------------------------------
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
AUDIT="$REPO_ROOT/scripts/cnv-win-bsod-audit.sh"
GATE="$REPO_ROOT/scripts/cnv-mtv-plan-gate.sh"
FLEET="$REPO_ROOT/scripts/cnv-mtv-fleet-readiness.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS_COUNT=0
FAIL_COUNT=0
check() {   # <description> <command...>
  local what="$1"; shift
  if "$@"; then echo "PASS: $what"; PASS_COUNT=$((PASS_COUNT+1))
  else echo "FAIL: $what"; tail -12 <<<"${OUT:-}"; FAIL_COUNT=$((FAIL_COUNT+1)); fi
}
has() { grep -qF -- "$1" <<<"$OUT"; }
lacks() { ! has "$1"; }

# --- (a) plan gate -------------------------------------------------------------
mkdir -p "$WORK/bin" "$WORK/plans" "$WORK/fx/vm/ns" "$WORK/fx/cluster"
cp "$SCRIPT_DIR/stub-oc-fleet.sh" "$WORK/bin/oc"
echo '{"spec":{"targetNamespace":"ns","vms":[{"name":"win1"}]}}' > "$WORK/plans/p.json"

gate() {   # runs the plan gate; sets OUT, RC and STATUS (of the VM)
  rm -f "$WORK/out.json"
  OUT=$(PATH="$WORK/bin:$PATH" STUB_PLAN_NAMES=p STUB_PLAN_DIR="$WORK/plans" STUB_FIXTURES_DIR="$WORK/fx" \
        BSOD_CHECK_CMD="${CHECK_CMD:-$SCRIPT_DIR/stub-bsod-check.sh}" "$GATE" p --json "$WORK/out.json" "$@" 2>&1)
  RC=$?
  STATUS=$(jq -r '.vms[0].status' "$WORK/out.json" 2>/dev/null)
}
result_is() { [ "$STATUS" = "$1" ] && [ "$RC" -eq "$2" ]; }
raw() { printf '%s' "$1" > "$WORK/fx/vm/ns/win1.raw"; echo "$2" > "$WORK/fx/vm/ns/win1.rc"; }

gate; check "(a) healthy audit passes" result_is PASS 0
raw "" 127;                       gate; check "(a) audit that cannot start is ERROR and blocks" result_is ERROR 1
raw "" 0;                         gate; check "(a) empty output is ERROR and blocks" result_is ERROR 1
raw '{"vms":[{"name":"win1"' 0;   gate; check "(a) truncated output is ERROR and blocks" result_is ERROR 1
raw '{"vms":[],"summary":{}}' 0;  gate; check "(a) a report without this VM is ERROR and blocks" result_is ERROR 1
_ok='{"summary":{},"vms":[{"name":"win1","fail_count":0,"warn_count":0,"assessed_count":3,"unassessed_count":0,"findings":[]}]}'
raw "$_ok" 137;                   gate; check "(a) a killed audit is ERROR even with a clean report" result_is ERROR 1
raw "$_ok" 1;                     gate; check "(a) exit 1 without a finding is ERROR" result_is ERROR 1
raw '{"summary":{},"vms":[],"not_applicable_vms":[{"name":"win1","os_hint":"rhel9"}]}' 0
gate --fail-on-unknown;           check "(a) a non-Windows VM is NOT_APPLICABLE and never blocks" result_is NOT_APPLICABLE 0
rm "$WORK/fx/vm/ns/win1.raw"

export STUB_VM_LOOKUP_ERROR="error: You must be logged in to the server"
gate; check "(a) a failed VM lookup is ERROR, not PENDING" result_is ERROR 1
check "(a) ... and says why" has "must be logged in"
unset STUB_VM_LOOKUP_ERROR
export STUB_MISSING_VMS=win1
gate; check "(a) a VM that is not imported yet is PENDING" result_is PENDING 0
unset STUB_MISSING_VMS

echo "  [UNKN] guest driver version not available" > "$WORK/fx/vm/ns/win1.txt"
gate; check "(a) UNKNOWN goes to review by default" result_is UNASSESSED 0
gate --fail-on-unknown; check "(a) UNKNOWN blocks with --fail-on-unknown" result_is UNASSESSED 1
rm "$WORK/fx/vm/ns/win1.txt"

cat > "$WORK/half-cluster.sh" <<'EOS'
#!/usr/bin/env bash
case " $* " in *" --cluster-scope-only "*) echo "  [ OK ] first check"; exit 0 ;; esac
exec "$REAL_STUB" "$@"
EOS
chmod +x "$WORK/half-cluster.sh"
export REAL_STUB="$SCRIPT_DIR/stub-bsod-check.sh"
CHECK_CMD="$WORK/half-cluster.sh"
gate; check "(a) a cluster audit that stops halfway blocks" result_is PASS 1
unset CHECK_CMD

raw "" 1
OUT=$(PATH="$WORK/bin:$PATH" STUB_PLAN_NAMES=p STUB_PLAN_DIR="$WORK/plans" STUB_FIXTURES_DIR="$WORK/fx" \
      BSOD_CHECK_CMD="$SCRIPT_DIR/stub-bsod-check.sh" "$FLEET" 2>&1); RC=$?
check "(a) fleet readiness blocks on an ERROR row" [ "$RC" -eq 1 ]
check "(a) ... and recognises the status" lacks "unrecognised status"
rm "$WORK/fx/vm/ns/win1.raw"

# --- (b) options -----------------------------------------------------------------
usage_error() { OUT=$("$@" 2>&1); [ $? -eq 2 ]; }
check "(b) plan gate rejects a mistyped option"       usage_error "$GATE" p --stict
check "(b) plan gate rejects a second namespace"      usage_error "$GATE" p ns other
check "(b) plan gate rejects --json without a file"   usage_error "$GATE" p --json --strict
check "(b) plan gate requires a plan name"            usage_error "$GATE"
check "(b) fleet readiness rejects a mistyped option" usage_error "$FLEET" --stict
check "(b) audit rejects a mistyped option"           usage_error "$AUDIT" ns --stict
gate --strict
check "(b) 'plan --strict' keeps the default namespace" has "(namespace openshift-mtv)"

# --- (c) which VMs do these checks apply to? -------------------------------------
cp "$SCRIPT_DIR/mock-oc.sh" "$WORK/bin/oc"
# A deliberately bad spec, so that "no block" is never due to a clean VM.
vm() {   # <name> <template label or empty>
  jq -n --arg n "$1" --arg t "$2" '{apiVersion:"kubevirt.io/v1", kind:"VirtualMachine",
    metadata:{name:$n, namespace:"ns", labels:(if $t == "" then {} else {"vm.kubevirt.io/template":$t} end)},
    spec:{template:{spec:{evictionStrategy:"None", domain:{machine:{type:"pc-i440fx"},
      devices:{disks:[{name:"rootdisk", bootOrder:1, disk:{bus:"sata"}}]}}}}}}'
}
audit() {   # <fixture> [audit args...]; sets OUT, RC
  local fixture="$WORK/$1"; shift
  OUT=$(PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$fixture" BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 BSOD_OC_RETRIES=0 BSOD_GUEST_EVIDENCE_DIR=/nonexistent \
        "$AUDIT" --verbose "$@" 2>&1); RC=$?
}
fixture() { mkdir -p "$WORK/$1"; vm "$2" "$3" > "$WORK/$1/vm.json"; }
rc_is() { [ "$RC" -eq "$1" ]; }

fixture rhel rhel9-db rhel9-server-small
audit rhel --strict --fail-on-unknown ns rhel9-db
check "(c) a named RHEL VM never blocks" rc_is 0
check "(c) ... and is reported as not Windows" has "not Windows"
audit rhel --json --per-vm-only ns rhel9-db
check "(c) ... and is listed in the JSON report" \
  jq -e '.not_applicable_vms == [{namespace:"ns",name:"rhel9-db",os_hint:"rhel9-server-small"}] and .vms == []' <<<"$OUT" >/dev/null

fixture winproxy win-proxy fedora-server-tiny
audit winproxy --per-vm-only ns win-proxy
check "(c) OS metadata outranks a Windows-looking name" has "not Windows"

fixture win win2k22-db windows2k22-server-medium
audit win --per-vm-only ns win2k22-db
check "(c) a Windows VM with the same bad spec blocks" rc_is 1

fixture app app-server-07 ""
audit app --per-vm-only --strict ns app-server-07
check "(c) a VM with no OS information never blocks" rc_is 0
check "(c) ... but its findings are shown as UNKNOWN" has "[UNKN] if this VM runs Windows:"
check "(c) ... with the command that adds the label and the annotation" has "oc patch vm app-server-07 -n ns --type=merge -p '{\"metadata\":{\"labels\":"
check "(c) ... and no FAIL or WARN is asserted" lacks "[FAIL]"
audit app --per-vm-only --all-vms --strict ns
check "(c) --all-vms treats it the same way" has "[UNKN] if this VM runs Windows:"
audit app --per-vm-only ns
check "(c) a namespace scan lists it instead of hiding it" has "oc patch vm app-server-07 -n ns --type=merge"
audit app --per-vm-only --json ns
check "(c) ... also in the JSON report" \
  jq -e '.unidentified_vms == [{namespace:"ns",name:"app-server-07"}]' <<<"$OUT" >/dev/null

fixture custom gold-image-3 acme-golden-2024
audit custom --per-vm-only --all-vms ns
check "(c) an unrecognised template name is not assumed to be another OS" has "[UNKN] if this VM runs Windows:"

fixture agent win-looking ""
jq -n '{apiVersion:"kubevirt.io/v1", kind:"VirtualMachineInstance", metadata:{name:"win-looking",namespace:"ns"},
  status:{phase:"Running", guestOSInfo:{id:"rhel", prettyName:"Red Hat Enterprise Linux 9.4"}}}' > "$WORK/agent/vmi.json"
audit agent --per-vm-only ns win-looking
check "(c) the running guest's own report outranks everything" has "Red Hat Enterprise Linux 9.4, not Windows"

# --- (d) stderr --------------------------------------------------------------------
mv "$WORK/bin/oc" "$WORK/bin/oc-real"
cat > "$WORK/bin/oc" <<'EOS'
#!/usr/bin/env bash
echo "Warning: this API version is deprecated" >&2
exec "$(dirname "$0")/oc-real" "$@"
EOS
chmod +x "$WORK/bin/oc"
audit win --per-vm-only ns
check "(d) a warning on stderr does not hide the namespace's VMs" has "VM: ns/win2k22-db"

# --- (e) both seen live on OCP 4.18.62 -------------------------------------------
# An empty guest-agent field used to shift the node name into its place.
mkdir -p "$WORK/e-bin"; cp "$SCRIPT_DIR/mock-oc.sh" "$WORK/e-bin/oc"; chmod +x "$WORK/e-bin/oc"
cp -r "$SCRIPT_DIR/fixtures/gates/instancetype-resolution" "$WORK/e-fx"
printf 4.18.62 > "$WORK/e-fx/clusterversion.txt"
_node=$(jq -r '.items[0].metadata.name' "$WORK/e-fx/nodes.json")
for f in vmi.json vmis.json; do
  jq --arg n "$_node" '(if .items then .items[] else . end) |= (del(.status.guestOSInfo) | .status.nodeName = $n)' \
    "$WORK/e-fx/$f" > "$WORK/e.json" && mv "$WORK/e.json" "$WORK/e-fx/$f"
done
OUT=$(PATH="$WORK/e-bin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/e-fx" BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 \
      BSOD_OC_RETRIES=0 BSOD_GUEST_EVIDENCE_DIR="$WORK/none" "$AUDIT" --verbose --per-vm-only bsod-test win2k22-instancetype 2>&1)
check "(e) a VM without a guest agent is reported as such" has "QGA not reporting guestOSInfo"
check "(e) ... and its node is still known" lacks "no recorded scheduled node"
check "(e) an instance-type VM on 4.18 is read from the running VM" lacks "could not isolate boot disk"

# --- (f) one report for each VM ---------------------------------------------------
reports() {   # <options...>: sets OUT and RC
  OUT=$(PATH="$WORK/e-bin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/e-fx" BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 "$AUDIT" --vm-report-dir "$WORK/reports" "$@" 2>&1); RC=$?
}
reports bsod-test
check "(f) findings do not change the exit code" test "$RC" -eq 0
check "(f) the report is there" grep -q "need fixes\|need review" "$WORK/reports/bsod-test/win2k22-instancetype.txt"
reports --json bsod-test;  check "(f) not with --json" test "$RC" -eq 2
reports bsod-test vm1;     check "(f) not with a VM name" test "$RC" -eq 2
mv "$WORK/e-bin/oc" "$WORK/e-bin/oc-real"
printf '#!/bin/sh\ncase "$*" in "get vm -n"*) echo denied >&2; exit 1;; esac\nexec "%s" "$@"\n' "$WORK/e-bin/oc-real" > "$WORK/e-bin/oc"
chmod +x "$WORK/e-bin/oc"
reports bsod-test;         check "(f) a namespace that cannot be read is an error" test "$RC" -eq 1

echo
echo "=============================================="
echo " test_audit_failure_handling.sh: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "=============================================="
[ "$FAIL_COUNT" -eq 0 ]
