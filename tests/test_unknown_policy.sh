#!/usr/bin/env bash
# test_unknown_policy.sh -- which UNKNOWN results block:
#   - a check that failed (no permission, unreadable data): with --fail-on-unknown
#   - missing guest evidence: only with --require-guest-evidence
#   - anything else, and VMs whose OS is unidentified: never
# Also covers monitoring access from inside a pod.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PASSED=0 FAILED=0
check() {  # check <description> <command...>
  local desc="$1"; shift
  if "$@"; then echo "PASS: $desc"; PASSED=$((PASSED + 1))
  else echo "FAIL: $desc"; tail -8 <<<"${OUT:-}"; FAILED=$((FAILED + 1)); fi
}
has() { grep -qF -- "$1" <<<"$OUT"; }

mkdir -p "$WORK/bin" "$WORK/evidence/bsod-test/win2k22-good/guest"
cp tests/mock-oc.sh "$WORK/bin/oc"
printf '1.9.57\n' > "$WORK/evidence/bsod-test/win2k22-good/guest/virtio_version.txt"
printf '"DeviceName","DriverVersion"\n' > "$WORK/evidence/bsod-test/win2k22-good/guest/vmware_drv_list.csv"
cp -r tests/fixtures/gates/vmi-running "$WORK/fx"
echo 4.18.62 > "$WORK/fx/clusterversion.txt"

audit() {  # audit <evidence-dir> <args...> -- sets OUT and RC
  local evidence="$1"; shift
  OUT=$(PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/fx" MOCK_OC_FAIL_PATTERN="${DENY:-}" \
    BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 BSOD_OC_RETRIES=0 \
    BSOD_GUEST_EVIDENCE_DIR="$evidence" scripts/cnv-win-bsod-audit.sh --per-vm-only "$@" bsod-test win2k22-good 2>&1)
  RC=$?
}
exits() { [ "$RC" -eq "$1" ]; }

audit "$WORK/evidence" --fail-on-unknown
check "audit: with guest evidence nothing blocks" exits 0
audit "$WORK/none" --fail-on-unknown
check "audit: missing guest evidence does not block" exits 0
check "audit: ... but is still reported" has "NOT CHECKED"
audit "$WORK/none" --require-guest-evidence
check "audit: --require-guest-evidence blocks on it" exits 1
audit "$WORK/evidence" --require-guest-evidence
check "audit: --require-guest-evidence passes with evidence" exits 0
DENY='get nodes?( |$)' audit "$WORK/evidence" --fail-on-unknown --only-gate 9
check "audit: a denied read blocks" exits 1
DENY='get nodes?( |$)' audit "$WORK/evidence" --only-gate 9
check "audit: a denied read does not block without the option" exits 0
audit "$WORK/none" --json
reasons=$(jq -r '[.vms[].findings[] | select(.severity == "UNKNOWN") | .reason] | unique | join(" ")' <<<"$OUT" 2>/dev/null)
check "audit: JSON says why each check is UNKNOWN ($reasons)" grep -q 'guest-evidence' <<<"$reasons"
check "audit: JSON counts agree" jq -e '.vms[0] | .check_failed_count == 0 and .guest_evidence_missing_count > 0' <<<"$OUT" >/dev/null

cp "$WORK/fx/vm.json" "$WORK/vm.json"
jq '(if .items then .items[0] else . end) |= (.spec.template.spec.volumes[0] = {name: "rootdisk", dataVolume: {name: "c0"}})' \
  "$WORK/vm.json" > "$WORK/fx/vm.json"
DENY='get pv( |$)' audit "$WORK/none" --fail-on-unknown --only-gate 28 --verbose
check "Gate 28: a denied read never blocks" exits 0
check "Gate 28: ... but is reported" has "[UNKN] the list of persistent volumes could not be read"
cp "$WORK/vm.json" "$WORK/fx/vm.json"

# --- AMD microcode (Gate 8) -------------------------------------------------------
gate8() {  # <fixture microcode.txt> <BSOD_SKIP_MICROCODE_PROBE>
  local fx="$WORK/gate8"
  rm -rf "$fx"; cp -r tests/fixtures/gates/amd-family1a "$fx"; echo "$1" > "$fx/microcode.txt"
  OUT=$(PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$fx" BSOD_SKIP_MICROCODE_PROBE="$2" BSOD_OC_RETRIES=0 \
    scripts/cnv-win-bsod-audit.sh --only-gate 8 --fail-on-unknown --verbose bsod-test 2>&1)
  RC=$?
}
gate8 UNAVAILABLE 0
check "Gate 8: microcode that could not be read blocks" exits 1
check "Gate 8: ... and is not a warning" has "[UNKN] node worker-amd-fam1a"
gate8 UNAVAILABLE 1
check "Gate 8: a check that was turned off does not block" exits 0
check "Gate 8: ... but is reported" has "microcode probe skipped"

# --- 4 CPUs, driver version unknown (Gate 10) -------------------------------------
cp "$WORK/fx/vm.json" "$WORK/vm.json"
jq '(if .items then .items[0] else . end) |= (.spec.template.spec.domain.cpu = {cores: 4, sockets: 1, threads: 1})' \
  "$WORK/vm.json" > "$WORK/fx/vm.json"
audit "$WORK/none" --fail-on-unknown --only-gate 10 --verbose
check "Gate 10: an unknown driver version does not block" exits 0
check "Gate 10: ... but is reported" has "multiqueue is on (4 vCPUs)"
audit "$WORK/none" --require-guest-evidence --only-gate 10
check "Gate 10: it counts as missing guest evidence" exits 1
cp "$WORK/vm.json" "$WORK/fx/vm.json"

# --- every "not checked" message has a kind that someone chose ----------------------
# A plain unknown() blocks an unattended migration with --fail-on-unknown. A new
# message must be listed here, or use unknown_guest or unknown_info.
unlisted=$(python3 - <<'PY'
import glob, re
MAY_BLOCK = """could not be read from the cluster
the worker node list was unreadable
could not list VirtualMachines to assess alert coverage
OCP version could not be determined
cannot read VM
could not be read -- this namespace could not be audited
which could not be read (VM is stopped
could not be interpreted
has no collected CPU/kernel data
could not read microcode
unparseable microcode
the Prometheus query failed
the KubeVirt version could not be read""".splitlines()
for path in sorted(glob.glob("scripts/lib/gates/*.sh")) + ["scripts/cnv-win-bsod-audit.sh"]:
    text = re.sub(r"(?m)^\s*#.*$", "", open(path).read())
    for m in re.finditer(r'(?<![\w$-])(?<!--argjson )unknown "((?:\\.|[^"\\])*)', text):
        if not any(known in m.group(1) for known in MAY_BLOCK):
            print(f"{path}: {m.group(1)[:90]}")
    for m in re.finditer(r'emit_finding "UNKNOWN" "\d+"((?:[^\n]*\\\n)*[^\n]*)', text):
        if not re.search(r"(check-failed|guest-evidence|advisory)\s*$", m.group(1)):
            print(f"{path}: emit_finding without a kind")
PY
)
check "every message that can block is on the list" [ -z "$unlisted" ]
[ -n "$unlisted" ] && printf '%s\n' "$unlisted"

# --- plan gate, with a stub audit ------------------------------------------------
cp tests/stub-oc-fleet.sh "$WORK/bin/oc"
mkdir -p "$WORK/plans" "$WORK/stub/vm/ns" "$WORK/stub/cluster"
echo '{"spec":{"targetNamespace":"ns","vms":[{"name":"win1"}]}}' > "$WORK/plans/p.json"
record() {  # record <reason>
  jq -n --arg r "$1" '{summary: {}, vms: [{name: "win1", fail_count: 0, warn_count: 0, assessed_count: 3,
    unassessed_count: 1, check_failed_count: (if $r == "check-failed" then 1 else 0 end),
    guest_evidence_missing_count: (if $r == "guest-evidence" then 1 else 0 end),
    findings: [{severity: "UNKNOWN", reason: $r, message: "stub"}]}]}' > "$WORK/stub/vm/ns/win1.raw"
}
# The stub audit, with a cluster report that has the reasons.
cat > "$WORK/check.sh" <<STUB
#!/usr/bin/env bash
case " \$* " in *" --cluster-scope-only "*) cat "$WORK/cluster.json"; exit 0 ;; esac
exec bash "$PWD/tests/stub-bsod-check.sh" "\$@"
STUB
chmod +x "$WORK/check.sh"
cluster() {  # cluster <finding or nothing> <failed checks>
  jq -n --argjson f "[$1]" --argjson n "$2" '{summary: {}, vms: [], cluster_scope: {fail_count: 0, warn_count: 0,
    unknown_count: ($f | length), check_failed_count: $n, findings: $f}}' > "$WORK/cluster.json"
}
cluster "" 0
gate() {
  OUT=$(PATH="$WORK/bin:$PATH" STUB_PLAN_NAMES=p STUB_PLAN_DIR="$WORK/plans" STUB_FIXTURES_DIR="$WORK/stub" \
    BSOD_CHECK_CMD="$WORK/check.sh" scripts/cnv-mtv-plan-gate.sh p --json "$WORK/gate.json" "$@" 2>&1)
  RC=$?
}
verdict() { [ "$(jq -r .verdict "$WORK/gate.json")" = "$1" ] && [ "$RC" -eq "$2" ]; }

record guest-evidence
gate --fail-on-unknown; check "gate: missing guest evidence is WARN" verdict WARN 0
check "gate: ... and says so" has "could not be completed"
gate --require-guest-evidence; check "gate: --require-guest-evidence blocks" verdict FAIL 1
check "gate: ... and says why" has "Guest files are missing for 1 VM"
record check-failed
gate --fail-on-unknown; check "gate: a failed check blocks" verdict FAIL 1
gate; check "gate: a failed check is WARN without the option" verdict WARN 0
record not-identified
gate --fail-on-unknown --require-guest-evidence; check "gate: an unidentified VM never blocks" verdict WARN 0
record advisory
gate --fail-on-unknown --require-guest-evidence; check "gate: an advisory never blocks" verdict WARN 0

record guest-evidence
cluster '{"severity": "UNKNOWN", "reason": "check-failed", "title": "nodes could not be read"}' 1
gate --fail-on-unknown; check "gate: a failed cluster check blocks" verdict FAIL 1
cluster '{"severity": "UNKNOWN", "reason": "advisory", "title": "CPU family label missing"}' 0
gate --fail-on-unknown; check "gate: a cluster advisory does not block" verdict WARN 0

# --- monitoring from inside a pod --------------------------------------------------
cat > "$WORK/bin/oc" <<'STUB'
#!/usr/bin/env bash
# In a pod, oc returns the service account's own token (seen on OCP 4.18).
[ "$1 $2" = "whoami -t" ] && { echo pod-token; exit 0; }
exit 1
STUB
cat > "$WORK/bin/curl" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$WORK/curl-args"
for a; do case "\$a" in @*) cat "\${a#@}" > "$WORK/curl-headers" ;; esac; done
echo '{"status":"success","data":{"result":[{"metric":{},"value":[0,"7"]}]}}'
STUB
chmod +x "$WORK/bin/oc" "$WORK/bin/curl"
mkdir "$WORK/sa"; echo pod-token > "$WORK/sa/token"; echo CA > "$WORK/sa/service-ca.crt"
OUT=$(PATH="$WORK/bin:$PATH" BSOD_SA_DIR="$WORK/sa" bash -c \
  'source scripts/lib/prom-query.sh; pq_scalar "vector(7)"; echo " ${PQ_UNAVAILABLE_REASON:-}"; pq_cleanup' 2>&1)
check "pod: the query works with the service account" has "7"
check "pod: it uses the service account's token" grep -q 'Bearer pod-token' "$WORK/curl-headers"
check "pod: it uses the internal service" grep -q 'thanos-querier.openshift-monitoring.svc:9091' "$WORK/curl-args"
check "pod: cleanup keeps the pod's own CA file" test -s "$WORK/sa/service-ca.crt"

echo "test_unknown_policy.sh: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
