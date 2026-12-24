#!/usr/bin/env bash
#
# test_bash_json_output.sh
# -----------------------------------------------------------------------------
# Validates the --json and --json=ndjson output modes of cnv-win-bsod-audit.sh
# against known fixture scenarios. Ensures:
#   - Output is valid JSON (parseable by jq)
#   - Required top-level fields exist in single-doc mode
#   - Each finding object has the expected schema
#   - NDJSON mode emits one valid JSON per line with a summary trailer
#
# Uses the same mock-oc.sh + fixture infrastructure as test_bash_gates.sh.
# -----------------------------------------------------------------------------
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
AUDIT_SCRIPT="$REPO_ROOT/scripts/cnv-win-bsod-audit.sh"
FIXTURES_DIR="$SCRIPT_DIR/fixtures/gates"
NS="bsod-test"

PASS_COUNT=0
FAIL_COUNT=0

MOCK_BIN_DIR="$(mktemp -d)"
cp "$SCRIPT_DIR/mock-oc.sh" "$MOCK_BIN_DIR/oc"
chmod +x "$MOCK_BIN_DIR/oc"
cleanup() { rm -rf "$MOCK_BIN_DIR"; }
trap cleanup EXIT

run_json_test() {
  local scenario="$1" vm_name="$2" label="$3"
  shift 3
  local extra_args=("$@")

  local fixture_dir="$FIXTURES_DIR/$scenario"
  local guest_evidence_dir="$fixture_dir/no-such-guest-evidence"
  [ -d "$fixture_dir/guest-evidence" ] && guest_evidence_dir="$fixture_dir/guest-evidence"

  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_evidence_dir" \
        "$AUDIT_SCRIPT" "${extra_args[@]}" "$NS" "$vm_name" 2>&1)
  local rc=$?

  echo "$out"
  return $rc
}

assert_json_field() {
  local json="$1" field="$2" label="$3"
  if ! echo "$json" | jq -e "$field" >/dev/null 2>&1; then
    echo "FAIL: $label -- missing field: $field"
    FAIL_COUNT=$((FAIL_COUNT+1))
    return 1
  fi
  return 0
}

# --- Test: single-doc JSON output for good scenario ---
echo "=== Test: --json single-doc (good scenario) ==="
json_out=$(run_json_test good win2k22-good "json-good" --json)

if echo "$json_out" | jq . >/dev/null 2>&1; then
  echo "  valid JSON: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-good -- output is not valid JSON"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

assert_json_field "$json_out" '.version' "json-good .version" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.timestamp' "json-good .timestamp" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.cluster_scope' "json-good .cluster_scope" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.vms' "json-good .vms" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary' "json-good .summary" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.total_vms' "json-good .summary.total_vms" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.namespaces' "json-good .namespaces" && PASS_COUNT=$((PASS_COUNT+1))

# Check VM findings structure
vm_findings=$(echo "$json_out" | jq '.vms[0].findings // []')
finding_count=$(echo "$vm_findings" | jq 'length')
if [ "$finding_count" -gt 0 ]; then
  first_finding=$(echo "$vm_findings" | jq '.[0]')
  assert_json_field "$first_finding" '.gate' "json-good finding.gate" && PASS_COUNT=$((PASS_COUNT+1))
  assert_json_field "$first_finding" '.severity' "json-good finding.severity" && PASS_COUNT=$((PASS_COUNT+1))
  assert_json_field "$first_finding" '.message' "json-good finding.message" && PASS_COUNT=$((PASS_COUNT+1))
  assert_json_field "$first_finding" '.stop_code' "json-good finding.stop_code" && PASS_COUNT=$((PASS_COUNT+1))
else
  echo "  (no non-OK findings to validate schema -- skipping field checks)"
fi

# --- Test: single-doc JSON output for bad scenario ---
echo ""
echo "=== Test: --json single-doc (bad scenario) ==="
json_out=$(run_json_test bad win2k22-bad "json-bad" --json)

if echo "$json_out" | jq . >/dev/null 2>&1; then
  echo "  valid JSON: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-bad -- output is not valid JSON"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

fail_count=$(echo "$json_out" | jq '.summary.fail // 0')
if [ "$fail_count" -gt 0 ]; then
  echo "  summary.fail=$fail_count (expected > 0)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-bad -- expected summary.fail > 0, got $fail_count"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: NDJSON streaming output ---
echo ""
echo "=== Test: --json=ndjson (good scenario) ==="
ndjson_out=$(run_json_test good win2k22-good "ndjson-good" --json=ndjson)

ndjson_ok=1
while IFS= read -r line; do
  [ -z "$line" ] && continue
  if ! echo "$line" | jq . >/dev/null 2>&1; then
    echo "FAIL: ndjson-good -- invalid JSON line: $line"
    ndjson_ok=0
    break
  fi
done <<< "$ndjson_out"

if [ "$ndjson_ok" -eq 1 ]; then
  echo "  all lines valid JSON: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# Check for summary line
summary_line=$(echo "$ndjson_out" | grep '"type":"summary"' || echo "$ndjson_out" | jq -c 'select(.type == "summary")' 2>/dev/null || true)
if [ -n "$summary_line" ]; then
  echo "  summary line present: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: ndjson-good -- no summary line found"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: N3 -- summary.unknown / cluster_scope.unknown_count must not be
# dropped. "good" scenario has 5 [UNKN] lines total: 4 per-VM (Gate10
# multiqueue-unconfirmed + Gate15/16 evidence-absent + Gate27 "OCP version
# not identified" -- kcs_corrected_implementation Waves C/D added Gate27
# after this test's original 4/4/4 baseline of 3 per-VM + 1 cluster-scope)
# plus Gate20's cluster-scope UNKNOWN aggregate, so this also proves the
# field is not just present-but-zero. R-06 added the Gate 10 UNKNOWN:
# blockMultiQueue is unset on this fixture and the cluster API cannot read
# the running queue configuration, which previously WARNed as "implicit
# multiqueue". Verified directly against a live run of this fixture
# (summary.unknown=5, vm.unassessed_count=4, cluster_scope.unknown_count=1)
# after Waves B-D landed -- same drift class as .gitlab-ci.yml's
# smoke-fleet-exporter-image literal update. ---
echo ""
echo "=== Test: N3 -- unknown_count surfaced in --json doc mode (good scenario) ==="
json_out=$(run_json_test good win2k22-good "json-unknown" --json)

assert_json_field "$json_out" '.summary.unknown' "json-unknown .summary.unknown" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.cluster_scope.unknown_count' "json-unknown .cluster_scope.unknown_count" && PASS_COUNT=$((PASS_COUNT+1))

summary_unknown=$(echo "$json_out" | jq '.summary.unknown // -1')
if [ "$summary_unknown" -eq 5 ]; then
  echo "  summary.unknown=$summary_unknown (expected 5)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-unknown -- expected summary.unknown=5, got $summary_unknown"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: N3 -- same field must survive ndjson mode's summary line ---
echo ""
echo "=== Test: N3 -- unknown surfaced in --json=ndjson summary line (good scenario) ==="
ndjson_out=$(run_json_test good win2k22-good "ndjson-unknown" --json=ndjson)
ndjson_summary=$(echo "$ndjson_out" | jq -c 'select(.type == "summary")' 2>/dev/null || true)

if echo "$ndjson_summary" | jq -e '.unknown' >/dev/null 2>&1; then
  ndjson_unknown=$(echo "$ndjson_summary" | jq '.unknown')
  if [ "$ndjson_unknown" -eq 5 ]; then
    echo "  ndjson summary.unknown=$ndjson_unknown (expected 5)"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "FAIL: ndjson-unknown -- expected .unknown=5, got $ndjson_unknown"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
else
  echo "FAIL: ndjson-unknown -- summary line missing .unknown field"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: R-49 -- new additive summary fields (evidence_gap_count,
# qga_channel, deferred_counts) surface in --json doc mode. "good" is a
# single stopped VM with no guest-evidence dir: Gate 13 (QGA) is deferred
# (not OK/WARN, since QGA cannot report while stopped -- see gate-13.sh),
# and Gates 6/11/13 all defer for the same reason, so deferred_counts must
# carry all three gate numbers. evidence_gap_count=1 because Gates 15/16
# have no guest-evidence files for this VM either. Hand-verified against a
# live run of this fixture, same convention as the other exact-value
# assertions in this file (N3 above). ---
echo ""
echo "=== Test: R-49 -- evidence_gap_count/qga_channel/deferred_counts in --json doc mode (good scenario) ==="
json_out=$(run_json_test good win2k22-good "json-r49-doc" --json)

assert_json_field "$json_out" '.summary.evidence_gap_count' "json-r49-doc .summary.evidence_gap_count" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.qga_channel' "json-r49-doc .summary.qga_channel" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.qga_channel.ok' "json-r49-doc .summary.qga_channel.ok" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.qga_channel.warn' "json-r49-doc .summary.qga_channel.warn" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.qga_channel.deferred' "json-r49-doc .summary.qga_channel.deferred" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$json_out" '.summary.deferred_counts' "json-r49-doc .summary.deferred_counts" && PASS_COUNT=$((PASS_COUNT+1))

r49_evidence_gap=$(echo "$json_out" | jq '.summary.evidence_gap_count // -1')
if [ "$r49_evidence_gap" -eq 1 ]; then
  echo "  summary.evidence_gap_count=$r49_evidence_gap (expected 1)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-r49-doc -- expected summary.evidence_gap_count=1, got $r49_evidence_gap"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

r49_qga_deferred=$(echo "$json_out" | jq '.summary.qga_channel.deferred // -1')
r49_qga_ok=$(echo "$json_out" | jq '.summary.qga_channel.ok // -1')
r49_qga_warn=$(echo "$json_out" | jq '.summary.qga_channel.warn // -1')
if [ "$r49_qga_ok" -eq 0 ] && [ "$r49_qga_warn" -eq 0 ] && [ "$r49_qga_deferred" -eq 1 ]; then
  echo "  summary.qga_channel={ok:$r49_qga_ok,warn:$r49_qga_warn,deferred:$r49_qga_deferred} (expected ok:0,warn:0,deferred:1 -- stopped VM)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-r49-doc -- expected qga_channel={ok:0,warn:0,deferred:1}, got {ok:$r49_qga_ok,warn:$r49_qga_warn,deferred:$r49_qga_deferred}"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

r49_deferred_gate13=$(echo "$json_out" | jq '.summary.deferred_counts."13" // -1')
if [ "$r49_deferred_gate13" -eq 1 ]; then
  echo "  summary.deferred_counts.\"13\"=$r49_deferred_gate13 (expected 1)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-r49-doc -- expected summary.deferred_counts.\"13\"=1, got $r49_deferred_gate13"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: R-49 -- same three fields must survive ndjson mode's summary line ---
echo ""
echo "=== Test: R-49 -- evidence_gap_count/qga_channel/deferred_counts in --json=ndjson summary line (good scenario) ==="
ndjson_out=$(run_json_test good win2k22-good "ndjson-r49" --json=ndjson)
ndjson_summary=$(echo "$ndjson_out" | jq -c 'select(.type == "summary")' 2>/dev/null || true)

if echo "$ndjson_summary" | jq -e '.evidence_gap_count and .qga_channel and .deferred_counts' >/dev/null 2>&1; then
  echo "  all three fields present: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: ndjson-r49 -- summary line missing evidence_gap_count/qga_channel/deferred_counts"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

ndjson_qga_deferred=$(echo "$ndjson_summary" | jq '.qga_channel.deferred // -1')
if [ "$ndjson_qga_deferred" -eq 1 ]; then
  echo "  ndjson summary.qga_channel.deferred=$ndjson_qga_deferred (expected 1)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: ndjson-r49 -- expected .qga_channel.deferred=1, got $ndjson_qga_deferred"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: R-49 -- --cluster-scope-only early-exit path must carry the same
# three fields (all trivially zero/empty -- no per-VM loop ran), so a
# consumer never needs to special-case this JSON producer path. ---
echo ""
echo "=== Test: R-49 -- evidence_gap_count/qga_channel/deferred_counts under --cluster-scope-only ==="
cso_out=$(run_json_test good win2k22-good "json-r49-cso" --json --cluster-scope-only)

assert_json_field "$cso_out" '.summary.evidence_gap_count' "json-r49-cso .summary.evidence_gap_count" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$cso_out" '.summary.qga_channel' "json-r49-cso .summary.qga_channel" && PASS_COUNT=$((PASS_COUNT+1))
assert_json_field "$cso_out" '.summary.deferred_counts' "json-r49-cso .summary.deferred_counts" && PASS_COUNT=$((PASS_COUNT+1))

# --- Test: R-49 follow-up -- cluster_scope.fail_count/warn_count/unknown_count
# must stay scoped to cluster_scope.findings, independent of the per-VM loop.
# Found live on a real 20-VM/10-namespace fleet run: cluster_scope.findings
# listed exactly 4 cluster-scope findings (all WARN), yet
# cluster_scope.warn_count read 128 (the fleet grand total, byte-identical to
# summary.warn) and cluster_scope.unknown_count read 40 despite not one of
# the 4 listed findings being UNKNOWN -- the field had silently become an
# alias for the fleet-wide summary counters once the per-VM loop ran. "good"
# is a single-VM fixture with exactly one cluster-scope finding (Gate 20's
# UNKNOWN cluster aggregate) and the VM itself contributes further WARN/
# UNKNOWN findings on top, so this fixture reproduces the divergence with the
# smallest possible finding count. ---
echo ""
echo "=== Test: R-49 follow-up -- cluster_scope counts stay scoped to cluster_scope.findings (good scenario) ==="
json_out=$(run_json_test good win2k22-good "json-cluster-scope-counts" --json)

cs_fail=$(echo "$json_out" | jq '.cluster_scope.fail_count // -1')
cs_warn=$(echo "$json_out" | jq '.cluster_scope.warn_count // -1')
cs_unknown=$(echo "$json_out" | jq '.cluster_scope.unknown_count // -1')
cs_findings_len=$(echo "$json_out" | jq '.cluster_scope.findings | length')
summary_unknown=$(echo "$json_out" | jq '.summary.unknown // -1')

if [ "$((cs_fail + cs_warn + cs_unknown))" -eq "$cs_findings_len" ]; then
  echo "  cluster_scope.{fail,warn,unknown}_count sum ($((cs_fail + cs_warn + cs_unknown))) == cluster_scope.findings length ($cs_findings_len)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-cluster-scope-counts -- cluster_scope severity-count sum ($((cs_fail + cs_warn + cs_unknown))) != findings length ($cs_findings_len) -- counts leaked fleet-wide totals"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

if [ "$cs_unknown" -eq 1 ] && [ "$summary_unknown" -eq 5 ] && [ "$cs_unknown" -ne "$summary_unknown" ]; then
  echo "  cluster_scope.unknown_count=$cs_unknown, summary.unknown=$summary_unknown (correctly diverge -- cluster-scope vs fleet-wide)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-cluster-scope-counts -- expected cluster_scope.unknown_count=1 and summary.unknown=5 (diverging), got cluster_scope.unknown_count=$cs_unknown, summary.unknown=$summary_unknown"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Test: --json with --stop-code filtering ---
echo ""
echo "=== Test: --json with --stop-code 0x4E (good scenario) ==="
json_out=$(run_json_test good win2k22-good "json-stop-code" --json --stop-code 0x4E)

if echo "$json_out" | jq . >/dev/null 2>&1; then
  echo "  valid JSON with stop-code filter: yes"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: json-stop-code -- output is not valid JSON"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

echo
echo "=============================================="
echo " test_bash_json_output.sh: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "=============================================="
[ "$FAIL_COUNT" -eq 0 ]
