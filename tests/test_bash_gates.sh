#!/usr/bin/env bash
#
# test_bash_gates.sh
# -----------------------------------------------------------------------------
# Fixture-driven regression harness for scripts/cnv-win-bsod-audit.sh's gate
# logic. Runs entirely offline: `oc` is replaced with mock-oc.sh, which serves
# static JSON fixtures from tests/fixtures/gates/<scenario>/ instead of
# talking to a live OCP cluster. This lets the bash gate PASS/WARN/FAIL
# decision logic be regression-tested in CI without cluster credentials
# (previously only exercised live via tests/bsod-test-vms.yaml against a real
# cluster -- see tests/README.md).
#
# Each fixture scenario is one VM spec (+ optional VMI/nodes) with a hand
# -verified expected [FAIL]/[WARN] line count and exit code (derived by
# reading the gate logic in scripts/cnv-win-bsod-audit.sh directly -- see the
# per-scenario comments below run_case calls). BSOD_SKIP_MICROCODE_PROBE=1 is
# always set so Gate 8 never shells out to `oc debug` (mock-oc.sh does not
# implement it).
#
# Usage: tests/test_bash_gates.sh
# Exit code: 0 if every case matches its expected FAIL/WARN/exit, else 1.
# -----------------------------------------------------------------------------
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
AUDIT_SCRIPT="$REPO_ROOT/scripts/cnv-win-bsod-audit.sh"
FIXTURES_DIR="$SCRIPT_DIR/fixtures/gates"
NS="bsod-test"

if [ ! -x "$AUDIT_SCRIPT" ]; then
  echo "FAIL: $AUDIT_SCRIPT not found or not executable"
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "FAIL: jq is required (cnv-win-bsod-audit.sh depends on it)"
  exit 1
fi

PASS_COUNT=0
FAIL_COUNT=0

# Isolated PATH dir containing only our mock `oc` -- never shadows/mutates a
# real `oc` that might also be on PATH.
MOCK_BIN_DIR="$(mktemp -d)"
cp "$SCRIPT_DIR/mock-oc.sh" "$MOCK_BIN_DIR/oc"
chmod +x "$MOCK_BIN_DIR/oc"
cleanup() { rm -rf "$MOCK_BIN_DIR"; }
trap cleanup EXIT

# run_case <scenario> <vm> <expect_fail> <expect_warn> <expect_exit> [expect_unknown] [flags...]
# expect_unknown counts [UNKN] lines -- gates that could not be evaluated because
# required evidence was absent. Defaults to 0. It is asserted separately from
# WARN on purpose: "we found a risk" and "we could not look" must never be
# allowed to substitute for one another in a migration gate.
run_case() {
  local scenario="$1" vm_name="$2" expect_fail="$3" expect_warn="$4" expect_exit="$5"
  shift 5
  local expect_unknown=0
  if [ "${1:-}" -eq "${1:-}" ] 2>/dev/null; then expect_unknown="$1"; shift; fi
  local extra_args=("$@")

  local fixture_dir="$FIXTURES_DIR/$scenario"
  if [ ! -f "$fixture_dir/vm.json" ]; then
    echo "FAIL: $scenario -- missing fixture $fixture_dir/vm.json"
    FAIL_COUNT=$((FAIL_COUNT+1))
    return
  fi

  local label="$scenario"
  [ "${#extra_args[@]}" -gt 0 ] && label="$scenario (${extra_args[*]})"

  # Determine guest evidence dir (for Gate 15/16 testing)
  local guest_evidence_dir="$fixture_dir/no-such-guest-evidence"
  if [ -d "$fixture_dir/guest-evidence" ]; then
    guest_evidence_dir="$fixture_dir/guest-evidence"
  fi

  # H3: a scenario may declare `oc` calls that must FAIL, via a fail-pattern
  # file. Used by the api-unavailable scenario to prove an unreadable cluster
  # never yields a passing verdict.
  local fail_pattern=""
  if [ -f "$fixture_dir/oc-fail-pattern.txt" ]; then
    fail_pattern=$(head -1 "$fixture_dir/oc-fail-pattern.txt")
  fi

  local out actual_exit
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        MOCK_OC_FAIL_PATTERN="$fail_pattern" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_evidence_dir" \
        "$AUDIT_SCRIPT" --verbose "${extra_args[@]}" "$NS" "$vm_name" 2>&1)
  actual_exit=$?

  # H3 invariant (TOTAL outage only): if literally every `oc` call failed, no
  # check has any evidence, so NOT ONE may report a pass. Before v0.16.0 this
  # produced exit 0 and six `[ OK ]` verdicts.
  #
  # Deliberately NOT applied to partial outages: when `oc get vm` succeeds but
  # cluster-scoped reads are denied, per-VM checks that read only the VM's own
  # spec (boot-disk bus, machine type, hyperv block...) remain legitimately
  # assessable and SHOULD still pass. For those scenarios the fixture supplies
  # must-not-contain.txt naming the specific conclusions that would be
  # unfounded.
  if [ "$fail_pattern" = ".*" ]; then
    local leaked_ok
    leaked_ok=$(grep -c '\[ OK \]' <<<"$out" || true)
    if [ "$leaked_ok" -ne 0 ]; then
      echo "FAIL: $label -- API fully unreadable but $leaked_ok [ OK ] verdict(s) emitted:"
      grep '\[ OK \]' <<<"$out" | sed 's/^/        /'
      FAIL_COUNT=$((FAIL_COUNT+1))
      return
    fi
  fi

  # Per-scenario forbidden conclusions: verdicts that would be unfounded given
  # what this scenario made unreadable.
  if [ -f "$fixture_dir/must-not-contain.txt" ]; then
    local _bad_line _violated=0
    while IFS= read -r _bad_line; do
      [ -z "$_bad_line" ] && continue
      if grep -qF "$_bad_line" <<<"$out"; then
        echo "FAIL: $label -- emitted a conclusion its evidence cannot support:"
        echo "        $(grep -F "$_bad_line" <<<"$out" | head -1)"
        _violated=1
      fi
    done < "$fixture_dir/must-not-contain.txt"
    if [ "$_violated" -eq 1 ]; then
      FAIL_COUNT=$((FAIL_COUNT+1))
      return
    fi
  fi

  local actual_fail actual_warn actual_unknown
  actual_fail=$(grep -c '\[FAIL\]' <<<"$out" || true)
  actual_warn=$(grep -c '\[WARN\]' <<<"$out" || true)
  actual_unknown=$(grep -c '\[UNKN\]' <<<"$out" || true)

  local ok=1
  if [ "$actual_fail" -ne "$expect_fail" ]; then
    echo "FAIL: $label -- expected $expect_fail [FAIL] line(s), got $actual_fail"
    ok=0
  fi
  if [ "$actual_warn" -ne "$expect_warn" ]; then
    echo "FAIL: $label -- expected $expect_warn [WARN] line(s), got $actual_warn"
    ok=0
  fi
  if [ "$actual_unknown" -ne "$expect_unknown" ]; then
    echo "FAIL: $label -- expected $expect_unknown [UNKN] line(s), got $actual_unknown"
    ok=0
  fi
  if [ "$actual_exit" -ne "$expect_exit" ]; then
    echo "FAIL: $label -- expected exit code $expect_exit, got $actual_exit"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label (FAIL=$actual_fail WARN=$actual_warn UNKN=$actual_unknown exit=$actual_exit)"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label ----"
    echo "$out"
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}

# run_case_json <scenario> <vm> <expect_exit> <expect_tier> <expect_fail_count> <expect_warn_count> [extra_args...]
# like run_case but validates JSON output is parseable. expect_tier/
# expect_fail_count/expect_warn_count are vm_record's own tier/fail_count/
# warn_count fields (R-27 Phase 2) -- exact values, hand-verified against a
# live run of this fixture; a regression here would ship silently, since
# scripts/cnv-bsod-fleet-exporter.sh reads exactly these fields for
# bsod_vm_risk_tier/bsod_vm_finding_count.
run_case_json() {
  local scenario="$1" vm_name="$2" expect_exit="$3" expect_tier="$4" \
        expect_fail_count="$5" expect_warn_count="$6"
  shift 6
  local extra_args=("$@")

  local fixture_dir="$FIXTURES_DIR/$scenario"
  local label="$scenario (--json ${extra_args[*]:-})"

  local guest_evidence_dir="$fixture_dir/no-such-guest-evidence"
  if [ -d "$fixture_dir/guest-evidence" ]; then
    guest_evidence_dir="$fixture_dir/guest-evidence"
  fi

  local out actual_exit
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_evidence_dir" \
        "$AUDIT_SCRIPT" --json "${extra_args[@]}" "$NS" "$vm_name" 2>&1)
  actual_exit=$?

  local ok=1
  if [ "$actual_exit" -ne "$expect_exit" ]; then
    echo "FAIL: $label -- expected exit code $expect_exit, got $actual_exit"
    ok=0
  fi
  # Validate JSON
  if ! echo "$out" | jq . >/dev/null 2>&1; then
    echo "FAIL: $label -- output is not valid JSON"
    ok=0
  fi
  # Check required fields
  if ! echo "$out" | jq -e '.version' >/dev/null 2>&1; then
    echo "FAIL: $label -- missing .version field"
    ok=0
  fi
  if ! echo "$out" | jq -e '.summary' >/dev/null 2>&1; then
    echo "FAIL: $label -- missing .summary field"
    ok=0
  fi
  # Issue K (R-21 follow-through): evidence completeness must be present and
  # in-range at both the fleet-summary and per-VM levels, and every VM record
  # must carry an unassessed_count alongside it. A regression here would ship
  # silently -- scripts/cnv-bsod-fleet-exporter.sh reads exactly these
  # fields and would start serving stale/zero metrics with no error anywhere.
  if ! echo "$out" | jq -e '.summary.evidence_completeness_pct | numbers and (. >= 0 and . <= 100)' >/dev/null 2>&1; then
    echo "FAIL: $label -- .summary.evidence_completeness_pct missing or out of [0,100] range"
    ok=0
  fi
  if ! echo "$out" | jq -e '.vms[0].evidence_completeness | numbers and (. >= 0 and . <= 100)' >/dev/null 2>&1; then
    echo "FAIL: $label -- .vms[0].evidence_completeness missing or out of [0,100] range"
    ok=0
  fi
  if ! echo "$out" | jq -e '.vms[0].unassessed_count | numbers and (. >= 0)' >/dev/null 2>&1; then
    echo "FAIL: $label -- .vms[0].unassessed_count missing or negative"
    ok=0
  fi
  # R-27 Phase 2 (Issue K): tier/fail_count/warn_count are the exporter's
  # bsod_vm_risk_tier/bsod_vm_finding_count source fields -- assert both
  # presence/vocabulary AND the exact expected values, not just "is a number".
  local actual_tier actual_fail_count actual_warn_count
  actual_tier=$(echo "$out" | jq -r '.vms[0].tier // "MISSING"')
  actual_fail_count=$(echo "$out" | jq -r '.vms[0].fail_count // "MISSING"')
  actual_warn_count=$(echo "$out" | jq -r '.vms[0].warn_count // "MISSING"')
  case "$actual_tier" in
    PASS|CRITICAL|HIGH|MEDIUM|LOW) ;;
    *)
      echo "FAIL: $label -- .vms[0].tier '$actual_tier' is not one of PASS|CRITICAL|HIGH|MEDIUM|LOW (risk_tier()'s only possible outputs)"
      ok=0
      ;;
  esac
  if [ "$actual_tier" != "$expect_tier" ]; then
    echo "FAIL: $label -- expected .vms[0].tier '$expect_tier', got '$actual_tier'"
    ok=0
  fi
  if [ "$actual_fail_count" != "$expect_fail_count" ]; then
    echo "FAIL: $label -- expected .vms[0].fail_count $expect_fail_count, got $actual_fail_count"
    ok=0
  fi
  if [ "$actual_warn_count" != "$expect_warn_count" ]; then
    echo "FAIL: $label -- expected .vms[0].warn_count $expect_warn_count, got $actual_warn_count"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label (exit=$actual_exit, valid JSON)"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label ----"
    echo "$out" | head -20
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}

#           scenario         vm name          FAIL WARN EXIT  [extra args]

# win2k22-good (tests/bsod-test-vms.yaml VM 3) on 2 Intel/no-AMD nodes with
# consistent TSC. Gate10 WARNs (2 vCPUs + virtio disk => multiqueue on,
# guest driver unconfirmed), Gate15 WARNs (no guest evidence dir), and Gate16
# WARNs (phantom NIC status unknown) are expected even for an otherwise
# well-configured VM -- both require guest-side confirmation.
run_case good win2k22-good 0 1 0 4

# An old driver on 4.18 is a normal Gate 15 warning: newer images exist (see README.md there).
#
# This scenario was previously UNREACHABLE in the gate tests. Only 7 fixtures
# carry clusterversion.txt at all, so STREAM/STREAM_MAX were empty everywhere
# and driver-verdict.sh's ceiling branch never fired -- the scoring change was
# covered by the shared vectors but never end to end.
#
# OCP 4.18.26 -> el9_4 (ceiling 1.9.46) with a guest reporting exactly 1.9.46.
# Same shape as `good` otherwise, and the ceiling WARN replaces `good`'s
# Gate 15 UNKNOWN -- guest evidence now exists, so that check is assessed. Gate 10 warns
# too: 2 vCPUs, virtio disk, and 1.9.46 lacks the multiqueue fix.
run_case stream-capped-el9-4 win2k22-good 0 3 0 0

# win2k22-bad (tests/bsod-test-vms.yaml VM 7): sata boot disk (Gate1), e1000e
# NIC (Gate3), unset cpu.model (Gate4), no hyperv block (Gate5),
# evictionStrategy=None (Gate6, hard FAIL), plus the always-on Gate15 and
# Gate16 guest-evidence UNKNs. Same no-AMD node fixture.
# Gate 14 does NOT warn on sockets=4 here: L-15 made the 2-socket cap
# Desktop-edition-only. Windows Server 2022 is licensed per physical core with
# no socket cap, so a 4-socket Server VM is a legitimate topology; the old
# unconditional WARN was a false positive on every multi-socket Server guest.
# wave-c-sata: Gate 25 adds a 5th WARN -- the SAME sata rootdisk also fires
# the SATA-bus latency finding (KCS-7144736) independently of Gate 1's 0x7B
# staging-risk finding on that disk; a SATA boot disk legitimately produces
# BOTH findings at once.
run_case bad            win2k22-bad       1 5 1 3

# L-15 positive case: the Desktop-edition socket cap must still fire. Same clean
# spec as `good` but os=windows11 with sockets=4. Gate14 WARNs (Desktop 10/11
# hard-caps at 2 sockets, so 2 of the 4 vCPUs are silently unused) and Gate10
# WARNs (4 vCPUs + virtio disk => multiqueue on). Paired with the `bad`
# case above, this pins BOTH sides of the edition branch: without it, deleting
# the Desktop check entirely would still leave the suite green.
run_case desktop-oversocket win11-oversocket 0 2 0 4

# Master remediation plan (Phase 3): Windows-VM detection extended to
# Win7/8.1/XP. This VM has NO vm.kubevirt.io/os annotation/label, no
# template label, and no hyperv block -- the ONLY thing that can identify it
# as Windows is the new "xp" name-fallback suffix word added to
# _WIN_NAME_RE's jq mirror (winxp-legacy wasn't detected at all before this
# change: "win" followed immediately by the letter "x" doesn't match the
# pattern's bare [^a-z]/[0-9]/$ terminator). If this scenario is reached at
# all (i.e. it doesn't silently disappear from the audit), detection works.
# Gate20 (cluster-scope) WARNs (no OS annotation => alert-invisible), the
# per-VM "OS not annotated" WARN fires, Gate5 WARNs (no hyperv block), Gate10
# WARNs (virtio-blk + multi-vCPU => multiqueue on), Gate21 WARNs (master
# remediation plan Phase 4: virtio boot disk + no virtio-win containerDisk
# ever attached, matching this VM's real bsod-test-vms.yaml definition), PLUS
# (Issue I) Gate20's new PER-VM component WARNs a second time for the exact
# same underlying gap -- the cluster-scope block reports the fleet-wide
# aggregate, the per-VM block now also puts the finding on this VM's own
# verdict line so it isn't only visible via a separate list, per Issue I's
# acceptance criteria. Plus the always-on Gate15/Gate16/Gate20-OCP-version
# UNKNs.
run_case legacy-client-name-fallback winxp-legacy 0 6 0 4

# Master remediation plan (Phase 3): win7-oversocket carries os="win7" (the
# new win7 alternative in the OS-hint jq regex) and sockets=4. This also
# regression-tests the companion Gate14 fix in the SAME phase: the
# Desktop-vs-Server edition classifier previously only recognized
# win10/win11 as Desktop editions, so a legacy-client VM with >2 sockets
# fell into the "unknown edition" WARN branch instead of correctly getting
# the Desktop 2-socket-cap WARN. Gate14 must now WARN with the SAME message
# desktop-oversocket gets (not the unknown-edition text). Gate10 WARNs (4
# vCPUs + virtio disk => multiqueue on). N-06 (Wave 7, R-47): Gate15's
# new evaluate_guest_os_driver_compatibility also WARNs for os="win7" now
# (KCS 4234591 -- Windows 7 is not a Red Hat Certified OpenShift
# Virtualization guest OS at all, independent of the socket-count finding
# above), so this scenario went from 1 WARN to 2. Plus Gate15's OWN
# "guest_ver not available" UNKN and Gate16/Gate20-OCP UNKNs as usual.
run_case legacy-client-oversocket win7-oversocket 0 3 0 4

# wave-b-win2k8: KCS-7149435 (Server 2008 SHA-2 code-signing), a sub-check of
# Gate 15, not a new gate number (same non-selectable-sub-verdict pattern as
# Gate 22's "at_stream_max" branch). 1 socket/1 vCPU, sata boot disk (so Gate
# 21 PASSes cleanly), no hyperv block (Gate 5 WARNs), cpu.model: host-model
# (Gate 4 WARNs), os="win2k8" (Gate 15's pre-existing
# evaluate_guest_os_driver_compatibility ALSO WARNs unconditionally -- win2k8
# is "Known to run"/EOL per KCS 4234591, independent of this NT-6.0-specific
# check). Baseline (no guest evidence at all): 5 WARN (Gate1 boot-disk-bus
# staging risk, Gate4 host-model, Gate5 no-hyperv, Gate15 OS-incompat, and
# wave-c-sata's Gate25 SATA-bus-latency finding on the SAME sata rootdisk --
# independent of Gate 1's 0x7B finding on it), 4 UNKN (cluster-scope
# OCP-version, Gate15 driver-version, Gate15's OWN new KB4474419-probe-never-
# ran, Gate16 phantom-NIC -- guest dir fully absent, not merely missing a
# file).
run_case win2k8-sha2-unknown win2k8-sha2-unknown 0 5 0 4

# Same VM, but guest-evidence dir exists with KB4474419Status.txt confirming
# ABSENT -- the new sub-check promotes from UNKN to WARN (6 WARN now,
# including wave-c-sata's Gate25 SATA-bus-latency finding), and phantom-NIC
# drops its UNKN (guest dir present, CSV simply absent -> "checked, found
# none" -> OK per the documented Gate-16 pitfall), leaving the cluster-scope
# OCP version, Gate15 (no virtio_version.txt), Gate16 (no vmware_drv_list.csv, so
# running VMware drivers were not checked) and Gate27.
run_case win2k8-sha2-absent win2k8-sha2-absent 0 6 0 3

# Same VM, KB4474419Status.txt confirms PRESENT -- the new sub-check is a
# silent OK, so WARN stays at the 5-WARN baseline (OS-incompat still fires;
# that is a SEPARATE, broader axis this probe cannot clear). UNKN is the same
# as in the absent case.
run_case win2k8-sha2-present win2k8-sha2-present 0 5 0 3

# Negative control: os="win2k8r2" (Server 2008 R2, NT 6.1) must NEVER trigger
# KCS-7149435 -- that kernel already has native SHA-2 code-signing support.
# No guest evidence at all, so this is identical in shape to the plain
# win2k8-sha2-unknown baseline MINUS the new sub-check's own UNKN (3 UNKN:
# cluster-scope, Gate15 driver-version, Gate16 phantom-NIC). The pre-existing
# OS-incompat WARN still fires (win2k8r2 still matches the COMBINED win2k8
# os_support token in shared/virtio-win-guest-os-support.json -- a deliberately
# different, broader question than this NT-6.0-only check answers). Also
# carries wave-c-sata's Gate25 SATA-bus-latency WARN on the same sata rootdisk.
run_case win2k8r2-sha2-notapplicable win2k8r2-sha2-notapplicable 0 5 0 3

# wave-c-gate24 (KCS-7147022 AMD hv-tlbflush). All 6 scenarios share the same
# heterogeneous-cpu/vm.json baseline (reenlightenment hyperv feature, single
# node, no tsc-frequency label) -- every one of them carries a baseline 1 WARN
# from Gate 12 (TSC frequency: no scheduling labels + 1 Windows VM using
# Reenlightenment -- LiveMigratable=False) that is UNRELATED to Gate 24 and
# verified present in every one of these fixtures individually. Counts were
# captured by running cnv-win-bsod-audit.sh directly against each fixture
# (not hand-predicted) and confirmed deterministic across two runs.
#
# Below-floor AMD kernel (5.14.0-570.100.1.el9_6, floor is
# 5.14.0-570.137.1.el9_6), tlbflush enabled (default {}) -> Gate 24 WARN on
# top of the Gate 12 baseline = 2 WARN. 6 UNKN: cluster-scope OCP-version,
# Gate 8 (AMD microcode -- family unknown, no cpu-family/host-model-cpu
# label), Gate 10 (multiqueue), Gate 15 (driver version), Gate 16
# (phantom-NIC), and Gate 26 (BSOD_SKIP_PROM_QUERY=1 in the test harness).
run_case amd-tlbflush-below-floor amd-tlbflush-below-floor 0 3 0 6

# Same AMD node, kernel EXACTLY AT the fix floor -> Gate 24 OK, so only the
# Gate 12 baseline WARN remains. Same 6 UNKN as below-floor (same AMD node
# shape, same missing evidence).
run_case amd-tlbflush-above-floor amd-tlbflush-above-floor 0 2 0 6

# Below-floor AMD kernel again, but tlbflush EXPLICITLY disabled
# ({"enabled": false}) -- the KCS-7147022 workaround already applied -> Gate
# 24 OK ("workaround already applied"), not a WARN. Proves the three-state
# hyperv parser (parsers/hyperv_features.py / _F[24] in the bash field
# extraction) correctly distinguishes "disabled" from "absent"/"enabled" --
# a bare hyperv-block-presence test would have missed this. Same 6 UNKN.
run_case amd-tlbflush-disabled amd-tlbflush-disabled 0 2 0 6

# Intel node (not AMD at all) -- KCS-7147022 does not apply, Gate 24 OK
# regardless of kernel version or tlbflush state. Only the Gate 12 baseline
# WARN remains. 5 UNKN (one fewer than the AMD fixtures: Gate 8 does not
# UNKN on a non-AMD node at all, since KCS-7132511 is AMD-only; Gate 26's
# own UNKN still applies since it is not AMD-specific).
run_case amd-tlbflush-intel amd-tlbflush-intel 0 2 0 5

# AMD node on an el8_6 kernel stream (no published KCS-7147022 floor) AND an
# OCP version (4.18.20) whose minor (4.18) is also not in the published
# ocp_zstream_floors map -- neither precedence tier can resolve a verdict,
# so Gate 24 itself UNKNOWNs (does NOT silently PASS an unlisted platform).
# 7 UNKN = the 6-UNKN AMD baseline + Gate 24's own UNKN.
run_case amd-tlbflush-unpublished amd-tlbflush-unpublished 0 2 0 7

# Stopped VM (runStrategy: Halted, no vmi.json) on the SAME below-floor AMD
# node -- Gate 24 defers (stopped-VM deferred-PASS idiom, mirrors Gate
# 6/_grade_live_migrate): there is no scheduled node to evaluate while
# stopped, so this is "inapplicable right now", not "unmeasured". Only the
# Gate 12 baseline WARN remains (the Reenlightenment check does not require
# a running VMI). 4 UNKN -- one fewer than the running-AMD fixtures because
# Gate 8s per-VM AMD-microcode sub-verdict does not fire for a stopped VM.
run_case amd-tlbflush-stopped amd-tlbflush-stopped 0 2 0 4

# wave-c-sata (KCS-7144736, Gate 25): same win2k22-good baseline (host-model
# WARN from Gate 4) plus a genuine, non-cdrom data disk on the SATA bus
# (datadisk1) -- boot disk stays virtio so Gate 1 PASSes cleanly, isolating
# Gate 25's OWN finding from Gate 1's boot-disk-staging finding (the
# combined case is covered by the `bad`/win2k8-sha2-* fixtures, where the
# BOOT disk itself is sata and both gates fire on the SAME disk). The
# existing virtio-win driver-source cdrom (also on sata, per
# tests/fixtures/gates/good) must NOT be counted -- confirms the
# VMDisk.device_type cdrom exclusion end-to-end, not just at the Python unit
# level. 2 WARN (Gate4 host-model, Gate25 SATA data disk), 4 UNKN
# (cluster-scope OCP-version, Gate10 multiqueue, Gate15 driver-version,
# Gate16 phantom-NIC).
run_case sata-data-disk win2k22-sata-data-disk 0 2 0 4

# Master remediation plan (Phase 4): new Gate 21 (virtio-win driver-source-
# attached) isolated scenario. Otherwise identical to win2k22-good (Gate10
# WARNs on 2 vCPUs + virtio disk => multiqueue on) but with NO
# virtiocontainerdisk (or any other virtio-win-named) volume attached at
# all -- Gate21 WARNs since no guest evidence confirms a driver is already
# installed either. Gate15/Gate16/Gate20-OCP-version UNKN as usual.
run_case no-driver-source win2k22-no-driver-source 0 2 0 4

# wave-d-known-bad: Gate 21 extension (KCS-7118237). The attached
# virtiocontainerdisk's image digest matches shared/virtio-win-known-bad-
# images.json's single entry, and os_hint is "win2025" -- the article's own
# reported symptom -- so this must WARN in addition to Gate 21's normal
# source-attached PASS (a source IS attached, so the base Gate 21 check
# PASSes; only the known-bad-image sub-check fires). 2 WARN = this finding +
# Gate 4's usual host-model WARN (same as every other host-model=host-model
# fixture cloned from win2k22-good). 5 UNKN = 1 cluster-scope (OCP version /
# kube-state-metrics node-label check) + 4 per-VM: Gate 10 (blockMultiQueue
# unconfirmed), Gate 15 (no guest driver-version evidence), Gate 16 (no
# phantom-NIC evidence), Gate 27 (OCP version not identified).
run_case known-bad-image win2025-known-bad-image 0 2 0 4

# R-49: identical fixture, but with a running VMI added (guestOSInfo
# populated, LiveMigratable=True) to exercise Gate 21's vmi_exists-aware
# softened wording branch. Same WARN count (severity is unchanged -- only the
# wording differs) but +2 UNKNOWN vs the stopped scenario above: Gate 11's
# "storage latency NOT measured" UNKNOWN (newly reachable once a PVC-backed
# VM has a running VMI to query against, the SAME delta `good` -> `vmi-running`
# already established) plus Gate 26's "storage fabric stall NOT measured"
# UNKNOWN (also only reachable once a VM is running, with a scheduled node to
# evaluate; BSOD_SKIP_PROM_QUERY=1 in the test harness always UNKNOWNs it).
# The wording assertion itself (softened vs original text) lives in
# run_gate21_running_vm_wording_case() below, since run_case only checks
# FAIL/WARN/UNKNOWN counts and exit code, not message text.
run_case no-driver-source-running win2k22-no-driver-source 0 2 0 6

# win2k22-good VM against a single AMD node with no cpu-family label. Gate8's
# "unknown family" branch emits [UNKN] (H-8 + Phase 2): AMD nodes are present
# but Family 1Ah can be neither ruled in nor out, so reporting [ OK ] would
# clear a KCS-7132511 (0x4E) risk on evidence that was never collected -- and
# reporting [WARN] would overstate it as a found risk. Per-VM Gate9 WARNs
# (arch-capabilities not disabled) plus Gate10/Gate15/Gate16 as in `good`.
#
# v0.17.0 (F3): cluster-scope Gate9's "AMD nodes present" line was downgraded
# warn()->info() -- it was a redundant pointer to this same per-VM check, so
# it could never itself be resolved (every AMD fleet has AMD nodes by
# definition). WARN count here drops from 3 to 2 (cluster line no longer
# counts); the per-VM Gate9 WARN below is completely unaffected.
#
# wave-a-arch-cap: this fixture's VM carries vm.kubevirt.io/os=windows2k22 --
# a positively identified guest that is NOT Server 2025/Windows 11, so
# KCS-7125237's own Issue scope means Gate9's arch-capabilities finding is now
# [ OK ] instead of [WARN] even with arch-capabilities left enabled. WARN
# drops from 2 to 1 (the per-VM Gate9 WARN is gone; a different WARN remains).
run_case amd-nodes win2k22-good 0 1 0 5

# Same fixture as amd-nodes, but --strict promotes warn_strict()-guarded
# per-VM findings to FAILs. Gate15/Gate16 use plain warn() and are NOT
# promoted. Gate8's unknown-family [UNKN] is likewise unaffected by --strict:
# --strict promotes known risks, it cannot manufacture evidence that was
# never collected.
#
# v0.17.0 (F3): WARN count here drops from 1 to 0 -- the cluster Gate9 line
# that used to be the sole surviving (non-promoted) WARN under --strict is
# now info(), not warn(), so it was never eligible for promotion or counting
# in the first place. FAIL=2 and exit=1 are unaffected.
#
# wave-a-arch-cap: Gate9's arch-capabilities finding (the only warn_strict()
# -guarded finding this fixture triggers) is now [ OK ], not [WARN], so there
# is nothing left to promote under --strict -- FAIL drops from 1 to 0 and
# exit from 1 to 0. The remaining WARN (non-promotable) is unaffected.
run_case amd-nodes win2k22-good 0 1 0 5 --strict

# Windows Server 2025 on AMD, using the article's alternate workaround
# (cpu.model: EPYC). Gate 9 must not warn.
run_case amd-epyc-workaround win2k22-good 0 0 0 0 --only-gate 9 --strict

# win2k22-good VM against a single AMD Family 1Ah node (cpu-family=26).
# BSOD_SKIP_MICROCODE_PROBE=1 forces Gate8's "microcode probe skipped" UNKNOWN
# (mock-oc.sh doesn't implement `oc debug`) instead of FAIL/OK. Per-VM Gate9
# (arch-capabilities not disabled) and Gate10 (multiqueue) also WARN.
#
# v0.17.0 (F3): WARN count drops from 4 to 3 -- cluster-scope Gate9's "AMD
# nodes present" pointer line is now info(), not warn().
#
# wave-a-arch-cap: windows2k22 is positively identified and not Server
# 2025/Windows 11, so Gate9's arch-capabilities finding is [ OK ], not
# [WARN]. WARN drops from 3 to 2.
run_case amd-family1a win2k22-good 0 1 0 5

# win2k22-good VM on 2 non-AMD nodes with different tsc-frequency labels ->
# Gate12 WARNs on the mismatch; no AMD-related warnings fire.
run_case tsc-mismatch win2k22-good 0 2 0 4

# Regression coverage for the 2026-08-13 live-cluster bug fix: KubeVirt never
# emits a bare "scheduling.node.kubevirt.io/tsc-frequency" key (confirmed live
# -- see parsers/node_cpu_info.py's TSC_TIMER_LABEL comment and CLAUDE.md's
# KubeVirt Label Format section). These three exercise the real key shapes
# Gate 12 must now handle, none of which the old exact-bare-key lookup could
# ever have matched on a live cluster.

# No cpu-timer.node.kubevirt.io/tsc-frequency label at all, but each node
# carries exactly ONE scheduling.node.kubevirt.io/tsc-frequency-<value> label
# with the SAME value -> unambiguous fallback -> Gate12 reports consistent.
run_case tsc-scheduling-fallback win2k22-good 0 1 0 4

# No cpu-timer label, and each node carries TWO DISTINCT
# scheduling.node.kubevirt.io/tsc-frequency-<value> labels (tsc-scalable=true,
# i.e. compatible with more than one bucket) -> cannot tell which is this
# node's own frequency, so the fallback correctly refuses to guess and Gate12
# treats this the same as "absent" (WARN, since the VM uses HyperV
# Reenlightenment) rather than fabricating a PASS or a WARN from noise.
run_case tsc-ambiguous-scheduling win2k22-good 0 2 0 4

# Reproduces the exact live label combination found on a real 3-node Intel
# cluster (k0nul3aa, 2026-08-13): cpu-timer.node.kubevirt.io/tsc-frequency
# present on every node (genuinely different values -- worker-1 is ~27ppm off
# from workers 2/3) PLUS multiple scheduling.node.kubevirt.io/tsc-frequency-*
# buckets per node from tsc-scalable=true. Before the fix, the scheduling
# labels' literal "true" value silently overwrote the correct cpu-timer
# value in the Python parser (always "consistent"), and the bash lookup's
# bare-key miss always reported "absent" -- both false negatives that would
# have hidden a genuine 0x101 live-migration risk on this real hardware.
run_case tsc-realworld-mismatch win2k22-good 0 2 0 4

# win2k22-good VM with a running VMI (guestOSInfo populated) exercises the
# VMI-present branches of Gate11 (PVC-backed disk -> advisory WARN) and
# Gate13 (QGA reporting -> OK), which the other scenarios (no VMI) skip.
# 6 UNKN (one more than the stopped 'good' baseline's 4): Gate 11's storage
# latency and Gate 26's storage fabric stall queries are both only reachable
# once the VM is running with a scheduled node (BSOD_SKIP_PROM_QUERY=1 in
# the test harness UNKNOWNs both).
run_case vmi-running win2k22-good 0 1 0 6

# R-03 / U-02: the live regression. evictionStrategy=LiveMigrate on a RUNNING
# VMI whose LiveMigratable condition is False (NoTSCFrequencyNotLiveMigratable
# -- HyperV Reenlightenment in the stock Windows templates plus absent TSC node
# labels). Gate 6 previously returned [ OK ] here on the strength of the spec
# field alone: measured live, 19 of 20 running Windows VMIs across two clusters
# had exactly this shape and were all cleared, while the shipped
# BSODRisk_EvictionBlocked alert was concurrently FIRING on nine of them.
# Expect Gate 6 WARN (+ the usual Gate 10 multiqueue WARN) and exit 0 -- it is a
# warning, not a hard failure, unless --strict is passed. 6 UNKN, same
# running-VMI Gate-11/Gate-26 delta as 'vmi-running' above.
run_case livemigratable-false win2k22-good 0 2 0 6

# R-07 / U-03: Gate 19 must not report "N Windows preference(s) compliant" when
# the WORKER NODE LIST was unreadable. The arch-capabilities sub-check is gated
# on CACHED_CPU_VENDOR_AMD, derived from that list; an unreadable list left the
# counter at 0 -- indistinguishable from "no AMD nodes" -- so a fully-compliant
# verdict was emitted having never assessed the KCS-7125237 (0x5D) dimension at
# all. This fixture's preferences are compliant on every dimension that does NOT
# need the node list, so that verdict is the ONLY thing the fix changes;
# must-not-contain.txt pins that it can never reappear.
run_case nodes-unreadable-prefs-readable win2k22-good 0 2 0 8

# R-12 / U-11: Gates 17/19 must test enlightenment COMPLETENESS, not presence.
# This preference declares `preferredHyperv: {relaxed: {}}` -- non-null, so the
# old `== null` check called it compliant, while bsod_template_checks.py WARNed
# on the five missing required features. vpindex/synic/synictimer are the timer
# enlightenments tied to CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration, so
# "has a hyperv block" was never the safety property worth asserting.
run_case preference-partial-hyperv win2k22-pref-test 1 1 1 3

# R-11 / U-10: Gate 7 must express KCS-7132519's COMPOUND condition.
# Migration-source annotations on the top-level VM (Forklift/VMware, the shape
# MTV actually produces) PLUS a WSL hint on the template. The old gate tested
# one boolean with no migration dimension at all, so it emitted a plain WARN
# here while the Python rule returned FAIL -- and --strict could not reconcile
# them, because promoting unconditionally then over-reported the STANDALONE
# nested case that Python calls WARN. Three branches now, matching Python in
# default mode; --strict remains strictly stricter, not divergent.
#
# wave-b-gate23: this fixture ALSO satisfies Gate 23's predicate (stopped VM,
# migration annotation, virtio boot disk, virtio-win containerDisk attached,
# no VMI so no QGA/driver-version evidence can be confirmed against this
# boot) -- WARN count rises from 1 to 2.
run_case wsl-migrated-compound win2k22-wsl-migrated 1 2 1 4

# Dedicated fixture isolating ONLY Gate 23's finding (no WSL/nested-virt
# annotation, so Gate 7 stays silent): stopped VM, migration annotation,
# virtio boot disk, virtio-win containerDisk already attached. WARN=2 is the
# pre-existing Gate 4 host-model WARN (same as the 'good' baseline) plus the
# new Gate 23 WARN.
run_case migration-virtio-first-boot win2k22-migrated-virtio-firstboot 0 2 0 4

# good (no migration annotation at all) must stay silent on Gate 23 -- its
# own baseline WARN count (Gate 4 host-model) is unaffected. Confirms Gate 23
# does not fire for a non-migrated VM even though it is also stopped with a
# virtio boot disk and virtio-win source attached (see the 'good' fixture).

# Same fixture as migration-virtio-first-boot, but RUNNING with QGA reporting
# guestOSInfo -- Gate 23 now PASSes (silent OK): a running VMI with an active
# guest-agent channel is proof the guest actually booted on this exact
# virtio configuration, not merely that the bus/source/annotation line up.
# 6 UNKN: the running-VMI Gate-11/Gate-26 delta applies here too.
run_case migration-virtio-first-boot-running win2k22-migrated-virtio-running 0 1 0 6

# R-13 / U-06: Gate 8 must derive the AMD family from a label KubeVirt actually
# emits. It read only `cpu-family.*node.kubevirt.io`, which KubeVirt has never
# emitted -- so CACHED_AMD_RISK could never be set and the entire microcode
# block, including the already-written oc-debug probe, was dead code on every
# stock cluster ([UNKN] on 100% of AMD nodes, both review clusters).
# host-model-cpu.node.kubevirt.io/<model> IS emitted; Zen mapping is
# Rome=17h, Milan/Genoa=19h, Turin=1Ah, and KCS-7132511 covers only Family 1Ah.
#
# amd-turin       reaches the probe block (previously unreachable) -- the WARN
#                 here is the BSOD_SKIP_MICROCODE_PROBE=1 branch this harness
#                 always sets, which only fires once the family is known.
# amd-genoa       correctly ruled OUT by family (Zen 4, Family 19h).
# amd-rome        correctly ruled OUT by family (Zen 2, Family 17h) -- Issue D1
#                 acceptance criteria named this codename explicitly; it is the
#                 model observed live on cluster-f5rfz and previously exercised
#                 the *rome|naples* case arm through zero dedicated fixtures.
# amd-milan       correctly ruled OUT by family (Zen 3, Family 19h) -- the model
#                 observed live on cluster-thdjk. Shares its case arm with
#                 amd-genoa but is fixtured under its own real-world name too.
# amd-unknown-model  FAIL-SAFE: an unrecognised codename must stay [UNKN] and
#                 must never be cleared -- a future EPYC part is exactly the
#                 case that must not be silently passed.
# wave-a-arch-cap: windows2k22 is positively identified and not Server
# 2025/Windows 11, so Gate9's arch-capabilities finding is [ OK ], not
# [WARN], on all five fixtures below -- each WARN count drops by 1 from the
# values documented in the comment block above.
run_case amd-turin win2k22-good 0 1 0 5
run_case amd-genoa win2k22-good 0 1 0 4
run_case amd-rome win2k22-good 0 1 0 4
run_case amd-milan win2k22-good 0 1 0 4
run_case amd-unknown-model win2k22-good 0 1 0 5

# R-08 / U-04: --fail-on-unknown must be honoured on the --cluster-scope-only
# exit path too. That path returns from the middle of the script and never
# reaches the global enforcement at the bottom, so the flag parsed cleanly,
# appeared in --help, and silently did nothing. Not hypothetical:
# cnv-mtv-plan-gate.sh invokes exactly `$STRICT_FLAG --cluster-scope-only`, so
# an unattended migration gate asking to block on unassessed checks was not
# blocking on the cluster-scope half of its own audit.
#
# The pair is the assertion: identical UNKN count, exit differs ONLY by the flag.
run_case good win2k22-good 0 0 0 1 --cluster-scope-only
run_case good win2k22-good 0 0 1 1 --cluster-scope-only --fail-on-unknown

# phantom-nic: win2k22-good VM with guest evidence including a real
# PhantomNICConfig.csv AND PhantomDevices.csv (Get-PnpDevice CSV export
# format collect-windows-guest-info.ps1 actually writes -- see the
# 2026-08-13 Gate 16 fix below) with 2 genuine VMware-signature devices
# (VMware Accelerated AMD PCNet Adapter, vmxnet3) that are both Class=Net,
# so a real vmxnet3 residue would appear in both files simultaneously.
# Both entries are devices that no longer exist, so Gate 16 warns twice (old network
# cards, unused VMware devices). Gates 10 and 15 are UNKN (no virtio_version.txt).
run_case phantom-nic win2k22-good 0 3 0 3

# phantom-nic-absent-ok: guest evidence dir exists and collected other real
# artifacts (virtio_version.txt, a valid 1.9.57 package version -> Gate15
# PASS) but has neither PhantomNICConfig.csv nor PhantomDevices.csv --
# reproducing 3 of 5 real guests in the 2026-08-13 live win-vms QGA
# collection, where collect-windows-guest-info.ps1 genuinely found zero
# phantom devices and correctly omitted both files rather than writing an
# empty CSV. Gate16 reports [ OK ] x2 (phantom NIC configs, VMware devices),
# NOT [UNKN] -- collection demonstrably ran; the file's absence IS the
# "checked, found none" signal, matching Python's check_phantom_nic_config's
# "not phantom_nic_configs -> PASS" semantics. The 1 WARN/2 UNKN below are
# unrelated pre-existing findings on this VM spec (cpu.model=host-model;
# OCP-version evidence gaps; Gate10 passes on 1.9.57), confirming Gate16 itself
# contributes zero WARN/UNKN here -- see the fixture's full captured output.
run_case phantom-nic-absent-ok win2k22-good 0 1 0 1

# vmware-drv-active: same baseline as phantom-nic-absent-ok plus a real
# vmware_drv_list.csv with an active VMMemCtl row (the N8 collector shape;
# drv_list.csv is virtio-filtered and must NOT be used here). Gate 16 must
# [FAIL] on the active driver (KCS-7132519) and still [ OK ] the phantom-NIC
# half. Exit 1. Do not convert UNKNOWN to OK -- this fixture has a guest dir.
run_case vmware-drv-active win2k22-good 1 1 1 1

# Another VMware driver that runs also fails, but not as KCS-confirmed.
run_case vmware-drv-other win2k22-good 1 1 1 1

# A VMware device that no longer exists only warns.
run_case vmware-phantom-lowrisk win2k22-good 0 2 0 1

# vmware-mtv-migrated: the files of a Server 2022 VM that MTV 2.10 migrated from VMware.
# "VMware SVGA 3D" is only a leftover device and no VMware driver runs, so nothing fails.
# The drivers have no package version, but their build numbers are those of 1.9.57: Gates 10 and 15 pass.
run_case vmware-mtv-migrated win2k22-good 0 2 0 1

# phantom-nic-nonvmware: PhantomNICConfig.csv present with 2 real-world
# non-VMware phantom NICs (WAN Miniport (PPPOE)/(PPTP) -- reproducing win11's
# exact live 2026-08-13 collection byte-for-byte) but no PhantomDevices.csv,
# and no virtio_version.txt (Gate15 correctly UNKN here, unlike phantom-nic
# above which has real package-version evidence). Gate16 WARNs once (generic
# phantom-NIC-config count=2) and OKs once (no VMware-signature devices) --
# proving the two sub-checks are independent and the VMware-specific line
# does not silently inherit the generic count.
run_case phantom-nic-nonvmware win2k22-good 0 2 0 3

# virtio-version-bom: virtio_version.txt contains a real UTF-8 BOM
# (0xEF 0xBB 0xBF) prefix, byte-for-byte identical to what
# collect-windows-guest-info.ps1 actually wrote on a real win-vms guest
# 2026-08-13 (PowerShell 5.1's `Out-File -Encoding utf8` always prepends one;
# PS 5.1 has no `-Encoding utf8NoBOM`). Before the fix, `tr -d '[:space:]'`
# left the BOM in place, `int()`-equivalent parsing failed, and Gate 15
# reported [WARN] unparseable_version for a perfectly valid real version.
# Gate 15 must report [ OK ] PASS with the clean "1.9.57" value (no visible
# BOM bytes in the message), proving the sed strip runs before tr.
run_case virtio-version-bom win2k22-good 0 1 0 1

# The installed driver is new, but the old one runs until Windows restarts: Gates 10 and
# 15 warn instead of passing. The file has a BOM and CRLF, as Windows writes it.
run_case driver-restart-pending win2k22-good 0 3 0 1
# Windows did not answer: Gate 15 also reports UNKNOWN, and nothing warns.
run_case driver-restart-unknown win2k22-good 0 1 0 2

# --stop-code filter: only run gates relevant to 0x4E (Gate 8) -- should skip
# all per-VM gates and only get cluster-scope. On Intel/no-AMD nodes, Gate8
# OKs without warnings, so 0 WARN/FAIL (all per-VM gates skipped). Gate 20 is
# deliberately stop-code-agnostic and always runs regardless of filter (N11):
# on this fixture (no clusterversion.txt) it emits exactly one [UNKN] line.
run_case good          win2k22-good      0 0 0 1 --stop-code 0x4E

# N11: Gate 20's map entry ("*") must never disable the gate under
# --stop-code filtering, regardless of which code is requested -- it is
# stop-code-agnostic by design (reports alert *coverage*, not a specific
# BSOD risk). Pre-fix, GATE_STOP_CODES[20]="" read as "no codes match this
# gate" and gate_enabled() silently skipped it under ANY --stop-code.
n11_out=$(PATH="$MOCK_BIN_DIR:$PATH" \
      MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/good" \
      BSOD_SKIP_MICROCODE_PROBE=1 \
      BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
      BSOD_GUEST_EVIDENCE_DIR="$FIXTURES_DIR/good/no-such-guest-evidence" \
      "$AUDIT_SCRIPT" --verbose --stop-code 0x4E bsod-test win2k22-good 2>&1)
if echo "$n11_out" | grep -q 'Gate 20: \[SKIP\]'; then
  echo "FAIL: n11-gate20-stopcode -- Gate 20 was skipped under --stop-code 0x4E"
  FAIL_COUNT=$((FAIL_COUNT+1))
elif echo "$n11_out" | grep -q 'Gate 20: Prometheus alert coverage'; then
  echo "PASS: n11-gate20-stopcode (Gate 20 ran under --stop-code, not disabled by its always-on sentinel)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: n11-gate20-stopcode -- Gate 20 header not found in output at all"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# N11 (JSON leak guard): the always-on sentinel ("*") must never leak into a
# finding's stop_code field via emit_finding()'s/set_gate()'s fallback chain.
n11_json=$(PATH="$MOCK_BIN_DIR:$PATH" \
      MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/good" \
      BSOD_SKIP_MICROCODE_PROBE=1 \
      BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
      BSOD_GUEST_EVIDENCE_DIR="$FIXTURES_DIR/good/no-such-guest-evidence" \
      "$AUDIT_SCRIPT" --json --stop-code 0x4E bsod-test win2k22-good 2>&1)
n11_star_leak=$(echo "$n11_json" | jq -e '[.cluster_scope.findings[] | select(.gate==20) | select(.stop_code=="*")] | length' 2>/dev/null || echo -1)
if [ "$n11_star_leak" = "0" ]; then
  echo "PASS: n11-gate20-stopcode-json (no Gate 20 finding leaks stop_code=\"*\")"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: n11-gate20-stopcode-json -- a Gate 20 finding leaked stop_code=\"*\" (got count=$n11_star_leak)"
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# --- Gate 17: Template compliance (cluster-scope) ---
# Template fixture has 1 Windows template missing hyperv block -> Gate17 WARN.
# Per-VM: single-vCPU well-configured VM gets Gate15/16 UNKN (no guest
# evidence). (Gate10 OKs
# because single vCPU = no multiqueue risk.)
run_case template-no-hyperv win2k22-tmpl-test 0 1 0 3

# --- Gate 19: Preference compliance (cluster-scope) ---
# Preference fixture has 1 Windows preference missing preferredHyperv -> Gate19 FAIL.
# Per-VM: single-vCPU well-configured VM gets Gate15/16 UNKN.
run_case preference-no-hyperv win2k22-pref-test 1 1 1 3

# --- Gate 10: blockMultiQueue: false does not turn multiqueue off (CNV-76705) ---
# 4 vCPUs + 2 virtio-blk disks and no guest evidence: UNKNOWN, never a pass.
run_case multiqueue-disabled win2k22-multiqueue-safe 0 1 0 4

# --- Gate 10: virtio-scsi advisory path (wave-a-scsi) ---
# Clone of multiqueue-disabled with ONE disk bus swapped from virtio to scsi
# One more UNKNOWN than the base fixture: the virtio-scsi advice.
run_case virtio-scsi-multiqueue win2k22-scsi-multiqueue 0 1 0 5

# --- Instancetype resolution (regression: sparse spec handled gracefully) ---
# VM has instancetype/preference refs but empty inline domain. Without
# spec_expansion=false (no clusterversion -> stream unknown -> expansion=true),
# the per-VM gates see empty domain fields -> WARNs on Gate1 (no disks),
# OCP 4.21 stream (el9_6) has spec_expansion=false; VM domain is sparse but VMI
# has the fully expanded domain. Verifies that Gates 1/2/4/5 resolve from the
# VMI (pass) and only Gate10 (multiqueue), Gate15, Gate16 warn.
# Master remediation plan (Phase 4): this fixture's vm.json previously
# declared NO volumes at all (unrealistic -- even a real sparse-domain VM
# still has its own rootdisk PVC/DataVolume reference), which incidentally
# also meant Gate21 (virtio-win source attached) always WARNed and Gate11
# (storage latency) never fired at all (its PVC-detection field was always
# empty). Added a rootdisk PVC + virtio-win containerDisk volume to make
# this fixture realistic: Gate21 now PASSes (source attached) and Gate11
# now correctly UNKNs (PVC-backed disk present, cluster API can't measure
# latency) -- 4 UNKN total (Gate11, Gate15, Gate16, and Gate26, which also
# only UNKNs once a VM is running with a scheduled node).
run_case instancetype-resolution win2k22-instancetype 0 1 0 5

# --- R-9: Heterogeneous CPU node scenarios ---
# heterogeneous-cpu: Two Intel nodes with different CPU models (Skylake vs
# Cascade Lake). VM has an empty cpu.model, which is host-model. Gate4 WARNs:
# these nodes lack the labels that show whether one can take the VM. Gate10 (multiqueue), Gate11 (advisory storage),
# Gate15 (guest version), Gate16 (phantom NIC), Gate26 (fabric stall, only
# reachable once running with a scheduled node).
run_case heterogeneous-cpu win2022-hetcpu    0 1 0 6

# heterogeneous-vendor: One Intel + one AMD node. VM has unset cpu.model.
# Gate8 is UNKNOWN (AMD microcode probe skipped), Gate9 per-VM WARN
# (arch-capabilities not disabled), Gate10 (multiqueue), Gate11 (advisory
# storage), Gate12 WARN (TSC mismatch from different CPU frequencies),
# Gate15 (guest version), Gate16 (phantom NIC).
#
# v0.17.0 (F3): WARN count drops from 5 to 4 -- Gate9's cluster-scope "AMD
# present" line (a redundant pointer to the per-VM check listed above) is now
# info(), not warn(). Gate9 per-VM and every other WARN listed are unaffected.
#
# wave-a-arch-cap: windows2k22 is positively identified and not Server
# 2025/Windows 11, so Gate9's per-VM arch-capabilities finding is now
# [ OK ], not [WARN]. WARN drops from 4 to 3.
#
# wave-d-fabric: +1 UNKN (6 total) for Gate26, only reachable once running
# with a scheduled node (BSOD_SKIP_PROM_QUERY=1 in the test harness).
run_case heterogeneous-vendor win2022-vendor-mix 0 2 0 7

# homogeneous-multi-node: Three identical Intel Cascade Lake nodes (control).
# VM has EXPLICIT cpu.model=Cascadelake-Server. Gate4 OKs (explicit model).
# Gate10 (multiqueue: 2 vCPUs + virtio-blk), Gate11 (advisory storage),
# Gate15 (guest version), Gate16 (phantom NIC), Gate26 (fabric stall, only
# reachable once running with a scheduled node).
run_case homogeneous-multi-node win2022-homogeneous 0 0 0 6

# T3 / Gate 20: alert-coverage gap. vms.json holds a 3-VM namespace where only
# win2k22-good carries vm.kubevirt.io/os. The other two are still Windows VMs
# by the detection contract -- winsql-01 via the name fallback, legacy-app-server
# via its hyperv feature block -- but neither would appear in
# kubevirt_vmi_info{os=~"windows|win.*"}, so BSODRisk_MemoryPressure and
# BSODRisk_EvictionBlocked can never fire for them. Gate20 WARNs 2/3.
# This fixture ships clusterversion.txt (4.21.0), so Gate20's second sub-check
# takes the OK branch (4.14+ exports node labels) instead of the UNKN branch the
# version-less fixtures above exercise -- both sides of that branch are pinned.
# Remaining findings: Gate10 multiqueue WARN, Gate15/Gate16 guest-evidence UNKNs.
run_case alert-coverage-gap win2k22-good 0 2 0 3

# N21: Gate 20's second sub-check (node-label export), <4.14 branch. Identical
# fixture data to alert-coverage-gap above (same 3-VM annotation gap), but
# clusterversion.txt is pinned at 4.13.0 instead of 4.21.0 -- this is below
# the kube-state-metrics nodes=[*] default (4.14+), so the sub-check that
# alert-coverage-gap proves takes the OK branch on here instead WARNs that
# BSODRisk_AMDNodeRequiresMicrocodeVerification and
# BSODRisk_HeterogeneousCPUMigration are silently blind by default. This was
# previously untested -- both branches of the OCP-version comparison are now
# pinned (see alert-coverage-gap's comment for the >=4.14 OK side).
# Expected WARNs (3 total): Gate20 annotation-gap sub-check (1 line covering
# 2/3 VMs) + Gate20 <4.14 node-label sub-check (new) + Gate10 multiqueue,
# same as alert-coverage-gap's breakdown plus the one new <4.14 WARN.
# Gate15/Gate16 guest-evidence UNKNs unchanged (2).
run_case alert-coverage-old-ocp win2k22-good 0 3 0 3

# M-10: kind-aware instancetype/preference resolution. The VM is stopped (no
# VMI) on a spec_expansion=false stream, so the referenced preference is the
# ONLY source for its effective domain. Both a namespaced VirtualMachinePreference
# and a cluster-scoped VirtualMachineClusterPreference named "windows.2k22"
# exist, and they differ: only the namespaced one (which the VM actually
# references) supplies preferredHyperv. Resolution therefore has an observable
# discriminator -- Gate5 OKs only if the NAMESPACED index was used. Before the
# fix, `kind` was ignored and the lookup always hit the cluster index, so this
# VM resolved against the wrong object and Gate5 WARNed on a VM whose real
# preference sets every enlightenment.
# Remaining: Gate1 (sparse spec, no boot disk to isolate) and Gate4 (cpu.model
# unset) WARN; Gate15/Gate16 guest-evidence UNKNs.
run_case namespaced-preference win2k22-nspref 0 2 0 2

# N13: bash instancetype-kind resolution. The VM is stopped (no VMI) and
# references a NAMESPACED VirtualMachineInstancetype (cpu.guest=4) by name
# "ns-large-mq" -- a CLUSTER-scoped instancetype with the SAME name but
# cpu.guest=1 also exists, so (like namespaced-preference above) the test has
# an observable discriminator: only the namespaced object's real vCPU count
# resolving correctly proves `kind` was honored, not just `name`. Before the
# fix, `vm_it_name` was extracted but never resolved at all, so the VM's
# sparse spec.domain.cpu was left empty and every downstream gate saw the
# default sockets=1/cores=1/threads=1 (1 total vCPU) -- Gate 14 never sees a
# Desktop socket-cap violation and Gate 10 never sees multiqueue,
# regardless of the instancetype's real size. After the fix, KubeVirt's
# default cpu.preferredCPUTopology="sockets" projection (no preference is
# referenced here) puts all 4 vCPUs in sockets, so Gate 14 WARNs (sockets=4
# > the Windows 10/11 Desktop 2-socket cap) and Gate 10 WARNs (2 virtio-blk
# disks + 4 vCPUs => KubeVirt multiqueue) -- two findings that were
# structurally impossible to reach before N13. Gate 4 (cpu.model unset) and
# Gate 5 (no hyperv block) WARN regardless of the fix (unrelated to
# instancetype resolution); Gate 15/16 UNKN (no guest evidence).
run_case namespaced-instancetype-mq win10-ns-instancetype-mq 0 3 0 3

# --- N2: UNKNOWN-only VM must not be classified/banner'd as "all checks
# passed". template-no-hyperv's per-VM fixture (win2k22-tmpl-test) has 0
# FAIL/WARN of its own (Gate17's WARN is cluster-scope) and only UNKNOWN
# results (Gate15/16, no guest evidence) -- verify the
# per-VM banner says NOT CHECKED, not "all checks passed", and is not silently
# counted as PASS.
# NOTE (Issue H / Gate 4 fix): this fixture's cpu.model is pinned to an
# explicit "EPYC-Milan" rather than the "host-model" nearly every other
# fixture uses, specifically so it does NOT also pick up Gate 4's now-correct
# WARN (see the amd-* / good / etc. run_case comments below) -- that would
# break this test's "exactly 0 per-VM FAIL/WARN" premise for a reason
# unrelated to what N2 actually verifies.
out=$(PATH="$MOCK_BIN_DIR:$PATH" \
      MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/template-no-hyperv" \
      BSOD_SKIP_MICROCODE_PROBE=1 \
      BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
      BSOD_GUEST_EVIDENCE_DIR="$FIXTURES_DIR/template-no-hyperv/no-such-guest-evidence" \
      "$AUDIT_SCRIPT" --verbose bsod-test win2k22-tmpl-test 2>&1)
if echo "$out" | grep -q '── win2k22-tmpl-test: all checks passed ──'; then
  echo "FAIL: n2-unknown-banner -- UNKNOWN-only VM still reported as 'all checks passed'"
  FAIL_COUNT=$((FAIL_COUNT+1))
elif echo "$out" | grep -q '── win2k22-tmpl-test \[.*\]: 2 NOT CHECKED'; then
  echo "PASS: n2-unknown-banner (UNKNOWN-only VM correctly reported as NOT CHECKED, not PASS)"
  PASS_COUNT=$((PASS_COUNT+1))
else
  echo "FAIL: n2-unknown-banner -- expected a NOT CHECKED banner line, got:"
  echo "$out" | grep '──'
  FAIL_COUNT=$((FAIL_COUNT+1))
fi

# H3 -- api-unavailable: EVERY `oc` call fails (expired token / netsplit).
# No check has any evidence, so none may report a pass; the harness asserts
# zero [ OK ] lines independently of the counts below. Before v0.16.0 this
# exact scenario returned exit 0 with six [ OK ] verdicts, because
# `oc get ... || echo '{"items":[]}'` made an API failure indistinguishable
# from an empty cluster. Gate 0 and every cluster-scope gate now report UNKN
# ("we could not look" -- N21/v0.16.0 #1 changed the unreadable single-VM
# fetch from flag()/FAIL to unknown()/UNKN, matching the contract's own
# stated philosophy that absence of evidence is not itself a finding).
# --fail-on-unknown is passed so a total API outage still fails closed for an
# unattended caller, exercising the same opt-in H2 promotion path.
run_case api-unavailable   win2k22-good      0 0 1 8 --fail-on-unknown

# H3 -- api-rbac-partial: the realistic case. A namespaced ServiceAccount can
# read VMs but not nodes/templates/cluster instancetypes/preferences. Per-VM
# checks that read only the VM's own spec still pass legitimately (7 [ OK ]);
# what must NOT appear is any conclusion drawn from the unreadable data --
# especially `arch-capabilities check passed (... amd_nodes=0)`, a KCS-7125237
# (0x5D) verdict that used to pass *because* the node list was unreadable.
# See must-not-contain.txt for the forbidden conclusions.
run_case api-rbac-partial win2k22-good 0 2 0 10

# H3 follow-up (v0.16.0 #1) -- api-namespace-scope-fail: distinct from both
# scenarios above. Cluster-scope reads succeed (nodes/templates/instancetypes/
# preferences all readable), but the PER-NAMESPACE `oc get vm`/`oc get vmi`
# calls fail for one of two namespaces discovered via --all-namespaces. Before
# this fix, `CACHED_VM_LIST_JSON=$(oc get vm -n $ns ... || echo '{"items":[]}')`
# made that failure indistinguishable from "this namespace genuinely has zero
# VMs" -- the namespace was silently skipped with no evidence of the gap. Now
# it surfaces as an explicit [UNKN] instead. must-not-contain.txt guards
# against the namespace being silently treated as legitimately empty.
run_case api-namespace-scope-fail "" 0 2 0 5 --all-namespaces

# H3 follow-up (v0.16.0 #1) -- vmi-list-unreadable-sparse-spec: the VM list
# succeeds but the VMI list alone is unreadable (distinct RBAC verb), on an
# OCP 4.19+ (sparse-spec) cluster where this VM's vCPU topology comes from an
# instancetype, not its own raw spec. Before this fix, an unreadable VMI list
# was indistinguishable from "VM is stopped" -- the code fell back to the
# cached instancetype and reported a confirmed vCPU count / socket count, even
# though a *running* VM's real (possibly different) VMI-reported topology was
# never actually checked. Gates 10/11/13/14 must report [UNKN], not a
# resolved topology or a deferred-silently QGA/storage check. See
# must-not-contain.txt for the specific false-OK conclusions this proves are
# no longer reachable.
run_case vmi-list-unreadable-sparse-spec win10-vmi-unreadable 0 2 0 6

# JSON output mode: verify parseable JSON is emitted
run_case_json good     win2k22-good      0  LOW  0 1

# The old driver counts in the `driver` domain (Gate 15), next to Gate 10's multiqueue warning.
run_case_json stream-capped-el9-4 win2k22-good 0 MEDIUM 0 3
run_case_json bad      win2k22-bad       1  HIGH 1 5

# R-27 Phase 2 (Issue K) end-to-end check: a fully-unreachable VM produces NO
# vm_record at all, not a vm_record with assessed_count:0. Empirically
# verified while implementing this phase -- the api-unavailable scenario's
# total outage (see the H3 comment above run_case_json) fails `oc get vm`
# itself, so the VM is never discovered and the per-VM loop never runs for
# it; .vms is [] and .summary.total_vms is 0. This is the important
# real-world case to pin down: scripts/cnv-bsod-fleet-exporter.sh's
# assessed_count==0 -> tier="UNKNOWN" override (write_metrics() in
# scripts/cnv-bsod-fleet-exporter.sh) only ever sees VMs that DO appear in
# .vms[] -- it must never be asked to invent a placeholder record for a VM
# missing from the audit's own output. That per-record override logic (given
# a record that DOES exist with assessed_count:0, a shape this fixture set
# has no organic example of) is exercised at the unit level instead, in
# tests/test_bash_fleet_exporter.sh's synthetic-stub scenarios, where it can
# be constructed directly.
run_case_json_empty_vms() {
  local scenario="api-unavailable" vm_name="win2k22-good"
  local fixture_dir="$FIXTURES_DIR/$scenario"
  local fail_pattern; fail_pattern=$(head -1 "$fixture_dir/oc-fail-pattern.txt")
  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        MOCK_OC_FAIL_PATTERN="$fail_pattern" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$fixture_dir/no-such-guest-evidence" \
        "$AUDIT_SCRIPT" --json --fail-on-unknown "$NS" "$vm_name" 2>&1)
  local label="$scenario (--json --fail-on-unknown, .vms emptiness)"
  local ok=1
  if ! echo "$out" | jq -e '.vms == []' >/dev/null 2>&1; then
    echo "FAIL: $label -- expected .vms == [] for a totally unreachable VM, got: $(echo "$out" | jq -c '.vms' 2>/dev/null)"
    ok=0
  fi
  if ! echo "$out" | jq -e '.summary.total_vms == 0' >/dev/null 2>&1; then
    echo "FAIL: $label -- expected .summary.total_vms == 0"
    ok=0
  fi
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_case_json_empty_vms

# --- cnv-mtv-plan-gate.sh --json tests ---

PLAN_GATE_SCRIPT="$REPO_ROOT/scripts/cnv-mtv-plan-gate.sh"

run_plan_gate_json() {
  local label="$1" plan_json="$2" mock_audit="$3" expect_verdict="$4" expect_exit="$5"

  local json_file
  json_file="$(mktemp)"

  local out actual_exit
  out=$(MTV_PLAN_JSON="$plan_json" \
        BSOD_CHECK_CMD="$mock_audit" \
        "$PLAN_GATE_SCRIPT" test-plan test-ns --json "$json_file" 2>&1)
  actual_exit=$?

  local ok=1
  if [ "$actual_exit" -ne "$expect_exit" ]; then
    echo "FAIL: plan-gate-json/$label -- expected exit=$expect_exit, got $actual_exit"
    ok=0
  fi
  if [ ! -s "$json_file" ]; then
    echo "FAIL: plan-gate-json/$label -- JSON file is empty or missing"
    ok=0
  elif ! jq . "$json_file" >/dev/null 2>&1; then
    echo "FAIL: plan-gate-json/$label -- JSON file is not valid JSON"
    ok=0
  else
    local got_verdict
    got_verdict=$(jq -r '.verdict' "$json_file")
    if [ "$got_verdict" != "$expect_verdict" ]; then
      echo "FAIL: plan-gate-json/$label -- expected verdict=$expect_verdict, got $got_verdict"
      ok=0
    fi
    if ! jq -e '.vms | length > 0' "$json_file" >/dev/null 2>&1; then
      echo "FAIL: plan-gate-json/$label -- .vms array empty"
      ok=0
    fi
    if ! jq -e '.totals' "$json_file" >/dev/null 2>&1; then
      echo "FAIL: plan-gate-json/$label -- missing .totals"
      ok=0
    fi
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: plan-gate-json/$label (verdict=$expect_verdict exit=$actual_exit)"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- plan-gate-json/$label output ----"
    echo "$out" | tail -5
    [ -s "$json_file" ] && jq . "$json_file" 2>/dev/null | head -10
    echo "---- end ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
  rm -f "$json_file"
}

# Create a minimal Plan JSON fixture (two VMs)
PLAN_GATE_FIXTURE_DIR="$(mktemp -d)"
cat > "$PLAN_GATE_FIXTURE_DIR/plan-pass.json" <<'PLAN_EOF'
{
  "apiVersion": "forklift.konveyor.io/v1beta1",
  "kind": "Plan",
  "metadata": {"name": "test-plan", "namespace": "test-ns"},
  "spec": {
    "targetNamespace": "target-ns",
    "warm": false,
    "vms": [
      {"name": "win2k22-a", "id": "vm-001"},
      {"name": "win2k22-b", "id": "vm-002"}
    ]
  }
}
PLAN_EOF

# Mock audit that always passes (no FAIL/WARN lines)
cat > "$PLAN_GATE_FIXTURE_DIR/mock-audit-pass.sh" <<'MOCK_EOF'
#!/usr/bin/env bash
jq -n --arg vm "${*: -1}" '{summary: {}, vms: [{name: $vm, fail_count: 0, warn_count: 0,
  assessed_count: 1, unassessed_count: 0, findings: []}]}'
exit 0
MOCK_EOF
chmod +x "$PLAN_GATE_FIXTURE_DIR/mock-audit-pass.sh"

# Mock audit that always FAILs
cat > "$PLAN_GATE_FIXTURE_DIR/mock-audit-fail.sh" <<'MOCK_EOF'
#!/usr/bin/env bash
jq -n --arg vm "${*: -1}" '{summary: {}, vms: [{name: $vm, fail_count: 1, warn_count: 0,
  assessed_count: 1, unassessed_count: 0, findings: [{severity: "FAIL", message: "Non-virtio boot disk"}]}]}'
exit 1
MOCK_EOF
chmod +x "$PLAN_GATE_FIXTURE_DIR/mock-audit-fail.sh"

run_plan_gate_json "all-pass" \
  "$PLAN_GATE_FIXTURE_DIR/plan-pass.json" \
  "$PLAN_GATE_FIXTURE_DIR/mock-audit-pass.sh" \
  "PASS" 0

run_plan_gate_json "all-fail" \
  "$PLAN_GATE_FIXTURE_DIR/plan-pass.json" \
  "$PLAN_GATE_FIXTURE_DIR/mock-audit-fail.sh" \
  "FAIL" 1

rm -rf "$PLAN_GATE_FIXTURE_DIR"

# --- Issue I: Gate 20 per-VM finding, distinct from the cluster-scope list ---
# Gemini's review flagged that a VM missing vm.kubevirt.io/os only ever showed
# up in Gate 20's cluster-scope aggregate WARN (up to ten names + "... and N
# more"), so the VM's OWN verdict line stayed clean -- an operator scanning
# per-VM output alone would never see the gap. Asserts all four acceptance
# criteria at once: (1) a per-VM finding exists, distinct from the
# cluster-scope list; (2) --suggest-annotate's command is reachable from that
# per-VM finding, not only the cluster-scope prologue; (4) the cluster-scope
# summary is unchanged/still present. (3) domain weighting is asserted
# separately below.
run_gate20_per_vm_case() {
  local scenario="legacy-client-name-fallback"
  local fixture_dir="$FIXTURES_DIR/$scenario"
  local label="$scenario (Gate 20 per-VM finding)"

  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --verbose --suggest-annotate "$NS" winxp-legacy 2>&1)

  local ok=1
  local vm_banner_line
  vm_banner_line=$(echo "$out" | grep -n '^############# VM: bsod-test/winxp-legacy #############$' | head -1 | cut -d: -f1)
  if [ -z "$vm_banner_line" ]; then
    echo "FAIL: $label -- VM banner not found in output"
    ok=0
  fi

  # Criterion 1: a per-VM finding, not only cluster-scope list membership.
  # Must appear on/after the VM's own banner line, worded for a single VM
  # ("for this VM"/"for it"), not the cluster-scope aggregate's "N of M"
  # phrasing.
  local finding_line
  finding_line=$(echo "$out" | grep -n 'INVISIBLE to annotation-dependent alerts.*for this VM' | tail -1 | cut -d: -f1)
  if [ -z "$finding_line" ] || [ -n "$vm_banner_line" ] && [ "$finding_line" -lt "$vm_banner_line" ]; then
    echo "FAIL: $label -- no per-VM alert-blindness finding found on/after the VM's own banner"
    ok=0
  fi

  # Criterion 2: --suggest-annotate's command reachable from the per-VM
  # finding -- assert an oc patch line appears AFTER the per-VM finding line,
  # not only earlier in the cluster-scope prologue.
  local per_vm_patch_line
  per_vm_patch_line=$(echo "$out" | grep -n 'oc patch vm winxp-legacy' | tail -1 | cut -d: -f1)
  if [ -z "$per_vm_patch_line" ] || [ -n "$finding_line" ] && [ "$per_vm_patch_line" -lt "$finding_line" ]; then
    echo "FAIL: $label -- --suggest-annotate command not reachable from the per-VM finding"
    ok=0
  fi

  # Criterion 4: cluster-scope aggregate summary is retained (still fires
  # BEFORE the VM banner, in its original "N/M ... are INVISIBLE" phrasing).
  local cluster_scope_line
  cluster_scope_line=$(echo "$out" | grep -n '[0-9]*/[0-9]* Windows VM(s) are INVISIBLE to annotation-dependent alerts' | head -1 | cut -d: -f1)
  if [ -z "$cluster_scope_line" ] || [ -n "$vm_banner_line" ] && [ "$cluster_scope_line" -gt "$vm_banner_line" ]; then
    echo "FAIL: $label -- cluster-scope aggregate summary missing or not retained ahead of the per-VM loop"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label ----"
    echo "$out"
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_gate20_per_vm_case

# --- F11 (v0.17.0): Gate 20 --suggest-annotate dry-run mode ------------------
# Exercises all three suggestion sources against the alert-coverage-gap
# fixture's real VMs (winsql-01: matched only via the name-fallback regex,
# no os/template label at all; legacy-app-server: matched only via a
# hyperv feature block, likewise no identifying label) -- both must fall
# back to the flagged generic "windows" suggestion, never a confident one
# fabricated from nothing. Also guards the '|'-delimited field-parsing fix:
# an earlier @tsv-based implementation silently collapsed the empty
# vm.kubevirt.io/os-label field into the next column (bash `read` treats
# consecutive tab/IFS-whitespace delimiters as one, even under a custom
# IFS=$'\t'), which misattributed every fallback suggestion's stated source.
run_suggest_annotate_case() {
  local scenario="alert-coverage-gap"
  local fixture_dir="$FIXTURES_DIR/$scenario"
  local label="$scenario (--suggest-annotate)"

  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --verbose --cluster-scope-only --suggest-annotate "$NS" 2>&1)

  local ok=1
  # Must print a real, syntactically complete oc patch command per blind
  # VM -- never merely a description of what one would look like. N24
  # (v0.17.0, F11 live-cluster validation on cluster-f5rfz): must be `oc
  # patch --type=merge` against spec.template.metadata.annotations, NOT
  # `oc annotate vm` -- the latter only patches the VM's own top-level
  # metadata.annotations (a different field from what Gate 20 actually
  # checks) and was proven live to leave the VM still uncovered.
  if ! echo "$out" | grep -qF 'oc patch vm winsql-01 -n bsod-test --type=merge -p '"'"'{"spec":{"template":{"metadata":{"annotations":{"vm.kubevirt.io/os":"windows"}}}}}'"'"; then
    echo "FAIL: $label -- missing expected patch command for winsql-01 (name-fallback-only match)"
    ok=0
  fi
  if ! echo "$out" | grep -qF 'oc patch vm legacy-app-server -n bsod-test --type=merge -p '"'"'{"spec":{"template":{"metadata":{"annotations":{"vm.kubevirt.io/os":"windows"}}}}}'"'"; then
    echo "FAIL: $label -- missing expected patch command for legacy-app-server (hyperv-only match)"
    ok=0
  fi
  # Both VMs here have no vm.kubevirt.io/os or vm.kubevirt.io/template label
  # to derive a confident suggestion from, so both MUST carry the fallback
  # flag -- asserting this is what the @tsv delimiter bug broke (it instead
  # printed the *next* field's value labeled as "from existing ... label").
  local fallback_count
  fallback_count=$(echo "$out" | grep -c 'GENERIC FALLBACK -- VERIFY')
  if [ "$fallback_count" -ne 2 ]; then
    echo "FAIL: $label -- expected 2 GENERIC FALLBACK-flagged suggestions, got $fallback_count"
    ok=0
  fi
  # win2k22-good already carries a matching annotation (not blind) and must
  # never get a suggestion of its own.
  if echo "$out" | grep -q 'oc patch vm win2k22-good'; then
    echo "FAIL: $label -- suggested annotating win2k22-good, which is already covered"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label ----"
    echo "$out"
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_suggest_annotate_case

# --- ARG_MAX regression guard (found live against cluster-thdjk, 2026-08-05,
# deploying Issue K's exporter as a real in-cluster Pod for the first time)
# -----------------------------------------------------------------------
# JSON_MODE=doc's final assembly used to pass the ENTIRE per-VM findings
# blob to `jq` via `--argjson vms "$_vms_json"` -- a shell ARGUMENT, not a
# file read. Linux's execve(2) caps any SINGLE argv/envp string at
# MAX_ARG_STRLEN (131072 bytes, 32 pages on every architecture that matters
# here) independently of the much larger total ARG_MAX budget -- so this
# broke as soon as one real fleet's accumulated findings text crossed that
# per-argument ceiling, with NO dependence on how many environment variables
# happened to be present. A 68-VM real fleet hit exactly this: `jq: Argument
# list too long`, jq exited non-zero, `--json`'s command substitution
# produced an empty string, and scripts/cnv-bsod-fleet-exporter.sh (the only
# consumer of this exact code path) correctly treated that as a hard
# collection failure -- silent data loss on a live audit run, not a
# cosmetic bug.
#
# Reproduced here deterministically, independent of the CI runner's own
# environment: a single argv string over the 131072-byte kernel ceiling
# fails identically regardless of ambient env-var count (verified directly
# against `true <150000-byte-arg>` while diagnosing this, no padding
# trick needed). No large fixture file is checked in for this -- the VMs are
# generated at test-run time from the existing alert-coverage-gap fixture's
# real "win2k22-good" VM (cpu.model: host-model triggers one WARN finding
# per copy), cloned enough times that the resulting per-VM findings JSON
# clears the threshold with a safe margin, confirmed empirically while
# writing this test (120 clones -> ~190KB, comfortably over 131072).
run_argmax_guard_case() {
  local label="argmax-guard (--json, 120-VM namespace, single-arg > MAX_ARG_STRLEN)"
  local vm_template="$FIXTURES_DIR/alert-coverage-gap/vm.json"
  if [ ! -f "$vm_template" ]; then
    echo "FAIL: $label -- missing template $vm_template"
    FAIL_COUNT=$((FAIL_COUNT+1))
    return
  fi

  local fixture_dir
  fixture_dir="$(mktemp -d)"
  # 120 clones of a real "good" VM in one namespace -- same template
  # alert-coverage-gap already uses, just replicated with unique names so
  # the per-VM findings blob (not the fixture file itself) is what grows.
  jq -n --slurpfile base "$vm_template" '
    { apiVersion: "v1", kind: "List",
      items: [range(120) as $i | $base[0]
        | .metadata.name = "argmax-vm-\($i)"
        | .metadata.namespace = "bsod-test"] }
  ' > "$fixture_dir/vms.json"
  if [ -f "$FIXTURES_DIR/alert-coverage-gap/clusterversion.txt" ]; then
    cp "$FIXTURES_DIR/alert-coverage-gap/clusterversion.txt" "$fixture_dir/"
  fi

  local out actual_exit
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --json "$NS" 2>&1)
  actual_exit=$?
  rm -rf "$fixture_dir"

  local ok=1
  # exit is 0 or 1 (FAIL findings present) -- both are legitimate outcomes.
  # exit 2 is the script's own "jq/oc missing or usage error" code and would
  # indicate something else entirely broke.
  if [ "$actual_exit" -ne 0 ] && [ "$actual_exit" -ne 1 ]; then
    echo "FAIL: $label -- expected exit 0 or 1, got $actual_exit"
    ok=0
  fi
  if grep -qi 'argument list too long' <<<"$out"; then
    echo "FAIL: $label -- regressed: 'Argument list too long' reappeared"
    ok=0
  fi
  if ! jq -e '.summary' <<<"$out" >/dev/null 2>&1; then
    echo "FAIL: $label -- output is not valid JSON with a .summary (this is exactly the failure mode: jq's own E2BIG makes the command substitution produce nothing)"
    ok=0
  fi
  local actual_total_vms
  actual_total_vms=$(jq -r '.summary.total_vms // "MISSING"' <<<"$out" 2>/dev/null)
  if [ "$actual_total_vms" != "120" ]; then
    echo "FAIL: $label -- expected .summary.total_vms == 120, got $actual_total_vms"
    ok=0
  fi
  local actual_vms_len
  actual_vms_len=$(jq -r '.vms | length' <<<"$out" 2>/dev/null || echo "MISSING")
  if [ "$actual_vms_len" != "120" ]; then
    echo "FAIL: $label -- expected .vms to have 120 entries (one per VM), got $actual_vms_len"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label (exit=$actual_exit, total_vms=$actual_total_vms, valid JSON)"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output (first 2000 chars): $label ----"
    echo "$out" | head -c 2000
    echo
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_argmax_guard_case

# --- F-07: the cluster-scope VM list must be acquired through _oc_fetch ------
#
# Both halves of this regression were live simultaneously: the fetch discarded
# its `oc` error (so the ACQUISITION ERRORS banner never printed for it) AND it
# had no retry (so a 429 became a permanent UNKNOWN, which --fail-on-unknown
# turns into a blocked migration wave).
#
# These assert BEHAVIOUR, not the call site: they fail against the pre-fix tree
# and pass after, without caring how the fetch is spelled.
run_cluster_scope_fetch_acquisition_case() {
  local label="cluster-scope VM fetch (F-07: error surfaced in ACQUISITION ERRORS)"
  local fixture_dir="$FIXTURES_DIR/good"
  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        MOCK_OC_FAIL_PATTERN="get vm -n $NS -o json" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --verbose "$NS" win2k22-good 2>&1)

  local ok=1
  # The banner must fire at all -- pre-fix it did not, because nothing had
  # appended to ACQUISITION_ERRORS for this fetch.
  if ! grep -q 'ACQUISITION ERRORS' <<<"$out"; then
    echo "FAIL: $label -- no ACQUISITION ERRORS banner; the operator sees [UNKN] with no cause"
    ok=0
  fi
  # ...and it must name THIS fetch, carrying the underlying oc error text.
  if ! grep -qE 'VMs in namespace .*cluster-scope.*Unauthorized' <<<"$out"; then
    echo "FAIL: $label -- banner does not name the cluster-scope VM fetch with its oc error"
    ok=0
  fi
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_cluster_scope_fetch_acquisition_case

run_cluster_scope_fetch_retry_case() {
  local label="cluster-scope VM fetch (F-07: transient 429 retried, not fatal)"
  local fixture_dir="$FIXTURES_DIR/good"
  local counter; counter="$(mktemp)"
  rm -f "$counter"
  local out
  # Fail exactly once, with a message _oc_fetch must classify as TRANSIENT
  # (a permanent authz error must still short-circuit -- that is R-24's
  # deliberate asymmetry, covered by the api-* scenarios above).
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        MOCK_OC_FAIL_PATTERN="get vm -n $NS -o json" \
        MOCK_OC_FAIL_MESSAGE='error: the server has received too many requests and has asked us to try again later (429)' \
        MOCK_OC_FAIL_TIMES=1 \
        MOCK_OC_FAIL_COUNTER="$counter" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        "$AUDIT_SCRIPT" --verbose "$NS" win2k22-good 2>&1)
  local failed_times; failed_times=$(cat "$counter" 2>/dev/null || echo 0)
  rm -f "$counter"

  local ok=1
  if [ "$failed_times" != "1" ]; then
    echo "FAIL: $label -- harness did not inject exactly one failure (got $failed_times)"
    ok=0
  fi
  if ! grep -q 'recovered VMs in namespace' <<<"$out"; then
    echo "FAIL: $label -- fetch was not retried; a 429 still becomes a permanent UNKNOWN"
    ok=0
  fi
  # Recovery means the data really arrived: no acquisition error should remain.
  if grep -q 'ACQUISITION ERRORS' <<<"$out"; then
    echo "FAIL: $label -- retry reported recovery but an acquisition error was still recorded"
    ok=0
  fi
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_cluster_scope_fetch_retry_case

run_permanent_misconfig_no_retry_case() {
  local label="F-11: local kubeconfig misconfiguration is not retried"
  local fixture_dir="$FIXTURES_DIR/good"
  local counter; counter="$(mktemp)"; rm -f "$counter"
  local out
  # `oc`'s real message when the kubeconfig carries no usable credentials. No
  # retry can fix it, so the budget must not be spent: measured live at 38s
  # vs 1s across one audit before this was classified as permanent.
  # MOCK_OC_FAIL_TIMES=1 means a retry WOULD have succeeded -- so if the fetch
  # is retried, the attempt counter climbs past 1 and this fails.
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        MOCK_OC_FAIL_PATTERN="get vm -n $NS -o json" \
        MOCK_OC_FAIL_MESSAGE='error: Missing or incomplete configuration info.  Please point to an existing, complete config file:' \
        MOCK_OC_FAIL_TIMES=1 \
        MOCK_OC_FAIL_COUNTER="$counter" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        "$AUDIT_SCRIPT" --verbose "$NS" win2k22-good 2>&1)
  local attempts; attempts=$(cat "$counter" 2>/dev/null || echo 0)
  rm -f "$counter"

  local ok=1
  if [ "$attempts" != "1" ]; then
    echo "FAIL: $label -- fetch attempted $attempts time(s); a permanent local misconfiguration must be attempted once"
    ok=0
  fi
  if grep -q 'recovered VMs in namespace' <<<"$out"; then
    echo "FAIL: $label -- reported recovery, so the permanent error was retried"
    ok=0
  fi
  # It must still be REPORTED -- classifying it as permanent is about not
  # retrying, never about staying quiet.
  if ! grep -q 'ACQUISITION ERRORS' <<<"$out"; then
    echo "FAIL: $label -- permanent error was not surfaced in the banner"
    ok=0
  fi
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_permanent_misconfig_no_retry_case

# --- F-06: BSOD_CLUSTER_CACHE_DIR is a public contract and must be safe ------
#
# The shipped caller (cnv-mtv-plan-gate.sh) uses mktemp + trap, so it was
# always safe. These pin the behaviour for the OTHER callers the variable is
# advertised to -- an operator's own wave loop pointing it at a persistent
# directory, which is the obvious reading of the CHANGELOG's "lets a fleet
# caller warm those fetches once".
run_cache_identity_cases() {
  local fixture_dir="$FIXTURES_DIR/good"
  local dir; dir="$(mktemp -d)"

  _cache_run() {
    PATH="$MOCK_BIN_DIR:$PATH" \
    MOCK_OC_FIXTURE_DIR="$fixture_dir" \
    BSOD_CLUSTER_CACHE_DIR="$dir" \
    BSOD_SKIP_MICROCODE_PROBE=1 \
    BSOD_SKIP_PROM_QUERY=1 \
    BSOD_OC_RETRIES=0 \
    "$AUDIT_SCRIPT" --verbose --all-namespaces 2>&1
  }
  _assert() {
    local label="$1" cond="$2"
    if [ "$cond" = "1" ]; then
      echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
    else
      echo "FAIL: $label"; FAIL_COUNT=$((FAIL_COUNT+1))
    fi
  }

  # Warm the cache, then confirm a second run reuses it rather than discarding.
  _cache_run >/dev/null 2>&1
  local stamp="$dir/.bsod-cache-identity"
  local n
  n=$(_cache_run | grep -c 'cache discarded' || true)
  _assert "cache identity (same cluster, fresh -> reused)" "$([ "$n" -eq 0 ] && echo 1 || echo 0)"

  # A context switch to a different cluster must invalidate: every cached
  # answer then describes the WRONG fleet, not merely an older one.
  printf 'server=https://other-cluster.example:6443\n%s\n' "$(date +%s)" > "$stamp"
  local discard_out discard_err
  discard_err="$(mktemp)"
  discard_out=$(_cache_run 2>"$discard_err")
  n=$(printf '%s' "$discard_out" | grep -c 'different cluster' || true)
  _assert "cache identity (different cluster -> discarded)" "$([ "$n" -ge 1 ] && echo 1 || echo 0)"

  # LIVE-FOUND REGRESSION: asserting only that the NOTICE appears is not
  # enough. _cache_identity_ok was originally called from _oc_cache_path,
  # which runs as `$(...)` -- so the notice was captured INTO the cache path,
  # giving a two-line value and a broken redirect on the next write. The
  # audit still printed the message and still produced a report, so a
  # message-only assertion passed while the cache was corrupt. Only a real
  # cluster exposed it (under the mock, `oc whoami --show-server` always
  # returns the same value, so a cold cache never disagrees with a warm one
  # in the same process). Assert the CONSEQUENCES instead: no shell errors,
  # and the cache is actually rebuilt.
  _assert "cache discard emits no shell error (notice must not pollute a path)" \
    "$(grep -qE 'line [0-9]+:' "$discard_err" && echo 0 || echo 1)"
  local rebuilt=("$dir"/CACHED_NODES_JSON.*.json)
  _assert "cache discard repopulates rather than leaving it empty" \
    "$([ -f "${rebuilt[0]}" ] && echo 1 || echo 0)"
  rm -f "$discard_err"

  # Same cluster but beyond the TTL: bounds the rebuilt-cluster case that a
  # server URL alone cannot detect.
  local server_line; server_line=$(head -1 "$stamp")
  printf '%s\n%s\n' "$server_line" "$(( $(date +%s) - 100000 ))" > "$stamp"
  n=$(_cache_run | grep -c 'older than' || true)
  _assert "cache identity (stale beyond TTL -> discarded)" "$([ "$n" -ge 1 ] && echo 1 || echo 0)"

  # SAFETY: purging must remove only files this script owns. A caller may
  # point the variable at a directory holding other data, and deleting that
  # would be far worse than serving a stale cache.
  echo "PRECIOUS" > "$dir/user-data.txt"
  printf 'server=https://yet-another.example:6443\n%s\n' "$(date +%s)" > "$stamp"
  _cache_run >/dev/null 2>&1
  _assert "cache purge leaves non-cache files untouched" \
    "$([ -f "$dir/user-data.txt" ] && [ "$(cat "$dir/user-data.txt")" = "PRECIOUS" ] && echo 1 || echo 0)"

  # A changed QUERY must not be answered from the old query's file. Simulated
  # by renaming a cache entry onto a key that no current query hashes to: the
  # audit must ignore it and refetch rather than serve it.
  rm -f "$dir"/*.json
  _cache_run >/dev/null 2>&1
  local nodes_files=("$dir"/CACHED_NODES_JSON.*.json)
  if [ -f "${nodes_files[0]}" ]; then
    echo '{"items":[{"metadata":{"name":"POISONED"}}]}' > "$dir/CACHED_NODES_JSON.000000.json"
    _assert "cache key covers the oc query (stray key not served)" \
      "$(_cache_run | grep -qi 'POISONED' && echo 0 || echo 1)"
  else
    echo "FAIL: cache key covers the oc query -- no CACHED_NODES_JSON entry was written"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi

  rm -rf "$dir"
  unset -f _cache_run _assert
}
run_cache_identity_cases

# --- F-03: per-VM lookups must stay O(1) ------------------------------------
#
# The index was built once but every per-VM read piped the WHOLE index through
# a fresh jq, so the intended O(1) lookup was O(N) -- four times per VM, i.e.
# O(N^2) overall on the migration-blocking path.
#
# A wall-clock assertion would be flaky in CI and, worse, non-discriminating:
# the quadratic term is partly masked by a large linear constant, so a
# time(2N)/time(N) ratio does not cleanly separate the two shapes at testable
# fleet sizes. These pin the STRUCTURE that makes it O(1), plus the correctness
# edge cases the file-backed index introduces.
run_index_structure_case() {
  local label="F-03: per-VM lookups do not re-parse a whole-namespace blob"
  local ok=1

  # A regression would have to reintroduce a variable holding the entire
  # index and pipe it per VM. Both halves of that shape are rejected.
  if grep -qE '^\s*CACHED_VM_INDEX=|^\s*CACHED_VMI_INDEX=' "$AUDIT_SCRIPT"; then
    echo "FAIL: $label -- a whole-document index variable was reintroduced"
    ok=0
  fi
  # shellcheck disable=SC2016  # a literal grep pattern, not an expansion
  if grep -qE 'echo "\$CACHED_(VM|VMI)_INDEX"' "$AUDIT_SCRIPT"; then
    echo "FAIL: $label -- a per-VM lookup pipes the full index through jq again"
    ok=0
  fi
  # And the O(1) path must actually be the one in use.
  # shellcheck disable=SC2016  # a literal grep pattern, not an expansion
  if ! grep -q '_index_get "\$CACHED_VM_INDEX_DIR"' "$AUDIT_SCRIPT"; then
    echo "FAIL: $label -- VM spec lookup no longer goes through _index_get"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_index_structure_case

run_index_correctness_case() {
  local label="F-03: file-backed index round-trips awkward VM objects"
  local fixture_dir; fixture_dir="$(mktemp -d)"

  # Names carrying dots (legal DNS-1123 subdomains, and real in the field for
  # FQDN-style VM names) become part of a filename, and a spec carrying tabs,
  # quotes and newlines is what the name<TAB>json split has to survive. JSON
  # escapes all three inside strings, which is why the split is lossless --
  # this proves it rather than asserting it.
  jq -n --slurpfile base "$FIXTURES_DIR/alert-coverage-gap/vm.json" '
    { apiVersion: "v1", kind: "List",
      items: [ $base[0]
                 | .metadata.name = "win.dotted.name"
                 | .metadata.namespace = "bsod-test"
                 | .metadata.annotations["bsod.test/awkward"] = "tab\there quote\"here newline\nhere"
             ] }
  ' > "$fixture_dir/vms.json"
  [ -f "$FIXTURES_DIR/alert-coverage-gap/clusterversion.txt" ] && \
    cp "$FIXTURES_DIR/alert-coverage-gap/clusterversion.txt" "$fixture_dir/"

  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --json "$NS" 2>&1)
  rm -rf "$fixture_dir"

  local ok=1
  # The failure mode if the index breaks is "cannot read VM" -- the VM is
  # found by name in the list, then its object cannot be retrieved.
  if grep -q 'cannot read VM' <<<"$out"; then
    echo "FAIL: $label -- index lookup failed for a dotted name / awkward spec"
    ok=0
  fi
  if ! jq -e '.summary.total_vms == 1' <<<"$out" >/dev/null 2>&1; then
    echo "FAIL: $label -- expected 1 VM audited, got: $(jq -c '.summary.total_vms' <<<"$out" 2>/dev/null)"
    ok=0
  fi
  if ! jq -e '[.vms[].name] | index("win.dotted.name")' <<<"$out" >/dev/null 2>&1; then
    echo "FAIL: $label -- the dotted-name VM is missing from .vms[]"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_index_correctness_case

# --- R-49: Gate 21 wording must soften on a running VM, not just on a stopped
# one -- run_case only asserts FAIL/WARN/UNKNOWN counts and exit code, never
# message text, so the actual wording swap needs its own assertion. -------
run_gate21_running_vm_wording_case() {
  local label="R-49: Gate 21 softens 'may fail to boot at all' wording when the VM is running"

  local out_stopped
  out_stopped=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/no-driver-source" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$FIXTURES_DIR/no-driver-source/no-such-guest-evidence" \
        "$AUDIT_SCRIPT" --verbose "$NS" win2k22-no-driver-source 2>&1)

  local out_running
  out_running=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/no-driver-source-running" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$FIXTURES_DIR/no-driver-source-running/no-such-guest-evidence" \
        "$AUDIT_SCRIPT" --verbose "$NS" win2k22-no-driver-source 2>&1)

  local ok=1
  # Stopped VM keeps the original, unsoftened present-tense wording -- no
  # live evidence exists that the driver has EVER worked for this VM.
  if ! grep -qF 'Windows Setup has no inbox virtio-blk/vioscsi driver and may fail to boot at all' <<<"$out_stopped"; then
    echo "FAIL: $label -- stopped-VM scenario lost its original wording"
    ok=0
  fi
  if grep -qF 'this VM is currently running' <<<"$out_stopped"; then
    echo "FAIL: $label -- stopped-VM scenario incorrectly claims the VM is running"
    ok=0
  fi
  # Running VM gets the softened, future-tense wording -- current boot
  # already works; the risk is a future rebuild/reprovision, not a present
  # outage on a machine that is demonstrably up.
  if ! grep -qF 'this VM is currently running, so its CURRENT boot already has a working driver' <<<"$out_running"; then
    echo "FAIL: $label -- running-VM scenario did not get the softened wording"
    ok=0
  fi
  if grep -qF 'may fail to boot at all' <<<"$out_running"; then
    echo "FAIL: $label -- running-VM scenario still uses the present-tense 'may fail to boot at all' wording"
    ok=0
  fi
  # Severity must NOT change -- the future-rebuild risk is real regardless of
  # current running state (design decision, not an oversight).
  local warn_stopped warn_running
  warn_stopped=$(grep -c '\[WARN\]' <<<"$out_stopped" || true)
  warn_running=$(grep -c '\[WARN\]' <<<"$out_running" || true)
  if [ "$warn_stopped" -ne "$warn_running" ]; then
    echo "FAIL: $label -- WARN count changed between stopped ($warn_stopped) and running ($warn_running); severity must stay identical, only wording softens"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_gate21_running_vm_wording_case

# --- R-49: fleet SUMMARY must separate the live QGA channel (Gate 13) from
# the deep guest-evidence FILE gap (Gates 15/16) -- a fleet where QGA is
# confirmed working on most VMs but nobody has run the deep file-collector
# must not read, at the summary level, like QGA itself is broken everywhere.
# Uses qga-fleet-mixed (3 VMs: one QGA-OK, one QGA-WARN, one stopped) so the
# arithmetic in both new blocks is actually exercised, not just their
# presence. -------------------------------------------------------------
run_qga_fleet_summary_wording_case() {
  local label="R-49: the summary keeps guest agent status and missing guest files apart"
  local fixture_dir="$FIXTURES_DIR/qga-fleet-mixed"

  local out
  out=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$fixture_dir" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$fixture_dir/no-such-guest-evidence" \
        "$AUDIT_SCRIPT" --verbose "$NS" 2>&1)

  local ok=1
  if ! grep -qF 'Guest agent (Gate 13): reporting on 1 VM(s), not reporting on 1, not running: 1' <<<"$out"; then
    echo "FAIL: $label -- guest agent line missing or has the wrong counts"
    ok=0
  fi
  # Missing guest FILES must read as its own problem, not as a broken agent.
  if ! grep -qF 'Gate 15: Driver version is not known' <<<"$out"; then
    echo "FAIL: $label -- missing guest files are not listed under Gate 15"
    ok=0
  fi
  if ! grep -qF 'Get the guest agent running on: vm-qga-warn.' <<<"$out"; then
    echo "FAIL: $label -- NEXT STEPS does not name the VM without a guest agent"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label ----"
    echo "$out"
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_qga_fleet_summary_wording_case

# --- --only-gate: run exactly the named gate number(s), independent of and
# more precise than --stop-code (which pulls in every gate sharing a stop
# code -- 0x7B alone spans gates 1, 2, 14, 15, 17, 19, 21, 23). run_case only asserts
# aggregate FAIL/WARN/UNKNOWN counts, so which INDIVIDUAL gates ran needs its
# own assertion here. -----------------------------------------------------
run_only_gate_filter_case() {
  local label="--only-gate: exact single-gate isolation and cross-checks"
  local ok=1

  local guest_dir="$FIXTURES_DIR/good/no-such-guest-evidence"

  # 1. --only-gate 2 alone: exactly Gate 2's header appears, no other gate's.
  local out_single
  out_single=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/good" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_dir" \
        "$AUDIT_SCRIPT" --verbose --only-gate 2 "$NS" win2k22-good 2>&1 | grep -v "\[SKIP\] (")

  if ! grep -qF -- '-- Gate 2: machine type' <<<"$out_single"; then
    echo "FAIL: $label -- --only-gate 2 did not run Gate 2"
    ok=0
  fi
  local gate_header_count
  gate_header_count=$(grep -cE -- '^-- Gate [0-9]+' <<<"$out_single" || true)
  if [ "$gate_header_count" -ne 1 ]; then
    echo "FAIL: $label -- --only-gate 2 ran $gate_header_count gate(s), expected exactly 1"
    ok=0
  fi

  # 2. --only-gate 1,2,21: all three share stop code 0x7B with gates 14/15/17/19/23,
  # but only the three explicitly named may run.
  local out_multi
  out_multi=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/good" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_dir" \
        "$AUDIT_SCRIPT" --verbose --only-gate 1,2,21 "$NS" win2k22-good 2>&1 | grep -v "\[SKIP\] (")

  for g in '-- Gate 1: boot disk' '-- Gate 2: machine type' '-- Gate 21: virtio-win driver source'; do
    if ! grep -qF -- "$g" <<<"$out_multi"; then
      echo "FAIL: $label -- --only-gate 1,2,21 missing expected '$g'"
      ok=0
    fi
  done
  for g in '-- Gate 15:' '-- Gate 17:' '-- Gate 19:'; do
    if grep -qF -- "$g" <<<"$out_multi"; then
      echo "FAIL: $label -- --only-gate 1,2,21 unexpectedly ran '$g' (shares stop code 0x7B but was not named)"
      ok=0
    fi
  done

  # 3. Invalid gate number: fast, clear rejection (exit 2), no gate output.
  local out_invalid actual_exit_invalid
  out_invalid=$("$AUDIT_SCRIPT" --verbose --only-gate 99 "$NS" win2k22-good 2>&1)
  actual_exit_invalid=$?
  if [ "$actual_exit_invalid" -ne 2 ]; then
    echo "FAIL: $label -- --only-gate 99 exited $actual_exit_invalid, expected 2"
    ok=0
  fi
  if ! grep -qF "Invalid --only-gate value '99'" <<<"$out_invalid"; then
    echo "FAIL: $label -- --only-gate 99 did not print the expected validation error"
    ok=0
  fi

  # 4. Gate 20's stop-code "*" always-on sentinel must NOT exempt it from
  # --only-gate: excluding gate 20 must skip it like any other gate, and
  # --verbose must attribute the skip to --only-gate, not stale
  # "stop-code filter excludes" wording (that message predates this flag and
  # would be misleading here since no --stop-code was given at all).
  local out_cluster
  out_cluster=$(PATH="$MOCK_BIN_DIR:$PATH" \
        MOCK_OC_FIXTURE_DIR="$FIXTURES_DIR/good" \
        BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 \
        BSOD_GUEST_EVIDENCE_DIR="$guest_dir" \
        "$AUDIT_SCRIPT" --verbose --only-gate 2 --verbose --cluster-scope-only "$NS" 2>&1)

  if ! grep -qF -- '-- Gate 20: [SKIP] (--only-gate excludes gate 20)' <<<"$out_cluster"; then
    echo "FAIL: $label -- --only-gate 2 --verbose did not correctly skip/attribute Gate 20"
    ok=0
  fi
  if grep -qF -- 'stop-code filter excludes' <<<"$out_cluster"; then
    echo "FAIL: $label -- --only-gate-caused skips must not print stale 'stop-code filter excludes' wording"
    ok=0
  fi

  if [ "$ok" -eq 1 ]; then
    echo "PASS: $label"
    PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "---- captured output: $label (single) ----"
    echo "$out_single"
    echo "---- captured output: $label (multi) ----"
    echo "$out_multi"
    echo "---- captured output: $label (cluster) ----"
    echo "$out_cluster"
    echo "---- end captured output: $label ----"
    FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_only_gate_filter_case

# The running guest agent's OS version outranks the labels. MTV sets no OS label
# on imported VMs, so a Server 2022 VM used to get Gate 9's Server 2025 warning,
# which blocks with --strict (seen on OCP 4.18 with MTV 2.10).
# run_agent_os_case <label> <gate> <fixture> <os label or ""> <agent OS or ""> <expected line> [Windows build]
run_agent_os_case() {
  local label="agent OS: $1" gate="$2" src="$FIXTURES_DIR/$3" os_label="$4" agent="$5" want="$6" dir out name
  dir=$(mktemp -d)
  cp "$src"/*.json "$dir/"
  name=$(jq -r .metadata.name "$src/vm.json")
  jq --arg os "$os_label" '(.metadata, .spec.template.metadata) |= (del(.annotations, .labels)
      | if $os == "" then . elif $os == "EMPTY" then .annotations["vm.kubevirt.io/os"] = "" elif $os == "LABEL" then . else .annotations["vm.kubevirt.io/os"] = $os end)
      | if $os == "LABEL" then .metadata.labels["vm.kubevirt.io/os"] = "windows2k22"
          | .spec.template.metadata.annotations["vm.kubevirt.io/os"] = "" else . end' "$src/vm.json" > "$dir/vm.json"
  jq -n --slurpfile vm "$src/vm.json" --arg os "$agent" --arg build "${7:-20348}" '{metadata: ($vm[0].metadata | {name, namespace}),
      spec: $vm[0].spec.template.spec, status: {phase: "Running", nodeName: "worker-1",
      guestOSInfo: (if $os == "" then {} else {id: "mswindows", name: "Microsoft Windows", prettyName: $os, kernelRelease: $build} end)}}' > "$dir/vmi.json"
  out=$(PATH="$MOCK_BIN_DIR:$PATH" MOCK_OC_FIXTURE_DIR="$dir" BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 "$AUDIT_SCRIPT" --verbose --only-gate "$gate" "$NS" "$name" 2>&1)
  rm -rf "$dir"
  if grep -qF -- "$want" <<<"$out"; then
    echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else
    echo "FAIL: $label -- expected: $want"; echo "$out"; FAIL_COUNT=$((FAIL_COUNT+1))
  fi
}
run_agent_os_case "Gate 9 passes an unlabelled Server 2022 VM" 9 amd-nodes "" "Windows Server 2022 Datacenter Evaluation" \
  "[ OK ] arch-capabilities not disabled, but guest is positively identified as 'Windows Server 2022"
run_agent_os_case "Gate 9 warns when the label is old" 9 amd-nodes windows2k22 "Windows Server 2025 Standard" "[WARN] AMD cluster + arch-capabilities"
run_agent_os_case "Gate 9 warns when no version is known" 9 amd-nodes "" "" "[WARN] AMD cluster + arch-capabilities"
run_agent_os_case "Gate 9 keeps the label when the agent gives no version" 9 amd-nodes windows2k22 "Microsoft Windows" "[ OK ] arch-capabilities not disabled"
run_agent_os_case "Gate 9 warns when MTV left the annotation empty" 9 amd-nodes EMPTY "" "[WARN] AMD cluster + arch-capabilities"
run_agent_os_case "Gate 9 uses the OS label of the VM itself" 9 amd-nodes LABEL "" "[ OK ] arch-capabilities not disabled"
run_agent_os_case "Gate 14 knows Windows 11 is a desktop edition" 14 desktop-oversocket "" "Windows 11 Enterprise" "exceeds the Windows Desktop limit"
run_agent_os_case "Gate 9 knows a Windows 11 that calls itself Windows 10" 9 amd-nodes windows11 "Windows 10 Pro" "[WARN] AMD cluster + arch-capabilities" 26200
run_agent_os_case "Gate 9 passes a real Windows 10" 9 amd-nodes windows10 "Windows 10 Pro" "[ OK ] arch-capabilities not disabled" 19045
run_agent_os_case "Gate 21 warns for Server 2025" 21 known-bad-image "" "Windows Server 2025 Standard" "guest OS is Windows Server 2025"
run_agent_os_case "Gate 21 warns for the label windows2k25" 21 known-bad-image windows2k25 "" "guest OS is Windows Server 2025"
run_agent_os_case "Gate 21 warns when the label has no version" 21 known-bad-image windows "" "could not be positively identified"
run_agent_os_case "Gate 21 passes Server 2022" 21 known-bad-image "" "Windows Server 2022 Standard" "positively identified as a different Windows version"

# Gate 14, size limits (KCS-7150614, KCS-7150086). Both layers read these vectors.
_vector_diff=$(bash -c '
  source "$1/scripts/lib/gates/gate-14.sh"
  jq -c ".vectors[]" "$1/tests/fixtures/size-limit-vectors.json" | while IFS= read -r c; do
    OCP_VERSION=$(jq -r .ocp_version <<<"$c")
    vm=$(jq -c "{spec: {template: {spec: {domain}}}, status: {conditions: [{type: \"RestartRequired\", status: (if .restart_required then \"True\" else \"False\" end)}]}}" <<<"$c")
    vmi=$(jq -c "if .vmi_domain then {spec: {domain: .vmi_domain}} else null end" <<<"$c")
    got=$(_g14_size_limits "$vm" "$vmi" "$(jq -c "{items: [{spec: {configuration: .config}}]}" <<<"$c")")
    want=$(jq -r ".expect | [.vcpus, .max_vcpus, .memory_gib * 1073741824, .max_memory_gib * 1073741824, (if .projected then \"yes\" else \"no\" end)] | map(tostring) | join(\" \")" <<<"$c")
    [ "$got" = "$want" ] || echo "$(jq -r .name <<<"$c"): got [$got], expected [$want]"
  done' _ "$REPO_ROOT" 2>&1)
if [ -z "$_vector_diff" ]; then echo "PASS: size limits match the shared vectors"; PASS_COUNT=$((PASS_COUNT+1))
else echo "FAIL: size limits"; echo "$_vector_diff"; FAIL_COUNT=$((FAIL_COUNT+1)); fi

# Which nodes can take a VM (Gates 4 and 6). Both layers read these vectors.
_vector_diff=$(cd "$REPO_ROOT" && bash -c '
  source scripts/lib/gates/gate-04.sh
  jq -c ".vectors[]" tests/fixtures/cpu-migration-vectors.json | {
    n=0
    while IFS= read -r c; do
      n=$((n + 1)) _CM_CACHE=()
      CACHED_NODES_JSON=$(jq -c "{items: [.nodes | to_entries[] | {metadata: {name: .key, labels: .value}}]}" <<<"$c")
      IFS=$(printf "\037") read -r name want model node from selector < <(jq -r "[.name, .status + \"|\" + .text, .args.model // \"host-model\",
        .args.node // \"\", .args.migrated_from // \"\", (.args.selector // {} | tojson)] | join(\"\\u001f\")" <<<"$c")
      _cpu_migration "$model" "$node" "$from" "$selector"
      [ "$_CM_STATUS|$_CM_TEXT" = "$want" ] || echo "$name: got [$_CM_STATUS|$_CM_TEXT], expected [$want]"
    done
    [ "$n" -gt 20 ] || echo "only $n vectors were read"
  }' 2>&1)
if [ -z "$_vector_diff" ]; then echo "PASS: CPU migration matches the shared vectors"; PASS_COUNT=$((PASS_COUNT+1))
else echo "FAIL: CPU migration"; echo "$_vector_diff"; FAIL_COUNT=$((FAIL_COUNT+1)); fi

# Nested virtualization on Sapphire Rapids nodes (Gate 7). Both layers read these vectors.
_vector_diff=$(cd "$REPO_ROOT" && bash -c '
  source scripts/lib/gates/gate-07.sh
  SPR_FIXED_BUILDS=$(jq -c .fixed_builds shared/sapphire-rapids-fixed-builds.json)
  d=$(mktemp -d) n=0
  while IFS= read -r c; do
    n=$((n + 1)); rm -f "$d"/*
    CACHED_NODES_JSON=$(jq -c "{items: [{metadata: {labels: (if .node == \"\" then {} else {\"host-model-cpu.node.kubevirt.io/\\(.node)\": \"true\"} end)}}]}" <<<"$c")
    jq -e ".guest | has(\"bcd\")" <<<"$c" >/dev/null && { printf "\357\273\277"; jq -r .guest.bcd <<<"$c"; } > "$d/BcdHypervisorLaunchType.txt"
    jq -e ".guest | has(\"vbs\")" <<<"$c" >/dev/null && { printf "\357\273\277"; jq "{VirtualizationBasedSecurityStatus: .guest.vbs}" <<<"$c"; } > "$d/DeviceGuardStatus.json"
    jq -e ".guest | has(\"features\")" <<<"$c" >/dev/null && { printf "\357\273\277"; jq .guest.features <<<"$c"; } > "$d/GuestFeatures.json"
    jq -e ".guest | has(\"build\")" <<<"$c" >/dev/null && { printf "\357\273\277"; jq -r .guest.build <<<"$c"; } > "$d/WindowsBuild.txt"
    _g7_sapphire "$(jq -r .model <<<"$c")" "$(jq "if .annotation then 1 else 0 end" <<<"$c")" "$d"
    [ "$_G7_STATUS" = "$(jq -r .expect <<<"$c")" ] || echo "$(jq -r .name <<<"$c"): got $_G7_STATUS"
  done < <(jq -c ".vectors[]" tests/fixtures/sapphire-rapids-vectors.json)
  rm -rf "$d"
  [ "$n" -ge 28 ] || echo "only $n vectors were read"' 2>&1)
if [ -z "$_vector_diff" ]; then echo "PASS: Sapphire Rapids matches the shared vectors"; PASS_COUNT=$((PASS_COUNT+1))
else echo "FAIL: Sapphire Rapids"; echo "$_vector_diff"; FAIL_COUNT=$((FAIL_COUNT+1)); fi

# run_size_case <label> <domain changes> <OS> <amd|intel> <stopped|booting|agent> <expected line, or !text that must be absent> [failing oc calls] [option...]
run_size_case() {
  local label="size limits: $1" dir out name want="$6" deny="${7:-}" src ok=0
  [ "$4" = amd ] && src="$FIXTURES_DIR/amd-milan" || src="$FIXTURES_DIR/good"
  dir=$(mktemp -d); cp "$src/nodes.json" "$dir/"
  name=$(jq -r .metadata.name "$FIXTURES_DIR/good/vm.json")
  jq --argjson d "$2" --arg os "$3" '.spec.template.spec.domain |= (del(.cpu, .memory, .resources) + $d)
    | .metadata.labels = {"vm.kubevirt.io/os": $os} | .spec.template.metadata.labels = {}
    | .spec.template.metadata.annotations = {"vm.kubevirt.io/os": $os}' "$FIXTURES_DIR/good/vm.json" > "$dir/vm.json"
  [ "$5" = stopped ] || jq --arg s "$5" --slurpfile n "$dir/nodes.json" '{metadata: (.metadata | {name, namespace}), spec: .spec.template.spec,
    status: {phase: "Running", nodeName: $n[0].items[0].metadata.name, guestOSInfo: (if $s == "agent" then {id: "mswindows"} else {} end)}}' "$dir/vm.json" > "$dir/vmi.json"
  out=$(PATH="$MOCK_BIN_DIR:$PATH" MOCK_OC_FIXTURE_DIR="$dir" MOCK_OC_FAIL_PATTERN="$deny" BSOD_SKIP_MICROCODE_PROBE=1 \
        BSOD_SKIP_PROM_QUERY=1 BSOD_OC_RETRIES=0 "$AUDIT_SCRIPT" --verbose "${@:8}" "$NS" "$name" 2>&1)
  rm -rf "$dir"
  if [ "${want:0:1}" = "!" ]; then grep -qF -- "${want:1}" <<<"$out" || ok=1; else grep -qF -- "$want" <<<"$out" && ok=1; fi
  if [ "$ok" -eq 1 ] && grep -qF -- "-- Gate 14:" <<<"$out"; then echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else echo "FAIL: $label -- expected: $want"; echo "$out" | grep -A8 "Gate 14"; FAIL_COUNT=$((FAIL_COUNT+1)); fi
}
BIG_CPU='{"cpu":{"cores":64,"sockets":1}}'
BOOTED_CPU='{"cpu":{"cores":64,"sockets":1,"maxSockets":4}}'
BIG_MEMORY='{"cpu":{"cores":8},"memory":{"guest":"384Gi"}}'
BOOTED_MEMORY='{"cpu":{"cores":8,"sockets":1,"maxSockets":4},"memory":{"guest":"384Gi","maxGuest":"1536Gi"}}'
run_size_case "64 vCPUs warn" "$BIG_CPU" windows2k22 intel stopped "[WARN] the VM can grow to 256 vCPUs"
run_size_case "without sockets there is no CPU hotplug" '{"cpu":{"cores":128}}' windows2k22 intel stopped "!7150614"
run_size_case "63 vCPUs do not" '{"cpu":{"cores":63,"sockets":1}}' windows2k22 intel stopped "!7150614"
run_size_case "the article's workaround passes" '{"cpu":{"cores":96,"maxSockets":2}}' windows2k22 intel stopped "!7150614"
run_size_case "a VM that did not boot warns" "$BOOTED_CPU" windows2k22 intel booting "[WARN] the VM can grow to 256 vCPUs"
run_size_case "a Windows that runs passes" "$BOOTED_CPU" windows2k22 intel agent "[ OK ] up to 256 vCPUs"
run_size_case "--stop-code 0x7B includes it" "$BIG_CPU" windows2k22 intel stopped "[WARN] the VM can grow to 256 vCPUs" "" --stop-code 0x7B
run_size_case "--strict blocks on the vCPU limit" "$BIG_CPU" windows2k22 intel stopped "[FAIL] the VM can grow to 256 vCPUs" "" --strict
run_size_case "--strict keeps the memory limit a warning" "$BIG_MEMORY" windows11 amd stopped "[WARN] Windows 11 on AMD can grow to 1536 GiB" "" --strict
run_size_case "unreadable configuration is UNKNOWN" "$BIG_CPU" windows2k22 intel stopped "[UNKN] the KubeVirt configuration" "get kubevirt"
run_size_case "a small VM does not need the configuration" '{"cpu":{"cores":2}}' windows2k22 intel stopped "![UNKN] the KubeVirt" "get kubevirt"
run_size_case "Windows 11 with 384 GiB on AMD warns" "$BIG_MEMORY" windows11 amd stopped "[WARN] Windows 11 on AMD can grow to 1536 GiB"
run_size_case "Windows 11 on Intel passes" "$BIG_MEMORY" windows11 intel stopped "[ OK ] up to 1536 GiB memory, but not on AMD"
run_size_case "Server 2025 is not affected" "$BIG_MEMORY" windows2k25 amd stopped "!7150086"
run_size_case "Windows 11 that runs passes" "$BOOTED_MEMORY" windows11 amd agent "[ OK ] up to 1536 GiB memory, which can stop"
run_size_case "Windows 11 that did not boot warns" "$BOOTED_MEMORY" windows11 amd booting "[WARN] Windows 11 on AMD can grow to 1536 GiB"
run_size_case "unreadable nodes are UNKNOWN" "$BIG_MEMORY" windows11 amd stopped "[UNKN] worker nodes (needed to know if Windows 11" "get nodes"

# --- a stopped VM whose volume has no disk entry: KubeVirt adds one ------------------
run_added_disk_case() {  # <label> <spec patch (jq)> <gate> <expected text; !text = absent>
  local label="added disk: $1" dir out want="$4" ok=0
  dir=$(mktemp -d); cp "$FIXTURES_DIR"/instancetype-resolution/{nodes.json,clusterversion.txt} "$dir/"
  jq -n '{items: [{metadata: {name: "pv"}, spec: {devices: {preferredDiskBus: "virtio"}}}, {metadata: {name: "ps"}, spec: {devices: {preferredDiskBus: "sata"}}}]}' > "$dir/preferences.json"
  jq '.spec.template.spec.volumes = [{name: "rootdisk", persistentVolumeClaim: {claimName: "x"}}, {name: "drv", containerDisk: {image: "example/virtio-win"}}]
    | .spec.template.spec.domain = {cpu: {cores: 4}, devices: {}} | del(.spec.instancetype, .spec.preference) | '"$2" \
    "$FIXTURES_DIR/instancetype-resolution/vm.json" > "$dir/vm.json"
  out=$(PATH="$MOCK_BIN_DIR:$PATH" MOCK_OC_FIXTURE_DIR="$dir" BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 \
        BSOD_OC_RETRIES=0 "$AUDIT_SCRIPT" --verbose --only-gate "$3" "$NS" win2k22-instancetype 2>&1)
  rm -rf "$dir"
  if [ "${want:0:1}" = "!" ]; then grep -qF -- "${want:1}" <<<"$out" || ok=1; else grep -qF -- "$want" <<<"$out" && ok=1; fi
  if [ "$ok" -eq 1 ] && grep -qF -- "-- Gate $3:" <<<"$out"; then echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else echo "FAIL: $label -- expected: $want"; echo "$out" | head -40; FAIL_COUNT=$((FAIL_COUNT+1)); fi
}
run_added_disk_case "virtio from the preference" '.spec.preference = {name: "pv"}' 1 "[ OK ] boot disk rootdisk=virtio"
run_added_disk_case "sata from the preference" '.spec.preference = {name: "ps"}' 1 "[WARN] boot disk rootdisk=sata"
run_added_disk_case "sata without a preference" . 1 "[WARN] boot disk rootdisk=sata"
run_added_disk_case "an unknown preference is not guessed" '.spec.preference = {name: "none"}' 1 "!boot disk rootdisk="
run_added_disk_case "Gate 10 sees the disk" '.spec.preference = {name: "pv"}' 10 "[UNKN] virtio-blk multiqueue is on (4 vCPUs)"
run_added_disk_case "Gate 25 skips the driver image" '.spec.preference = {name: "ps"}' 25 "!drv"
run_added_disk_case "a listed disk is not added again" '.spec.template.spec.domain.devices.disks = [{name: "rootdisk", disk: {bus: "scsi"}}]' 1 "!rootdisk=sata"

# --- newer releases, unlisted releases and community drivers -----------------------
run_release_case() {  # <label> <ocp version> <guest driver> <gate> <expected text; !text = absent> [audit options]
  local label="release: $1" dir out name want="$5" ok=0
  dir=$(mktemp -d); cp -r "$FIXTURES_DIR/stream-capped-el9-4/." "$dir/"
  name=$(jq -r .metadata.name "$dir/vm.json")
  if [ -n "$2" ]; then echo "$2" > "$dir/clusterversion.txt"; else rm "$dir/clusterversion.txt"; fi
  echo "$3" > "$(find "$dir/guest-evidence" -name virtio_version.txt)"
  out=$(PATH="$MOCK_BIN_DIR:$PATH" MOCK_OC_FIXTURE_DIR="$dir" BSOD_GUEST_EVIDENCE_DIR="$dir/guest-evidence" \
        BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 BSOD_OC_RETRIES=0 \
        "$AUDIT_SCRIPT" --verbose --only-gate "$4" "${@:6}" "$NS" "$name" 2>&1)
  rm -rf "$dir"
  if [ "${want:0:1}" = "!" ]; then grep -qF -- "${want:1}" <<<"$out" || ok=1; else grep -qF -- "$want" <<<"$out" && ok=1; fi
  if [ "$ok" -eq 1 ] && grep -qF -- "RESULT:" <<<"$out"; then echo "PASS: $label"; PASS_COUNT=$((PASS_COUNT+1))
  else echo "FAIL: $label -- expected: $want"; echo "$out" | head -30; FAIL_COUNT=$((FAIL_COUNT+1)); fi
}
run_release_case "OCP 5.0 fails an old driver" 5.0.2 1.9.46 15 "[FAIL] guest virtio-win 1.9.46 -- stream el10_2 FAIL"
run_release_case "OCP 5.0 passes its own driver" 5.0.2 1.9.62 15 "[ OK ] guest virtio-win 1.9.62"
run_release_case "OCP 4.18 counts an old driver" 4.18.62 1.9.46 15 "[WARN] guest virtio-win 1.9.46 -- stream el9_4 WARN"
run_release_case "OCP 4.14 counts an old driver" 4.14.20 1.9.34 15 "[WARN] guest virtio-win 1.9.34 -- stream el9_2 WARN"
run_release_case "OCP 4.12 has no image with the fixes" 4.12.40 1.9.24 15 "[WARN] guest virtio-win 1.9.24 comes from an older virtio-win image"
run_release_case "an unlisted release uses the closest older one" 5.7.0 1.9.46 15 "[FAIL] guest virtio-win 1.9.46 -- stream el10_2 FAIL"
run_release_case "an unknown version does not fail 1.9.46" "" 1.9.46 15 "[WARN] guest virtio-win 1.9.46 -- stream unknown WARN"
run_release_case "Gate 20 knows OCP 5.0" 5.0.2 1.9.62 20 "[ OK ] OCP 5.0 exports node labels by default"
run_release_case "Gate 20 still warns before 4.14" 4.9.3 1.9.62 20 "[WARN] OCP 4.9 predates"
run_release_case "a community driver is named as such" 4.18.62 0.1.285 15 "[WARN] guest virtio-win 0.1.285 is a community build"
run_release_case "a community driver is not called old" 4.19.60 0.1.285 10 "[UNKN] virtio-blk multiqueue is on (2 vCPUs) and Windows has community drivers (0.1.285)"

echo
echo "=============================================="
echo " test_bash_gates.sh: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "=============================================="
[ "$FAIL_COUNT" -eq 0 ]
