#!/usr/bin/env bash
# gate-09.sh -- Gate 9 (per-VM scope).
#
# Extracted verbatim from scripts/cnv-win-bsod-audit.sh in v0.29.0. That script
# had grown to 3,313 lines with almost every gate inline in one per-VM loop, and
# several of this project's own recorded defects (Gate 4's host-model gap, Gate
# 12's TSC lookup, Gate 15/16's evidence parsing) were single-branch errors
# buried in exactly that kind of block -- each found by live-cluster observation
# rather than by reading.
#
# PURE MOVE: the body below is byte-identical to what it replaced, including
# the absence of `local` declarations. Gate bodies read and write variables the
# audit script's per-VM loop owns (_F[], v, current_ns, os, vmi_exists, the
# CACHED_* fetches and their O(1) index directories) and bash's dynamic scoping
# makes that work unchanged from a sourced function. Adding `local` would be a
# behaviour change, not a cleanup, because nothing currently proves gates do not
# read each other's leftovers -- so it is deliberately NOT done in the same
# commit as the move.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `os`,
# `_vmi_guest_os`, the `_F[]` field array and the CACHED_* fetches, setting them
# before dispatching here. This file is linted standalone, so that loop is
# invisible to the linter and it reports them unassigned. That is the documented
# interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

gate_09_evaluate_vm() {
  # ---- GATE 9 (per-VM): arch-capabilities CPU feature (UNSUPPORTED_PROCESSOR 0x5D) ----
  if gate_enabled 9; then
    set_gate 9 "7125237" "0x5D"
    info "-- Gate 9: arch-capabilities CPU feature (0x5D UNSUPPORTED_PROCESSOR) --"
    arch_cap_disabled="${_F[6]}"
    if [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ] && [ "${arch_cap_disabled:-0}" -eq 0 ]; then
      warn_strict "AMD cluster + arch-capabilities NOT disabled in VM CPU features -- 0x5D risk with June 2025+ Windows Updates (KCS-7125237)"
      info "         Fix: add cpu feature {name: arch-capabilities, policy: disable} to VM spec or use a preference with preferredCpuFeatures"
    elif [ "${CACHED_NODES_JSON_ERR:-0}" = "1" ]; then
      # H3, sharpest instance: this branch is reached because
      # CACHED_CPU_VENDOR_AMD is 0 -- but when the node list was never
      # readable, 0 means "we could not look", not "no AMD nodes". Reporting
      # `arch-capabilities check passed (... amd_nodes=0)` here cleared a
      # KCS-7125237 (0x5D) risk on evidence that was never collected, and
      # printed its own blindness as the justification.
      unknown "arch-capabilities risk cannot be assessed for $v -- the worker node list was unreadable, so AMD-vendor presence is unknown (KCS-7125237, 0x5D)"
    else
      ok "arch-capabilities check passed (disabled=$arch_cap_disabled, amd_nodes=$CACHED_CPU_VENDOR_AMD)"
    fi
  fi
}
