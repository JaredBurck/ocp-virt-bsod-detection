#!/usr/bin/env bash
# gate-13.sh -- Gate 13 (per-VM scope).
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

gate_13_evaluate_vm() {
  # ---- GATE 13: QEMU Guest Agent health (graceful shutdown, VSS, ballooning) ----
  if gate_enabled 13; then
    set_gate 13
    info "-- Gate 13: QEMU Guest Agent (QGA) communication --"
    if [ -n "$vmi_exists" ]; then
      guest_os_info="$_vmi_guest_os"
      if [ -n "$guest_os_info" ]; then
        ok "QGA reporting guest OS: $guest_os_info (VSS snapshots and file collection available)"
      else
        warn "QGA not reporting guestOSInfo -- application-consistent (VSS) snapshots, guest OS details and automatic file collection are unavailable"
      fi
    else
      # H3 follow-up (v0.16.0 #1): see Gate 11's identical comment above.
      if ! _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v in namespace $current_ns"; then
        :
      else
        # R-49: unlike Gate 11, there is no spec-level fact backing a pass
        # here -- QGA is a purely runtime phenomenon, and a stopped VM gives
        # ZERO signal on it either way. ok() would misreport "no evidence" as
        # "verified good", exactly the failure mode unknown()'s comment above
        # warns against. defer_note() prints the reason inline (so the
        # per-VM block is never silently blank) and feeds the fleet-level
        # "DEFERRED CHECKS" rollup, without counting toward PASSES or any
        # other scored outcome.
        defer_note 13 "QGA communication check deferred -- $v is not running (guest agent cannot report while stopped; this is not evidence either way)"
      fi
    fi
  fi
}
