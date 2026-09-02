#!/usr/bin/env bash
# gate-02.sh -- Gate 2 (per-VM scope).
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

gate_02_evaluate_vm() {
  # ---- GATE 2: machine type (i440FX -> Q35 => 0x7B) ----
  if gate_enabled 2; then
    set_gate 2 "7141237" "0x7B"
    info "-- Gate 2: machine type (i440FX->Q35 transition => 0x7B) --"
    machine="${_F[1]}"
    info "  machine type: $machine"
    case "$machine" in
      *i440fx*) warn "i440fx detected -- valid for this guest but WARNING applies only if a future transition to Q35 is planned without driver pre-staging (KCS-7141237)" ;;
      *q35*|default*) ok "q35 (modern Windows expects q35)" ;;
      *) warn "unrecognized machine type '$machine'" ;;
    esac
  fi
}
