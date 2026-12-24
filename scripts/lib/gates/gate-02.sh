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
  # KCS-7060331 (SOLUTION VERIFIED, RHV/OpenShift Virtualization/MTV): an
  # i440fx-to-q35 change moves the guest from IDE to SATA and triggers
  # INACCESSIBLE BOOT DEVICE unless the virtio driver is staged first.
  # KCS-6999469 is the supportability fact cited alongside it: OpenShift
  # Virtualization does not support ANY i440fx machine type, so i440fx is
  # already a finding on its own, independent of whether a Q35 transition is
  # ever actually planned. 7141237 is not the stop-code authority here.
  if gate_enabled 2; then
    set_gate 2 "7060331" "0x7B"
    info "-- Gate 2: machine type (i440FX->Q35 transition => 0x7B) --"
    machine="${_F[1]}"
    info "  machine type: $machine"
    case "$machine" in
      *i440fx*) warn "i440fx detected -- OpenShift Virtualization does not support the i440fx machine type (KCS-6999469); transitioning to Q35 without virtio driver pre-staging risks INACCESSIBLE BOOT DEVICE / 0x7B (KCS-7060331)" ;;
      *q35*|default*) ok "q35 (modern Windows expects q35)" ;;
      *) warn "unrecognized machine type '$machine'" ;;
    esac
  fi
}
