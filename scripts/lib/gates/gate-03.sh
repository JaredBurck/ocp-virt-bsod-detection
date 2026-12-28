#!/usr/bin/env bash
# gate-03.sh -- Gate 3 (per-VM scope).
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

gate_03_evaluate_vm() {
  # ---- GATE 3: NIC model (virtio NetKVM; legacy e1000) ----
  # No KCS article confirms e1000-vs-virtio NIC MODEL choice as a BSOD
  # trigger on its own: KCS-263043 is the narrow, distinct mechanism of an
  # ACTIVE virtio NIC with a pre-1.5.3 driver crashing during RDP session
  # establishment (the qemu-log virtio_ioport_write signature) -- see Gate 3's
  # separate legacy-virtio-driver check (Gate 21 / check_legacy_virtio_nic),
  # which is the one correct user of 263043. e1000 presence here is only a
  # GENERAL-KNOWLEDGE heuristic for possible VMware residue.
  if gate_enabled 3; then
    set_gate 3 "" "0xD1"
    info "-- Gate 3: NIC model (NetKVM / legacy e1000) --"
    if ! _details_off && [ -n "${_F[17]}" ]; then
      IFS='|' read -ra _nic_lines <<< "${_F[17]}"
      for _nl in "${_nic_lines[@]}"; do echo "$_nl"; done
    fi
    nice1000="${_F[13]}"
    [ "${nice1000:-0}" -gt 0 ] && warn "e1000 NIC detected -- confirm whether intentional (raw copy mode) or VMware residue requiring migration to virtio + NetKVM >= $DRIVER_BASELINE"
  fi
}
