#!/usr/bin/env bash
# gate-02.sh -- Gate 2 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_02_evaluate_vm() {
  # ---- GATE 2: machine type (i440FX -> Q35 => 0x7B) ----
  # KCS-7060331: the change moves the disk from IDE to SATA. KCS-6999469: OpenShift Virtualization does not
  # support i440fx, so it is a finding also if nobody plans the change.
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
