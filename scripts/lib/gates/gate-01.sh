#!/usr/bin/env bash
# gate-01.sh -- Gate 1 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_01_evaluate_vm() {
  # ---- GATE 1: boot disk bus (INACCESSIBLE_BOOT_DEVICE 0x7B) ----
  # KCS-7144828, KCS-7025407: the bus of the boot disk changed and Windows did not have the driver yet.
  # A migrated VM that is on virtio already and never booted (KCS-7143678) is Gate 23.
  if gate_enabled 1; then
    set_gate 1 "7144828,7025407" "0x7B"
    info "-- Gate 1: boot disk interface (0x7B risk) --"
    bootdisks="${_F[15]}"
    if [ -z "$bootdisks" ]; then
      if ! _details_off && [ -n "${_F[16]}" ]; then
        IFS='|' read -ra _disk_lines <<< "${_F[16]}"
        for _dl in "${_disk_lines[@]}"; do echo "$_dl"; done
      fi
      warn "could not isolate boot disk; review buses above (non-virtio boot disk + missing driver => 0x7B)"
    else
      IFS='|' read -ra _bd_arr <<< "$bootdisks"
      for d in "${_bd_arr[@]}"; do
        bus="${d#*=}"
        if [ "$bus" = "virtio" ]; then
          ok "boot disk $d uses virtio (driver vioscsi/viostor must be present in guest)"
        else
          warn "boot disk $d is '$bus' -- switching directly to virtio without staging the driver first => INACCESSIBLE_BOOT_DEVICE (0x7B, KCS-7144828/7025407). Use the Safe Boot Method (KCS-7025407 Resolution 1) or the Secondary Disk Method (KCS-7025407 Resolution 2 / KCS-7144828) -- see 'Moving a boot disk to VirtIO' in docs/virtio-win.md. Do not switch the bus directly with no staging step"
        fi
      done
    fi
  fi
}
