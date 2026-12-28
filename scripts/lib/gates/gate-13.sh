#!/usr/bin/env bash
# gate-13.sh -- Gate 13 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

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
      # No VMI: the VM is stopped, or the VMIs could not be read.
      if ! _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v in namespace $current_ns"; then
        :
      else
        # Deferred and not OK: a stopped VM says nothing about its guest agent.
        defer_note 13 "QGA communication check deferred -- $v is not running (guest agent cannot report while stopped; this is not evidence either way)"
      fi
    fi
  fi
}
