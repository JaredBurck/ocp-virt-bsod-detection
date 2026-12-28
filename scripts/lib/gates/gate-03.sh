#!/usr/bin/env bash
# gate-03.sh -- Gate 3 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_03_evaluate_vm() {
  # ---- GATE 3: NIC model (virtio NetKVM; legacy e1000) ----
  # No article says that e1000 causes a crash: it only hints at leftovers from VMware (GENERAL-KNOWLEDGE).
  # KCS-263043 is something else, an old virtio NIC driver with RDP (check_legacy_virtio_nic).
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
