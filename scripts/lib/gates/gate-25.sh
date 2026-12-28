#!/usr/bin/env bash
# gate-25.sh -- Gate 25 (per-VM scope).
#
# KCS-7144736: the emulated SATA bus is slow, and slow storage can crash Windows. The article is not verified
# yet, so this is GENERAL-KNOWLEDGE. It is about all disks (_F[25]); Gate 1 is about changing the bus of the
# boot disk.
#
# The fix is the same slow, safe procedure as in Gate 1. Never tell anyone to just switch the bus.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop.
# shellcheck disable=SC2154

gate_25_evaluate_vm() {
  # ---- GATE 25: SATA bus emulation latency (KCS-7144736) ----
  if gate_enabled 25; then
    set_gate 25 "7144736" "0x7A,0x1A,0x50,0xEF"
    info "-- Gate 25: SATA bus emulation latency (KCS-7144736) --"
    _g25_sata_disks=()
    if [ -n "${_F[25]:-}" ]; then
      IFS='|' read -ra _g25_disk_arr <<< "${_F[25]}"
      for _g25_d in "${_g25_disk_arr[@]}"; do
        _g25_bus="${_g25_d#*=}"
        [ "$_g25_bus" = "sata" ] && _g25_sata_disks+=("${_g25_d%%=*}")
      done
    fi
    if [ "${#_g25_sata_disks[@]}" -eq 0 ]; then
      ok "no disks on the (emulated) SATA bus"
    else
      warn "${#_g25_sata_disks[@]} disk(s) on the (emulated) SATA bus (${_g25_sata_disks[*]}) -- SATA bus emulation is subject to added latency that can trigger a Windows BSOD under I/O pressure (KERNEL_DATA_INPAGE_ERROR 0x7A / MEMORY_MANAGEMENT 0x1A / PAGE_FAULT_IN_NONPAGED_AREA 0x50 / CRITICAL_PROCESS_DIED 0xEF, KCS-7144736). Reconfigure to the virtio bus via the SAME staged procedure as a boot-disk transition (KCS-7025407 Safe Boot Method or KCS-7144828 Secondary Disk Method) -- do not switch the bus directly without staging the driver first, which risks INACCESSIBLE_BOOT_DEVICE (0x7B)"
    fi
  fi
}
