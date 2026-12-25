#!/usr/bin/env bash
# gate-25.sh -- Gate 25 (per-VM scope).
#
# wave-c-sata: KCS-7144736 ("OpenShift Virtualization: Windows VM crashes
# with Blue Screen (BSOD) due to storage latency"), SOLUTION IN PROGRESS, not
# SOLUTION VERIFIED -- cited at GENERAL-KNOWLEDGE only, and deliberately NOT
# added to shared/risk-scoring.json's kcs_trigger_articles (rs_confidence_for
# therefore grades it GENERAL-KNOWLEDGE automatically, the same mechanism
# insights-rules/plugins/common.py::RuleResult.__post_init__ uses in Python).
#
# This is a THIRD, distinct SATA-bus finding from Gate 1
# (check boot disk bus transition -- the 0x7B staging risk on a non-virtio
# BOOT disk) and Gate 23 (the migrated-already-virtio-never-booted case):
# this one is the article's own "VM Optimization" section -- ongoing
# (emulated) SATA-bus latency as a storage-latency BSOD risk, independent of
# boot-disk staging. It checks ALL disks (_F[25], not [15] which is
# boot-disk-only), because a data disk left on SATA (e.g. after an MTV Raw
# Copy Mode migration) shares the same emulation-latency exposure even when
# the boot disk is already virtio.
#
# Per KCS-7144736's own Resolution text, the recovery is the SAME staged
# procedure as Gate 1's (KCS-7144828 Secondary Disk Method / KCS-7025407 Safe
# Boot Method) -- this gate must never tell the operator to switch the bus
# directly, which is the exact 0x7B risk Gate 1 exists to catch.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `_F[]`. This file
# is linted standalone, so that loop is invisible to the linter and it
# reports them unassigned. That is the documented interface, not an
# oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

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
