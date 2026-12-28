#!/usr/bin/env bash
# gate-23.sh -- Gate 23 (per-VM scope).
#
# wave-b-gate23: restores a DISTINCT finding for KCS-7143678's own scenario --
# a recently-migrated VM (forklift/MTV/VMware annotation present) whose boot
# disk bus is ALREADY virtio and that has a virtio-win driver source attached,
# but that has never actually completed a successful boot using that virtio
# configuration. This is NOT the same thing Gate 1 (boot disk bus choice) or
# Gate 21 (virtio-win source ever attached at all) already check:
#
#   - Gate 1 grades the bus CHOICE itself, not whether Windows has booted on it.
#   - Gate 21 PASSes as soon as a virtio-win source is attached at all, or as
#     soon as ANY guest driver-version evidence exists, regardless of when it
#     was collected. KCS-7143678's own private notes record a VM where both
#     of those were already true and the guest still never booted --
#     attaching more virtio-win media does not fix it.
#
# "A successful boot on this configuration" requires the VM to be CURRENTLY
# RUNNING: a stopped VM's driver-version evidence (guest_ver, Gate 15) cannot
# be trusted to have been collected against the CURRENT (virtio) boot
# configuration -- it may predate an out-of-band SATA/SCSI-to-virtio bus
# change, which is exactly this scenario. A running VMI with QGA actively
# reporting guest OS info (_vmi_guest_os non-empty, the same signal Gate 13
# reads) proves the guest is alive right now on this exact disk. Mirrors
# insights-rules/plugins/bsod_migration_checks.py::check_virtio_win_migration_first_boot
# -- keep both in sync.
#
# Recovery is KCS-7143678's own action: switch the boot disk back to SATA,
# confirm a successful boot there, then return to virtio via the staged
# KCS-7025407 procedure. Do NOT substitute KCS-7060331's drvload/dism/bcdboot
# sequence -- that is for the i440fx-to-q35 chipset-change scenario, Gate 2,
# not this one.
#
# PURE-MOVE CONVENTIONS as established by gate-01.sh through gate-21.sh:
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `os`,
# `_vmi_guest_os`, `vmi_exists`, `guest_ver`, the `_F[]` field array and the
# CACHED_* fetches, setting them before dispatching here. This file is linted
# standalone, so that loop is invisible to the linter and it reports them
# unassigned. That is the documented interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

gate_23_evaluate_vm() {
  # ---- GATE 23: migrated VM, virtio boot disk, never successfully booted on it (0x7B) -- KCS-7143678 ----
  if gate_enabled 23; then
    set_gate 23 "7143678" "0x7B"
    info "-- Gate 23: migration virtio-boot first-boot evidence (0x7B risk) --"

    _g23_migration_count="${_F[19]:-0}"
    _g23_boot_bus="unset"
    if [ -n "${_F[15]}" ]; then
      IFS='|' read -ra _g23_bd_arr <<< "${_F[15]}"
      _g23_boot_bus="${_g23_bd_arr[0]#*=}"
    fi

    if [ "${_g23_migration_count:-0}" -eq 0 ]; then
      ok "no migration metadata annotations -- KCS-7143678 scenario not applicable"
    elif [ "$_g23_boot_bus" != "virtio" ]; then
      ok "boot disk bus '$_g23_boot_bus' is not virtio -- KCS-7143678's already-on-virtio scenario does not apply"
    elif [ "${_F[18]}" != "true" ]; then
      ok "no virtio-win source attached -- see Gate 21 (KCS-7141291) for that gap instead"
    elif [ -n "${vmi_exists:-}" ] && { [ -n "${_vmi_guest_os:-}" ] || { gate_enabled 15 && [ -n "${guest_ver:-}" ]; }; }; then
      ok "running on its virtio boot disk with evidence of a successful boot on this configuration"
    else
      warn "migrated VM ($_g23_migration_count migration annotation(s)) is already on a virtio boot disk with a virtio-win source attached, but there is no evidence of a successful boot on this virtio configuration (the VM is not currently running with QGA reporting, and any driver-version evidence on file cannot be confirmed to have been collected against this boot) -- INACCESSIBLE_BOOT_DEVICE (0x7B) risk (KCS-7143678). Attaching additional virtio-win media does NOT fix this: switch the boot disk back to SATA, confirm a successful boot there, then return to virtio via the staged KCS-7025407 procedure"
    fi
  fi
}
