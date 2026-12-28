#!/usr/bin/env bash
# gate-23.sh -- Gate 23 (per-VM scope).
#
# KCS-7143678: a migrated VM whose boot disk is on virtio already, but which never booted that way.
# Gate 1 checks only the bus, and Gate 21 only whether a driver source exists. In the article's case both
# were fine and Windows still did not start.
#
# Only a running VM with a guest agent proves a boot. The driver version of a stopped VM can be older than
# the change to virtio. Same as check_virtio_win_migration_first_boot in bsod_migration_checks.py.
#
# The fix is the article's: back to SATA, boot, then KCS-7025407. The commands in KCS-7060331 are for the
# change from i440fx to Q35 (Gate 2).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop.
# shellcheck disable=SC2154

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
