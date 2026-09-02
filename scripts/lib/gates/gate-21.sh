#!/usr/bin/env bash
# gate-21.sh -- Gate 21 (per-VM scope).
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
# `_vmi_guest_os`, `vmi_exists`, the `_F[]` field array and the CACHED_*
# fetches, setting them before dispatching here. This file is linted
# standalone, so that loop is invisible to the linter and it reports them
# unassigned. That is the documented interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

gate_21_evaluate_vm() {
  # ---- GATE 21: virtio-win driver source attached (0x7B risk) -- KCS-7141291 ----
  # Master remediation plan Phase 4: no existing gate checked whether a
  # virtio-win containerDisk/CD-ROM was EVER attached at all, distinct from
  # Gate 15 (grades the version of an ALREADY guest-confirmed driver) and
  # Gate 1 (grades the boot disk's bus choice itself). A virtio/scsi-bus
  # boot disk with no source ever attached and no guest evidence of an
  # installed driver likely can't even complete Windows Setup -- Windows
  # has no inbox virtio-blk/vioscsi driver.
  if gate_enabled 21; then
    set_gate 21 "7141291" "0x7B"
    info "-- Gate 21: virtio-win driver source attached (0x7B risk) --"
    _g21_boot_bus="unset"
    if [ -n "${_F[15]}" ]; then
      IFS='|' read -ra _g21_bd_arr <<< "${_F[15]}"
      _g21_boot_bus="${_g21_bd_arr[0]#*=}"
    fi
    case "$_g21_boot_bus" in
      virtio|scsi)
        if [ "${_F[18]}" = "true" ]; then
          ok "virtio-win driver source (containerDisk/CD-ROM) is attached"
        elif gate_enabled 15 && [ -n "${guest_ver:-}" ]; then
          # gate_enabled 15 guard: guest_ver is only reset ("") inside
          # Gate 15's own block, so without this guard a --stop-code
          # filter that disables Gate 15 but not Gate 21 could read a
          # STALE guest_ver left over from a previous VM in the same run.
          ok "no virtio-win source currently attached, but guest evidence confirms virtio-win $guest_ver is already installed"
        elif [ -n "${vmi_exists:-}" ]; then
          # R-49: this VM has a live VMI -- it is, by definition, already
          # booted, which is itself proof the CURRENT boot's driver works
          # (virtio-serial for QGA is a different device than the boot disk,
          # but a running Windows guest cannot have reached that state via
          # INACCESSIBLE_BOOT_DEVICE). Do not soften the severity: with no
          # containerDisk/CD-ROM attached and no guest evidence collected,
          # the risk this gate exists to catch is real for the NEXT
          # cold boot after a rebuild/reprovision/disk replacement. Only the
          # tense changes, so the finding stops reading as a live, present-
          # tense outage on a machine that is demonstrably up right now.
          warn "boot disk bus '$_g21_boot_bus' requires a virtio-family driver; this VM is currently running, so its CURRENT boot already has a working driver -- but no virtio-win containerDisk/CD-ROM is attached and no guest evidence of an installed driver was collected, so a FUTURE rebuild, redeploy, or disk re-provision of this VM has no inbox virtio-blk/vioscsi driver to fall back on and may fail to boot (INACCESSIBLE_BOOT_DEVICE, 0x7B). Attach the virtio-win containerDisk (KCS-7141291) now to protect the next boot, or collect guest evidence (collect-windows-guest-info.ps1) to confirm the installed version"
        else
          warn "boot disk bus '$_g21_boot_bus' requires a virtio-family driver, but no virtio-win containerDisk/CD-ROM is attached and no guest evidence of an installed driver was collected -- Windows Setup has no inbox virtio-blk/vioscsi driver and may fail to boot at all (INACCESSIBLE_BOOT_DEVICE, 0x7B). Attach the virtio-win containerDisk (KCS-7141291) or collect guest evidence (collect-windows-guest-info.ps1) if the driver was already installed and the source subsequently detached"
        fi
        ;;
      *)
        ok "boot disk bus '$_g21_boot_bus' does not require a virtio-family driver"
        ;;
    esac
  fi
}
