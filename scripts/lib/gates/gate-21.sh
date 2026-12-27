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

    # wave-d-known-bad (Gate 21 extension, KCS-7118237): "Windows 2025 VMs
    # fail to install virtio-win drivers". A THIRD axis, independent of the
    # boot-bus check above -- a known-bad digest is broken regardless of boot
    # disk bus, so this runs unconditionally rather than nested in the
    # virtio|scsi case. Mirrors
    # bsod_driver_checks.check_virtio_win_known_bad_image exactly, including
    # its WARN-on-unknown-OS scope extension beyond what KCS-7118237 itself
    # confirms (documented there and in shared/virtio-win-known-bad-images.json).
    if [ -n "${_F[27]:-}" ] && command -v jq >/dev/null 2>&1; then
      # NOTE: `.digest as $d | $img | contains($d)` -- NOT `$img |
      # contains(.digest)`. Piping $img into contains(...) changes jq's `.`
      # context for the ARGUMENT expression too, so `.digest` inside
      # contains(.digest) would resolve against $img (a string) instead of
      # the array entry, erroring and silently yielding empty under
      # 2>/dev/null. Binding .digest to $d BEFORE the pipe avoids this.
      _g21_bad=$(jq -r --arg img "${_F[27]}" \
        '[.[] | select(.digest as $d | $img | contains($d))][0] // empty' \
        <<<"$KNOWN_BAD_IMAGES_JSON" 2>/dev/null)
      if [ -n "$_g21_bad" ]; then
        _g21_bad_kcs=$(jq -r '.kcs // "7118237"' <<<"$_g21_bad")
        _g21_bad_desc=$(jq -r '.description // ""' <<<"$_g21_bad")
        _g21_bad_replacement=$(jq -r '.good_replacement_image // ""' <<<"$_g21_bad")
        # NOTE: "0x7B", not "" -- emit_finding() treats an EMPTY 3rd arg as
        # "not specified" and falls back to GATE_STOP_CODES[21] (which is
        # itself "0x7B"), so passing "" here would have been a no-op anyway,
        # not the "no stop code" override Gate 20's own `set_gate 20 "" ""`
        # achieves (Gate 20's map entry is the "*" sentinel, which IS
        # explicitly blanked -- see emit_finding's N11 comment). Made
        # explicit rather than relying on that fallback by accident: a
        # broken driver-install image backing a virtio-bus boot disk is a
        # direct INACCESSIBLE_BOOT_DEVICE risk, the same stop code Gate 21's
        # other findings already carry.
        set_gate 21 "$_g21_bad_kcs" "0x7B"
        # Gate-16-style mid-gate re-citation: this finding cites
        # KCS-7118237 while Gate 21's other findings above keep citing
        # KCS-7141291. os/${_vmi_guest_os:-} is the SAME terse os_hint
        # convention check_virtio_win_known_bad_image reads via
        # vm_spec.os_hint -- empty/"unknown" means "could not be
        # positively identified", which does NOT rule out Server 2025.
        case "${os,,}" in
          *2k25*|*2025*)
            warn "virtio-win source image matches a KNOWN-BAD digest (KCS-$_g21_bad_kcs) -- $_g21_bad_desc This VM's guest OS is Windows Server 2025, exactly the symptom KCS-$_g21_bad_kcs describes. Fix: edit the windows-driver-disk containerDisk to $_g21_bad_replacement"
            ;;
          *[0-9]*|*xp*)
            ok "virtio-win source image matches a digest KCS-$_g21_bad_kcs documents as broken for Windows Server 2025, but this guest is positively identified as a different Windows version ('$os') -- the article's reported symptom is specific to Server 2025 and does not apply here"
            ;;
          *)  # no version, for example "windows"
            warn "virtio-win source image matches a KNOWN-BAD digest (KCS-$_g21_bad_kcs) -- $_g21_bad_desc This VM's guest OS could not be positively identified, so Windows Server 2025 cannot be ruled out (this framework's own conservative extension beyond KCS-$_g21_bad_kcs's confirmed scope). Fix: edit the windows-driver-disk containerDisk to $_g21_bad_replacement"
            ;;
        esac
      fi
    fi
  fi
}
