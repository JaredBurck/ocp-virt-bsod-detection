#!/usr/bin/env bash
# gate-21.sh -- Gate 21 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_21_evaluate_vm() {
  # ---- GATE 21: virtio-win driver source attached (0x7B risk) -- KCS-7141291 ----
  # Windows has no driver for virtio disks. Without a source for it, a new VM cannot finish its setup.
  # Gate 15 checks the version of an installed driver, Gate 1 the bus.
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
          # guest_ver is set by Gate 15. If --stop-code skips that gate, it can still be the value of the VM before.
          ok "no virtio-win source currently attached, but guest evidence confirms virtio-win $guest_ver is already installed"
        elif [ -n "${vmi_exists:-}" ]; then
          # The VM runs, so its driver works now. The risk is the next new disk or rebuild, and the text says so.
          warn "boot disk bus '$_g21_boot_bus' requires a virtio-family driver; this VM is currently running, so its CURRENT boot already has a working driver -- but no virtio-win containerDisk/CD-ROM is attached and no guest evidence of an installed driver was collected, so a FUTURE rebuild, redeploy, or disk re-provision of this VM has no inbox virtio-blk/vioscsi driver to fall back on and may fail to boot (INACCESSIBLE_BOOT_DEVICE, 0x7B). Attach the virtio-win containerDisk (KCS-7141291) now to protect the next boot, or collect guest evidence (collect-windows-guest-info.ps1) to confirm the installed version"
        else
          warn "boot disk bus '$_g21_boot_bus' requires a virtio-family driver, but no virtio-win containerDisk/CD-ROM is attached and no guest evidence of an installed driver was collected -- Windows Setup has no inbox virtio-blk/vioscsi driver and may fail to boot at all (INACCESSIBLE_BOOT_DEVICE, 0x7B). Attach the virtio-win containerDisk (KCS-7141291) or collect guest evidence (collect-windows-guest-info.ps1) if the driver was already installed and the source subsequently detached"
        fi
        ;;
      *)
        ok "boot disk bus '$_g21_boot_bus' does not require a virtio-family driver"
        ;;
    esac

    # KCS-7118237: a broken driver image, whatever the bus. Same as check_virtio_win_known_bad_image in
    # bsod_driver_checks.py, which also warns if the Windows version is unknown.
    if [ -n "${_F[27]:-}" ] && command -v jq >/dev/null 2>&1; then
      # Bind .digest first: inside contains(), "." is the image name.
      _g21_bad=$(jq -r --arg img "${_F[27]}" \
        '[.[] | select(.digest as $d | $img | contains($d))][0] // empty' \
        <<<"$KNOWN_BAD_IMAGES_JSON" 2>/dev/null)
      if [ -n "$_g21_bad" ]; then
        _g21_bad_kcs=$(jq -r '.kcs // "7118237"' <<<"$_g21_bad")
        _g21_bad_desc=$(jq -r '.description // ""' <<<"$_g21_bad")
        _g21_bad_replacement=$(jq -r '.good_replacement_image // ""' <<<"$_g21_bad")
        # The image cannot install the boot driver, so the stop code is the one of this gate.
        set_gate 21 "$_g21_bad_kcs" "0x7B"
        # An unknown version can be Server 2025.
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
