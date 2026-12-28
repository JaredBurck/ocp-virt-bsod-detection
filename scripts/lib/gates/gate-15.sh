#!/usr/bin/env bash
# gate-15.sh -- Gate 15 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_15_evaluate_vm() {
  # ---- GATE 15: guest virtio-win version (stream-aware; KCS-7141291) ----
  if gate_enabled 15; then
    set_gate 15 "7141291"
    info "-- Gate 15: guest virtio-win version (stream-aware) --"
    if [ -n "$guest_ver" ]; then
      evaluate_driver_version_stream "$guest_ver"
      case "$DRIVER_VERDICT" in
        FAIL)
          if [ "${DRIVER_VERDICT_REASON:-}" = "below_tooling_floor" ]; then
            # The article about collecting data, as in the WARN case below.
            set_gate 15 "7128506"
            flag "guest virtio-win $guest_ver$guest_ver_note is below the ${TOOLING_FLOOR:-1.9.41} floor this framework's own collection tooling requires -- driver-inventory and remediation steps may fail or return incomplete data. Install virtio-win $DRIVER_BASELINE or later, then restart Windows, before relying on guest-side evidence (KCS-7128506)"
            set_gate 15 "7141291"
          else
            flag "guest virtio-win $guest_ver$guest_ver_note -- stream ${STREAM:-unknown} FAIL (threshold < ${STREAM_FAIL:-n/a}) -- install virtio-win $DRIVER_BASELINE or later, then restart Windows (KCS-7141291)"
          fi
          ;;
        WARN)
          if [ "${DRIVER_VERDICT_REASON:-}" = "binary_format_version" ]; then
            warn "guest virtio-win '$guest_ver' looks like a Windows binary DriverVersion (Win32_PnPSignedDriver build number), not the virtio-win package version -- cannot evaluate stream threshold. Windows has no package version for these drivers; MTV installs them this way. Install virtio-win $DRIVER_BASELINE or later from Red Hat's virtio-win ISO (KCS-7142138), then restart Windows."
          elif [ "${DRIVER_VERDICT_REASON:-}" = "community_driver" ]; then
            emit_finding "WARN" "15" \
              "guest virtio-win $guest_ver is a community build, not a Red Hat driver -- its version number does not compare with Red Hat's, so nothing shows whether it has the known BSOD fixes. Install virtio-win $DRIVER_BASELINE or later from Red Hat's virtio-win ISO, then restart Windows" \
              "" "" "GENERAL-KNOWLEDGE"
          elif [ "${DRIVER_VERDICT_REASON:-}" = "at_stream_max" ]; then
            # Only on OCP 4.12: no virtio-win image with the fixes is known there. Gate 22 has weight 0, so the warning
            # shows but does not raise the risk of every VM. Set gate 15 again, or the next warning gets no score either.
            set_gate 22 "7141291" ""
            warn "guest virtio-win $guest_ver$guest_ver_note comes from an older virtio-win image of stream $STREAM -- images of this OCP release had no driver with all BSOD fixes${STREAM_IMAGE_FIXED:+ before $STREAM_IMAGE_FIXED}, so this is a platform coverage limit rather than a VM-level defect. Install virtio-win $DRIVER_BASELINE or later from Red Hat's virtio-win ISO (KCS-7142138), then restart Windows (KCS-7141291)"
            set_gate 15 "7141291"
          elif [ "${DRIVER_VERDICT_REASON:-}" = "below_tooling_floor" ]; then
            # The driver is too old for our collection tools, which is no cause of a crash. So cite KCS-7128506,
            # which counts less in the score, as Python does.
            set_gate 15 "7128506"
            warn "guest virtio-win $guest_ver$guest_ver_note is below the ${TOOLING_FLOOR:-1.9.41} floor this framework's own collection tooling requires, and older virtio-win images of stream $STREAM have only ${STREAM_MAX:-n/a} -- guest-side evidence may be incomplete until virtio-win $DRIVER_BASELINE or later is installed from Red Hat's virtio-win ISO and Windows is restarted (KCS-7142138, KCS-7128506)"
            set_gate 15 "7141291"
          elif [ "${DRIVER_VERDICT_REASON:-}" = "unparseable_version" ]; then
            warn "guest virtio-win version '$guest_ver' is not a parseable package version -- cannot evaluate stream threshold. This is NOT a pass. Re-collect with a registry-sourced package version (bsod-textfile-collector.ps1 / collect-windows-guest-info.ps1); KCS-7141291."
          else
            warn "guest virtio-win $guest_ver$guest_ver_note -- stream ${STREAM:-unknown} WARN -- install virtio-win $DRIVER_BASELINE or later, then restart Windows (KCS-7141291)"
          fi
          ;;
        PASS)
          [ "$guest_restart_state" = "pending" ] || ok "guest virtio-win $guest_ver$guest_ver_note -- stream ${STREAM:-unknown} PASS"
          ;;
        *)
          # An unknown verdict must not become OK.
          unknown "guest virtio-win verdict for $v could not be interpreted (verdict='${DRIVER_VERDICT:-unset}', version='$guest_ver') -- treat as unassessed, not as a pass (KCS-7141291)"
          ;;
      esac
      if [ "$guest_restart_state" = "pending" ]; then
        emit_finding "WARN" "15" \
          "virtio driver update to $guest_ver is not finished -- the old driver runs until Windows restarts, for: $guest_restart_devices. Restart Windows, then collect the guest files again" \
          "" "" "GENERAL-KNOWLEDGE"
      elif [ "$guest_restart_state" = "unknown" ]; then
        unknown_guest "Windows did not report whether a virtio driver waits for a restart -- if one does, the old driver still runs. Collect the guest files again"
      fi
    else
      unknown_guest "guest virtio-win version not available for $v -- run cnv-qga-fleet-collect.sh or collect-windows-guest-info.ps1 (cluster API cannot read in-guest drivers; KCS-7141291)"
    fi
    # Does Red Hat support this Windows version at all? Does not depend on the driver.
    evaluate_guest_os_driver_compatibility "$os" "$guest_ver"
    if [ "${OS_COMPAT_VERDICT:-}" = "INCOMPATIBLE" ]; then
      warn "guest OS '$os' (${OS_COMPAT_OS_NAME:-legacy Windows}) is not a Red Hat Certified OpenShift Virtualization guest OS (KCS 4234591 -- https://access.redhat.com/articles/4234591) and has no supported virtio-win driver in the '1.9.x' family this framework tracks${OS_COMPAT_CEILING:+ (last known-supported package: $OS_COMPAT_CEILING)} -- a driver-version bump alone cannot fix BSODs here; this is a platform-migration conversation, not a driver-update one (KCS-7141291, shared/virtio-win-guest-os-support.json)"
    fi

    # KCS-7149435: Windows Server 2008 (not R2) needs KB4474419 to accept drivers signed with SHA-2, or it
    # stops with 0x7B after a migration. The normal collector does not run on it, so only the file of
    # scripts/collect-win2k8-kb-probe.cmd counts. Same as check_win2k8_sha2_signing in bsod_driver_checks.py.
    if echo "$os" | grep -Eqi '(win(dows)?(2k8|2008)|windows.{0,12}server.{0,4}2008)' \
       && ! echo "$os" | grep -Eqi '(2k8|2008)[[:space:]]*r2'; then
      set_gate 15 "7149435" "0x7B"
      _kb2k8_status=""
      if [ -n "$guest_dir" ] && [ -f "$guest_dir/KB4474419Status.txt" ]; then
        _kb2k8_status=$(cat "$guest_dir/KB4474419Status.txt" 2>/dev/null)
      fi
      if echo "$_kb2k8_status" | grep -q 'PROBE_RAN=1'; then
        if echo "$_kb2k8_status" | grep -q 'KB4474419=ABSENT'; then
          warn "KB4474419 confirmed ABSENT via the dedicated downlevel probe on this Windows Server 2008 (NT 6.0) guest -- SHA-2 code-signed VirtIO drivers (vioscsi/viostor) cannot be validated or loaded, causing an INACCESSIBLE_BOOT_DEVICE (0x7B) BSOD loop after migration. Fix on the SOURCE VM before migration: install KB4474419, set msahci Start=0 and pciide Start=3, download the legacy virtio-win-1.9.12 ISO (last release supporting NT 6.0), stage the nine 2k8 INFs via pnputil, reboot and shut down cleanly -- then migrate. The post-migration first boot still needs a temporary SATA boot interface before reverting to VirtIO (KCS-7149435)"
        else
          ok "KB4474419 (SHA-2 code-signing support) confirmed present via the dedicated downlevel probe on this Windows Server 2008 (NT 6.0) guest (KCS-7149435)"
        fi
      else
        unknown_guest "guest OS '$os' is Windows Server 2008 (NT 6.0) but the dedicated KB4474419 probe (scripts/collect-win2k8-kb-probe.cmd) has not been run -- a top-10 InstalledKBs.json hotfix list does not confirm absence, so this cannot pass from that data alone. collect-windows-guest-info.ps1 requires PowerShell 5.1, which is unavailable on this guest OS (KCS-7149435)"
      fi
      set_gate 15 "7141291"
    fi
  fi
}
