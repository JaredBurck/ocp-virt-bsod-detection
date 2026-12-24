#!/usr/bin/env bash
# gate-16.sh -- Gate 16 (per-VM scope).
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
# `_vmi_guest_os`, the `_F[]` field array and the CACHED_* fetches, setting them
# before dispatching here. This file is linted standalone, so that loop is
# invisible to the linter and it reports them unassigned. That is the documented
# interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

gate_16_evaluate_vm() {
  # ---- GATE 16: Phantom NIC / VMware residue (0xD1 / 0x20001) -- GENERAL-
  # KNOWLEDGE phantom-NIC heuristic / KCS-7132519 VMware driver residue ----
  # No KCS article confirms stale/phantom NIC CONFIGURATION residue (as
  # opposed to an active virtio NIC with a pre-1.5.3 driver, which is
  # KCS-263043's distinct RDP-crash mechanism -- see check_legacy_virtio_nic)
  # as a BSOD trigger on its own, so the phantom-NIC half below is
  # GENERAL-KNOWLEDGE, not KCS-VALIDATED.
  if gate_enabled 16; then
    set_gate 16 "" "0xD1"
    info "-- Gate 16: phantom NIC / VMware driver residue (0xD1 / 0x20001) --"
    # Re-use guest_root from Gate 15 (same evidence directory)
    guest_root="${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
    phantom_dir=""
    for candidate in \
        "$guest_root/pre-flight/vms/$current_ns/$v/guest" \
        "$guest_root/vms/$current_ns/$v/guest" \
        "$guest_root/$current_ns/$v/guest"; do
      if [ -d "$candidate" ]; then
        phantom_dir="$candidate"
        break
      fi
    done
    # collect-windows-guest-info.ps1 / cnv-qga-fleet-collect.sh write
    # PhantomNICConfig.csv, PhantomDevices.csv, and vmware_drv_list.csv
    # (real Get-PnpDevice / Win32_PnPSignedDriver CSV column names).
    # FAIL-parity with Python check_vmware_leftover_drivers /
    # is_high_risk_vmware_device (KCS-7132519): active VMware drivers and
    # high-risk phantoms (VMMemCtl/vmxnet/pvscsi/SVGA) are FAIL, other
    # VMware phantoms WARN, phantom-NIC configs stay WARN (GENERAL-KNOWLEDGE,
    # no KCS citation).
    # Read vmware_drv_list.csv -- NOT drv_list.csv, which is virtio-filtered
    # and can never contain a VMware driver name (N8).
    nic_count=0
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/PhantomNICConfig.csv" ]; then
      nic_count=$(($(wc -l < "$phantom_dir/PhantomNICConfig.csv") - 1))
      [ "$nic_count" -lt 0 ] && nic_count=0
    fi
    vmware_highrisk=0
    vmware_other=0
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/PhantomDevices.csv" ]; then
      # Strip a PS 5.1 UTF-8 BOM so the header row still parses. Two
      # integers: high-risk count, then other-VMware count. High-risk names
      # match Python is_high_risk_vmware_device (friendly_name only).
      read -r vmware_highrisk vmware_other < <(sed '1s/^\xef\xbb\xbf//' "$phantom_dir/PhantomDevices.csv" | awk -F',' '
        NR==1 {
          for (i=1;i<=NF;i++) {
            h=tolower($i); gsub(/"/,"",h)
            if (h ~ /friendlyname|friendly name/) fn=i
            if (h ~ /instanceid|instance id/) idn=i
          }
          next
        }
        {
          name=tolower($fn); gsub(/"/,"",name)
          iid=""
          if (idn) { iid=tolower($idn); gsub(/"/,"",iid) }
          is_vmware = (name ~ /vmware|vmxnet|svga|vmmemctl|pvscsi|vm3dmp/ || iid ~ /vmware|vmxnet|svga|vmmemctl|pvscsi|vm3dmp/)
          if (!is_vmware) next
          if (name ~ /vmmemctl|vmxnet|pvscsi|svga/) hr++
          else other++
        }
        END { print hr+0, other+0 }' 2>/dev/null) || true
      vmware_highrisk="${vmware_highrisk:-0}"
      vmware_other="${vmware_other:-0}"
    fi
    vmware_drv_count=0
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/vmware_drv_list.csv" ]; then
      # Header-only file is a clean PASS for the driver half (collector
      # always writes the header even when no VMware drivers were found).
      vmware_drv_count=$(sed '1s/^\xef\xbb\xbf//' "$phantom_dir/vmware_drv_list.csv" | awk -F',' '
        NR==1 {
          for (i=1;i<=NF;i++) {
            h=tolower($i); gsub(/"/,"",h)
            if (h ~ /^devicename$/ || h ~ /^driver$/) fn=i
          }
          next
        }
        {
          name=tolower($fn); gsub(/"/,"",name)
          if (name ~ /vmmemctl|vmtools|vmware|vm3dmp|vmxnet|pvscsi/) c++
        }
        END { print c+0 }' 2>/dev/null || echo 0)
    fi
    if [ -z "$phantom_dir" ]; then
      unknown "phantom NIC status unknown for $v -- run cnv-qga-fleet-collect.sh or collect-windows-guest-info.ps1 to check for stale NIC configurations"
    else
      # collect-windows-guest-info.ps1 only writes PhantomNICConfig.csv /
      # PhantomDevices.csv when Get-PnpDevice actually found a matching
      # device (write-only-if-nonempty). Since $phantom_dir itself was
      # found, an absent file means "checked, found none" (OK), not
      # "not assessed" (UNKN). UNKN is reserved for a missing guest
      # directory. Do not convert UNKNOWN to OK (R0.3).
      if [ "${nic_count:-0}" -gt 0 ]; then
        warn "$nic_count phantom NIC configuration(s) with stale TCP/IP settings -- may conflict with VirtIO NetKVM"
      else
        ok "no phantom NIC configurations detected"
      fi
      # VMware driver + phantom half: FAIL-parity with
      # check_vmware_leftover_drivers. Switch KCS/stop-code for these
      # findings only; phantom-NIC WARNs above stay citation-free
      # (GENERAL-KNOWLEDGE).
      if [ "${vmware_drv_count:-0}" -gt 0 ]; then
        set_gate 16 "7132519" "0x20001"
        flag "$vmware_drv_count active VMware driver(s) detected -- remove to prevent 0x20001/HYPERVISOR_ERROR (KCS-7132519)"
      fi
      if [ "${vmware_highrisk:-0}" -gt 0 ]; then
        set_gate 16 "7132519" "0x20001"
        flag "$vmware_highrisk high-risk VMware phantom device(s) -- remove immediately to prevent 0x20001/HYPERVISOR_ERROR (KCS-7132519)"
      elif [ "${vmware_other:-0}" -gt 0 ]; then
        set_gate 16 "7132519" "0x20001"
        warn "$vmware_other VMware phantom device(s) detected -- may cause 0xD1/HYPERVISOR_ERROR after migration (KCS-7132519)"
      elif [ "${vmware_drv_count:-0}" -eq 0 ]; then
        ok "no VMware drivers or phantom devices detected"
      fi
    fi
  fi
}
