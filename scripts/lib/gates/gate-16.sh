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
    # Same verdicts as Python check_vmware_leftover_drivers: a running VMware driver is
    # FAIL, an unused VMware device or an old network card is WARN. KCS-7132519 names
    # only an active VMMemCtl driver, so everything else is GENERAL-KNOWLEDGE.
    # Read vmware_drv_list.csv -- NOT drv_list.csv, which is virtio-filtered
    # and can never contain a VMware driver name (N8).
    nic_count=0
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/PhantomNICConfig.csv" ]; then
      nic_count=$(($(wc -l < "$phantom_dir/PhantomNICConfig.csv") - 1))
      [ "$nic_count" -lt 0 ] && nic_count=0
    fi
    vmware_devices=0
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/PhantomDevices.csv" ]; then
      vmware_devices=$(sed '1s/^\xef\xbb\xbf//' "$phantom_dir/PhantomDevices.csv" | awk -F',' '
        NR==1 {
          for (i=1;i<=NF;i++) {
            h=tolower($i); gsub(/"/,"",h)
            if (h ~ /friendlyname|friendly name/) fn=i
            if (h ~ /instanceid|instance id/) idn=i
          }
          next
        }
        {
          text=tolower($fn (idn ? " " $idn : ""))
          if (text ~ /vmware|vmxnet|svga|vmmemctl|pvscsi|vm3dmp/) c++
        }
        END { print c+0 }' 2>/dev/null || echo 0)
    fi
    vmware_running=""
    if [ -n "$phantom_dir" ] && [ -f "$phantom_dir/vmware_drv_list.csv" ]; then
      vmware_running=$(sed '1s/^\xef\xbb\xbf//' "$phantom_dir/vmware_drv_list.csv" | tr -d '\r' | awk -F',' '
        NR==1 {
          for (i=1;i<=NF;i++) {
            h=tolower($i); gsub(/"/,"",h)
            if (h ~ /^devicename$/ || h ~ /^driver$/) fn=i
          }
          next
        }
        {
          name=$fn; gsub(/"/,"",name)
          if (tolower(name) ~ /vmmemctl|vmtools|vmware|vm3dmp|vmxnet|pvscsi/) { printf "%s%s", sep, name; sep=", " }
        }' 2>/dev/null || true)
    fi
    if [ -z "$phantom_dir" ]; then
      unknown_guest "phantom NIC status unknown for $v -- run cnv-qga-fleet-collect.sh or collect-windows-guest-info.ps1 to check for stale NIC configurations"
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
      if [ -n "$vmware_running" ]; then
        if [[ "${vmware_running,,}" == *vmmemctl* ]]; then
          emit_finding "FAIL" "16" \
            "VMware driver still running: $vmware_running -- it may cause HYPERVISOR_ERROR (0x20001). Uninstall VMware Tools, then restart Windows (KCS-7132519)" \
            "7132519" "0x20001"
        else
          emit_finding "FAIL" "16" \
            "VMware driver still running: $vmware_running -- VMware drivers have no use on this platform. KCS-7132519 links only VMMemCtl to a crash, so this is a precaution. Uninstall VMware Tools, then restart Windows" \
            "7132519" "0x20001" "GENERAL-KNOWLEDGE"
        fi
      elif [ ! -f "$phantom_dir/vmware_drv_list.csv" ]; then
        unknown_guest "running VMware drivers were not checked for $v -- the collected guest files have no vmware_drv_list.csv. Collect the guest files again (KCS-7132519)"
      else
        ok "no VMware driver is running"
      fi
      if [ "${vmware_devices:-0}" -gt 0 ]; then
        emit_finding "WARN" "16" \
          "$vmware_devices unused VMware device(s) listed in Windows -- no KCS article links them to a crash. You can remove them in Device Manager" \
          "" "none" "GENERAL-KNOWLEDGE"
      fi
    fi
  fi
}
