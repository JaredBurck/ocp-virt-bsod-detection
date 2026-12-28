#!/usr/bin/env bash
# gate-16.sh -- Gate 16 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_16_evaluate_vm() {
  # ---- GATE 16: Phantom NIC / VMware residue (0xD1 / 0x20001) ----
  # VMware drivers: KCS-7132519. Phantom network cards: GENERAL-KNOWLEDGE, no article names them as a cause.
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
    # Same results as check_vmware_leftover_drivers in Python: a running VMware driver is FAIL, an unused device
    # or an old network card is WARN. KCS-7132519 names only an active VMMemCtl driver.
    # VMware drivers are in vmware_drv_list.csv. drv_list.csv lists only virtio drivers.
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
      # The collector writes these files only if it found something. So a missing file means "none", and only a
      # missing guest folder is UNKNOWN.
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
