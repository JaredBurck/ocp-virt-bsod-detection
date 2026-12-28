#!/usr/bin/env bash
# gate-27.sh -- Gate 27 (per-VM scope): panic device (KCS-7149179).
#
# With a panic device, KubeVirt reports a Windows crash as the event GuestPanicked, for `hyperv`
# with the stop code. Before KubeVirt 1.9.1 it also ended the VM at once, so Windows wrote no crash
# dump (measured on CNV 4.22.19 with KubeVirt 1.8.4 and libvirt 11.10; without the device, the same
# crash left a full dump). KubeVirt 1.9.1 sets on_crash=preserve-running for `hyperv`
# (kubevirt/kubevirt#19346), so the VM keeps running (measured on OCP Virt 5.0.2: full dump, event and
# metric). The KCS article describes only that behaviour.
#
# So the gate warns about a device that costs the dump. It does not ask for one.
#
# A fixed build can have an older version number. The analyzer reads on_crash of the running VM
# (insights-rules/parsers/domain_xml.py), which decides. This script has only the version.
#
# The caller owns `v`, `current_ns`, `_F[]` and CACHED_KUBEVIRT_JSON.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

# Does this KubeVirt version keep a crashed VM with a hyperv panic device running? yes, no or unknown.
# Same rule as kubevirt_keeps_crashed_vm in bsod_coverage_checks.py.
_g27_keeps_running() {
  [[ "$1" =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+) ]] || { echo unknown; return; }
  if [ $((BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3])) -ge 1009001 ]; then echo yes; else echo no; fi
}

gate_27_evaluate_vm() {
  gate_enabled 27 || return 0
  set_gate 27 "7149179" ""
  info "-- Gate 27: panic device (KCS-7149179) --"
  local models="${_F[26]:-}" version
  if [ -z "$models" ]; then
    ok "no panic device -- KubeVirt does not report a crash of this VM, but Windows can write its crash dump"
    return
  fi
  if [[ "|$models|" != *"|hyperv|"* ]]; then
    warn "panic device model '$models' stops the VM when Windows crashes, so Windows cannot finish its crash dump. It also needs the pvpanic driver in Windows (KCS-7149179). Fix: remove panicDevices from spec.template.spec.domain.devices, then stop and start the VM"
    return
  fi
  version=$(jq -r '.items[0].status.operatorVersion // empty' <<<"${CACHED_KUBEVIRT_JSON:-}" 2>/dev/null)
  case "$(_g27_keeps_running "$version")" in
    yes) ok "panic device 'hyperv' -- KubeVirt $version reports a crash and keeps the VM running, so Windows can write its crash dump" ;;
    no) warn "panic device 'hyperv' costs the crash dump: KubeVirt $version reports the stop code, but ends the VM before Windows can write the dump. The VM keeps running only from KubeVirt 1.9.1 on. Fix: remove panicDevices from spec.template.spec.domain.devices, or preferredPanicDeviceModel from its preference, then stop and start the VM. To confirm: oc exec -n $current_ns <virt-launcher pod> -c compute -- virsh dumpxml 1 | grep on_crash (preserve-running keeps the dump, destroy loses it)" ;;
    *) unknown "panic device 'hyperv' -- the KubeVirt version could not be read, so it is not known whether a crash leaves a dump (KCS-7149179)" ;;
  esac
}
