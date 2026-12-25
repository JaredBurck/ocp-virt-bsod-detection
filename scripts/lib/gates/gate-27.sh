#!/usr/bin/env bash
# gate-27.sh -- Gate 27 (per-VM scope).
#
# wave-d-panic: KCS-7149179 (panic device / pvpanic, SOLUTION IN PROGRESS).
# Without a configured panic device, KubeVirt/QEMU has no QMP channel to
# report a guest kernel panic at all -- this is a PREREQUISITE for the
# must-gather QMP-log analysis (common_bsod.sh / insights-rules'
# check_guest_crash_detected) to ever see a GUEST_PANICKED/GUEST_CRASHLOADED
# event for THIS VM, independent of whatever its own QMP logs otherwise show.
# Scored in the "coverage" domain (weight 1.0, same as Gate 20): this says
# "this VM cannot be watched for a guest panic", not "this VM is at risk of
# one".
#
# Availability has moved through FOUR distinct states on the article's own
# timeline, and this gate must never claim more maturity than the running
# cluster actually has:
#   unavailable -- pre-4.20: the API field does not exist on this stream
#   alpha       -- 4.20: gated, Alpha
#   beta        -- 4.21-4.22: gated, Beta -- NO supported HCO featureGates
#                  option exists yet (an unsupported jsonpatch annotation
#                  does, but requires Red Hat support sign-off per the
#                  article -- not self-service)
#   ga          -- 5.0.0+: on by default
# Below "ga" this gate is ALWAYS [ OK ] regardless of panicDevices presence --
# the absence is the current state of the platform, not a gap the customer
# can close. As of this writing no OCP Virt stream has reached 5.0.0 (same
# situation as BSODRisk_GuestCrash and check_virtio_gpu_dump_capability -- see
# CLAUDE.md's Known Limitations), so the WARN branch below cannot fire on any
# currently shipping release either; it exists so this gate is correct the
# day a 5.0+ stream ships, without a follow-up code change.
#
# Per KCS-7149179's "Additional notes": `hyperv` is the RECOMMENDED model for
# a Windows guest -- it keeps the VM running after the panic so Windows can
# finish writing its own crash dump. `isa`/`pvpanic` require the virtio-win
# pvpanic driver just to be recognized by the guest AND, per the article,
# STOP the VM on panic instead of letting it finish dumping -- the opposite
# of what this framework wants out of a panic device on a Windows guest.
# Neither counts as a correct choice here.
#
# Spec intent only (_F[26], which already folds in a preference's
# preferredPanicDeviceModel the same way Python's
# vm_spec._apply_preference_defaults does) -- this script queries the cluster
# API, not a live `virsh dumpxml`, exactly like Gate 10's own virtio-blk
# multiqueue check: this project has never had a live-dumpxml-exec capability
# in the bash layer (only the OFFLINE must-gather-collected domain.xml, read
# by insights-rules/parsers/domain_xml.py, has runtime truth here). The WARN
# message below points the operator at the same manual `virsh dumpxml`
# confirmation Gate 10 already uses, rather than inventing a second
# mechanism for one gate.
#
# This device cannot be live-added or live-removed -- it requires a full
# `virtctl restart`, never a live update, per the article.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `_F[]`,
# `OCP_VERSION` (full z-stream string, e.g. "4.20.37", set once at script
# start from `oc get clusterversion`). This file is linted standalone, so
# that loop is invisible to the linter and it reports them unassigned. That
# is the documented interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

# _g27_availability: mirrors
# insights-rules/plugins/bsod_coverage_checks.py::_panic_device_availability
# exactly. Echoes "unavailable" | "alpha" | "beta" | "ga" | "unknown"
# (ocp_version empty/unparseable -- never guessed as "unavailable", since
# that would silently suppress a WARN a real 5.0+ cluster deserves).
_g27_availability() {
  local _ocp="$1"
  [ -z "$_ocp" ] && { echo "unknown"; return; }
  local _major _minor
  _major=$(echo "$_ocp" | cut -d. -f1)
  _minor=$(echo "$_ocp" | cut -d. -f2)
  if ! [[ "$_major" =~ ^[0-9]+$ ]] || ! [[ "$_minor" =~ ^[0-9]+$ ]]; then
    echo "unknown"
    return
  fi
  if [ "$_major" -gt 5 ] || { [ "$_major" -eq 5 ] && [ "$_minor" -ge 0 ]; }; then
    echo "ga"
  elif [ "$_major" -eq 4 ] && [ "$_minor" -eq 20 ]; then
    echo "alpha"
  elif [ "$_major" -eq 4 ] && [ "$_minor" -ge 21 ] && [ "$_minor" -le 22 ]; then
    echo "beta"
  else
    echo "unavailable"
  fi
}

gate_27_evaluate_vm() {
  # ---- GATE 27: panic device coverage (KCS-7149179) ----
  if gate_enabled 27; then
    set_gate 27 "7149179" ""
    info "-- Gate 27: panic device coverage (KCS-7149179) --"
    _g27_avail=$(_g27_availability "${OCP_VERSION:-}")
    case "$_g27_avail" in
      unavailable)
        ok "panic device support not available on this OCP Virt stream (pre-4.20, KCS-7149179) -- not a gap this VM can close itself"
        ;;
      alpha)
        ok "panic device support is Alpha on this OCP Virt stream (4.20, KCS-7149179) -- gated, not yet recommended for production"
        ;;
      beta)
        ok "panic device support is Beta on this OCP Virt stream (4.21-4.22, KCS-7149179) -- gated, with no supported HCO featureGates option to enable it yet"
        ;;
      unknown)
        unknown "OCP version not identified -- cannot determine panic device support maturity (KCS-7149179)"
        ;;
      ga)
        if [ -z "${_F[26]:-}" ]; then
          warn "no panic device configured -- QMP guest-panic events (GUEST_PANICKED/GUEST_CRASHLOADED) cannot be observed for this VM no matter what its QMP logs otherwise show (KCS-7149179). Fix: set spec.template.spec.domain.devices.panicDevices: [{model: hyperv}] (hyperv is recommended for Windows -- it keeps the VM running so the guest finishes its own crash dump, unlike isa/pvpanic, which stop the VM instead). Requires a full 'virtctl restart $v -n $current_ns', not a live update"
        elif [[ "${_F[26]}" != *"hyperv"* ]]; then
          warn "panic device model '${_F[26]}' is configured, but is not 'hyperv' -- isa/pvpanic require the virtio-win pvpanic driver just to be recognized by a Windows guest AND stop the VM on panic instead of letting it finish writing its own crash dump (KCS-7149179). Fix: switch to model: hyperv (requires a full 'virtctl restart $v -n $current_ns'). Confirm the RUNNING domain with: oc exec -n $current_ns virt-launcher-<pod> -c compute -- virsh dumpxml 1 | grep -A1 '<panic'"
        else
          ok "panic device model 'hyperv' is configured -- QMP guest-panic events can be observed for this VM (KCS-7149179)"
        fi
        ;;
    esac
  fi
}
