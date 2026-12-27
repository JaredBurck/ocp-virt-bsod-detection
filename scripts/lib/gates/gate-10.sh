#!/usr/bin/env bash
# gate-10.sh -- Gate 10 (per-VM scope).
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

# With more than one vCPU, QEMU gives virtio disks one queue per vCPU by default, and
# blockMultiQueue: false does not change that (CNV-76705; measured on OCP 4.18). So
# multiqueue being on is normal, and the guest driver version decides the result.
gate_10_evaluate_vm() {
  if gate_enabled 10; then
    set_gate 10 "7136486" "0x1A"
    info "-- Gate 10: virtio disk multiqueue (0x1A on low-latency storage) --"
    blk_disks="${_F[7]:-0}"
    scsi_disks="${_F[23]:-0}"
    explicit_multiqueue="${_F[8]}"
    vcpu_cores="${_F[12]:-1}"
    mq_driver=$(multiqueue_fix_verdict "$guest_ver")

    if [ "$blk_disks" -eq 0 ] && [ "$scsi_disks" -eq 0 ]; then
      ok "no virtio disks"
    elif [ "$mq_driver" = "fixed" ] && ! disk_driver_restart_pending; then
      ok "guest virtio-win $guest_ver has the multiqueue fix ($MULTIQUEUE_FIX_BASELINE or later)"
    elif [ "$vcpu_cores" -le 1 ] && [ "$_TOPOLOGY_UNCONFIRMED" -eq 1 ]; then
      # The vCPU count comes from a sparse spec, so "1" is not a fact.
      _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v (needed to confirm the vCPU count for the multiqueue check)"
    elif [ "$vcpu_cores" -le 1 ]; then
      ok "virtio disks present, single vCPU (no multiqueue risk)"
    elif [ "$explicit_multiqueue" != "true" ] && single_queue_machine "${_F[1]}"; then
      ok "machine type ${_F[1]} uses one queue per disk (no multiqueue risk)"
    elif [ "$mq_driver" = "fixed" ]; then
      # Nobody recorded which version still runs, so this is a precaution.
      emit_finding "WARN" "10" \
        "guest virtio-win $guest_ver has the multiqueue fix, but the old disk driver runs until Windows restarts -- if it is older than $MULTIQUEUE_FIX_BASELINE, the BSOD risk on low-latency storage remains. Restart Windows (KCS-7136486)" \
        "7136486" "0x1A" "GENERAL-KNOWLEDGE"
    else
      if [ "$blk_disks" -gt 0 ]; then
        if [ "$mq_driver" = "old" ]; then
          warn_strict "virtio-blk multiqueue is on ($vcpu_cores vCPUs) and guest virtio-win $guest_ver is older than $MULTIQUEUE_FIX_BASELINE -- BSOD risk on low-latency storage. Install virtio-win $DRIVER_BASELINE or later, then restart Windows; blockMultiQueue: false does not turn multiqueue off (KCS-7136486)"
        elif community_driver "$guest_ver"; then
          unknown_guest "virtio-blk multiqueue is on ($vcpu_cores vCPUs) and Windows has community drivers ($guest_ver) -- BSOD risk on low-latency storage if they lack the fix, which their version number does not show. Install Red Hat's virtio-win $DRIVER_BASELINE or later, then restart Windows (KCS-7136486)"
        elif only_build_number "$guest_ver"; then
          unknown_guest "virtio-blk multiqueue is on ($vcpu_cores vCPUs) and Windows has no virtio-win package version for its drivers -- BSOD risk on low-latency storage if the driver is older than $MULTIQUEUE_FIX_BASELINE. Install virtio-win $DRIVER_BASELINE or later, then restart Windows (KCS-7136486)"
        else
          unknown_guest "virtio-blk multiqueue is on ($vcpu_cores vCPUs) and the guest virtio-win version is not known -- BSOD risk on low-latency storage if it is older than $MULTIQUEUE_FIX_BASELINE. Collect the guest files (KCS-7136486)"
        fi
      fi
      # The article confirms virtio-blk only, so virtio-scsi is always general advice.
      if [ "$scsi_disks" -gt 0 ]; then
        if [ "$mq_driver" = "old" ]; then
          emit_finding "WARN" "10" \
            "virtio-scsi multiqueue is on ($vcpu_cores vCPUs) and guest virtio-win $guest_ver is older than $MULTIQUEUE_FIX_BASELINE -- ADVISORY: KCS-7136486 confirms the BSOD for virtio-blk only. As a precaution, install virtio-win $DRIVER_BASELINE or later, then restart Windows" \
            "7136486" "" "GENERAL-KNOWLEDGE"
        elif community_driver "$guest_ver"; then
          emit_finding "UNKNOWN" "10" \
            "virtio-scsi multiqueue is on ($vcpu_cores vCPUs) and Windows has community drivers ($guest_ver) -- ADVISORY: KCS-7136486 confirms the BSOD for virtio-blk only. As a precaution, install Red Hat's virtio-win $DRIVER_BASELINE or later, then restart Windows" \
            "7136486" "" "GENERAL-KNOWLEDGE" guest-evidence
        elif only_build_number "$guest_ver"; then
          emit_finding "UNKNOWN" "10" \
            "virtio-scsi multiqueue is on ($vcpu_cores vCPUs) and Windows has no virtio-win package version for its drivers -- ADVISORY: KCS-7136486 confirms the BSOD for virtio-blk only. As a precaution, install virtio-win $DRIVER_BASELINE or later, then restart Windows" \
            "7136486" "" "GENERAL-KNOWLEDGE" guest-evidence
        else
          emit_finding "UNKNOWN" "10" \
            "virtio-scsi multiqueue is on ($vcpu_cores vCPUs) and the guest virtio-win version is not known -- ADVISORY: KCS-7136486 confirms the BSOD for virtio-blk only. Collect the guest files" \
            "7136486" "" "GENERAL-KNOWLEDGE" guest-evidence
        fi
      fi
    fi
  fi
}
