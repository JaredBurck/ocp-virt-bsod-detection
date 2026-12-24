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

gate_10_evaluate_vm() {
  # ---- GATE 10: virtio-blk multiqueue (MEMORY_MANAGEMENT 0x1A low-latency) ----
  if gate_enabled 10; then
    set_gate 10 "7136486" "0x1A"
    info "-- Gate 10: virtio-blk multiqueue (0x1A on low-latency storage) --"
    multiqueue_disks="${_F[7]}"
    explicit_multiqueue="${_F[8]}"
    vcpu_cores="${_F[12]}"
    implicit_multiqueue=false
    if [ "${multiqueue_disks:-0}" -gt 0 ] && [ "${vcpu_cores:-1}" -gt 1 ]; then
      implicit_multiqueue=true
    fi

    if [ "${multiqueue_disks:-0}" -gt 0 ] && [ "$explicit_multiqueue" = "true" ]; then
      warn_strict "virtio-blk disks with blockMultiQueue=true -- BSOD risk on low-latency storage if guest virtio-win < $MULTIQUEUE_FIX_BASELINE (KCS-7136486). Confirm guest driver via QGA/collector; workaround: set queues=1"
    elif [ "$explicit_multiqueue" = "false" ]; then
      ok "virtio-blk multiqueue explicitly disabled (blockMultiQueue: false)"
    elif [ "${multiqueue_disks:-0}" -gt 0 ] && [ "$implicit_multiqueue" = "true" ]; then
      # R-06 (v0.19.0 unified review U-05): this previously read
      #   warn "... KubeVirt implicitly enables multiqueue ..."
      # asserting a platform behaviour that does not exist. `oc explain
      # vmi.spec.domain.devices.blockMultiQueue` documents "Defaults to
      # false", and live `virsh dumpxml` on CNV 4.18.8 and 4.21.13 showed NO
      # queues attribute on multi-vCPU VMs whenever blockMultiQueue was unset
      # -- versus queues='8' when explicitly true. The inference WARNed on
      # 26/33 and 19/26 VMs across two live clusters: the fleet's
      # second-most-common finding, and entirely spurious.
      #
      # The cluster API cannot read the running domain XML (that needs an
      # exec into the virt-launcher pod), so the honest cluster-side verdict
      # is UNKNOWN. The Python analyzer resolves it definitively from the
      # domain.xml that gather_virt_bsod_runtime already collects.
      unknown "virtio-blk disks + multi-vCPU ($vcpu_cores vCPUs) with blockMultiQueue unset -- KubeVirt's default is false, but the cluster API cannot confirm the RUNNING queue configuration. Not a detected risk and not a pass. Confirm with: oc exec -n $current_ns virt-launcher-<pod> -c compute -- virsh dumpxml 1 | grep queues= (KCS-7136486)"
    elif [ "${multiqueue_disks:-0}" -gt 0 ] && [ "$_TOPOLOGY_UNCONFIRMED" -eq 1 ]; then
      # H3 follow-up (v0.16.0 #1): blockMultiQueue is unset, so the verdict
      # hinges on vcpu_cores -- but that count came from a sparse spec whose
      # VMI/instancetype expansion we could not confirm because the VMI
      # list was unreadable. Reporting "single vCPU (no risk)" here would be
      # the same false-PASS-from-missing-evidence class H3 fixed elsewhere.
      _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v (needed to confirm vCPU topology for the implicit-multiqueue check)"
    elif [ "${multiqueue_disks:-0}" -gt 0 ]; then
      ok "virtio-blk disks present, single vCPU (no multiqueue risk)"
    else
      ok "no virtio-blk disks detected"
    fi

    # ---- ADVISORY: virtio-scsi multiqueue (wave-a-scsi) ----
    # KCS-7136486 names virtio-blk specifically; it never confirms virtio-scsi
    # multiqueue as a BSOD mechanism. This is a lower-confidence, advisory-only
    # path: always GENERAL-KNOWLEDGE (never KCS-VALIDATED, via an explicit
    # emit_finding confidence override -- NOT set_gate, which would also
    # recolor the virtio-blk findings above), and there is no documented
    # queues=1 workaround for virtio-scsi -- do not prescribe one. The cluster
    # API cannot read the running domain XML here either (same R-06
    # limitation as virtio-blk above), so the verdict is UNKNOWN, not a WARN
    # asserting activity.
    scsi_disks="${_F[23]:-0}"
    if [ "${scsi_disks:-0}" -gt 0 ] && [ "${vcpu_cores:-1}" -gt 1 ]; then
      emit_finding "UNKNOWN" "10" \
        "virtio-scsi disks + multi-vCPU ($vcpu_cores vCPUs) -- ADVISORY: KCS-7136486 confirms virtio-blk multiqueue only, not virtio-scsi; multiqueue state cannot be confirmed from the cluster API. If active, reach virtio-win >= $MULTIQUEUE_FIX_BASELINE as a precaution -- no queues=1 workaround is documented for virtio-scsi. Confirm with: oc exec -n $current_ns virt-launcher-<pod> -c compute -- virsh dumpxml 1 | grep queues=" \
        "7136486" "" "GENERAL-KNOWLEDGE"
    elif [ "${scsi_disks:-0}" -gt 0 ]; then
      ok "virtio-scsi disks present, single vCPU (no multiqueue risk)"
    fi
  fi
}
