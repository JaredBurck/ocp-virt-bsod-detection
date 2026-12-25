#!/usr/bin/env bash
# gate-11.sh -- Gate 11 (per-VM scope).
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

gate_11_evaluate_vm() {
  # ---- GATE 11: Storage latency checklist (advisory; KCS-7132512) ----
  if gate_enabled 11; then
    set_gate 11 "7132512" "0x1A"
    info "-- Gate 11: storage latency checklist (advisory) --"
    if [ -n "$vmi_exists" ]; then
      # _F[14] is a comma-joined list of PVC claim names / DataVolume
      # names -- NOT StorageClasses. The label printed below has always been
      # right; only this local was misnamed.
      pvc_refs="${_F[14]}"
      if [ -n "$pvc_refs" ]; then
        info "  PVC/DataVolume references: $pvc_refs"
        # F-05 (v0.25.0 peer review): actually MEASURE it.
        #
        # This gate used to emit UNKNOWN unconditionally -- "the cluster API
        # cannot read guest I/O latency". True of the cluster API, but this
        # framework already ships recording rules computing exactly this, and
        # the monitoring stack answering them is on every OCP cluster. The
        # gate was declining to look at data one HTTP request away. Combined
        # with UNKNOWN scoring 0 since R-21, storage latency -- the
        # second-ranked BSOD mechanism in this framework's own KCS catalogue
        # -- contributed nothing to the customer-facing tier under any
        # circumstances.
        #
        # Still degrades to UNKNOWN, never to a pass, whenever the query
        # cannot be made or returns no series: absence of data is not
        # evidence of health. Opt out with BSOD_SKIP_PROM_QUERY=1 (the gate
        # tests set it so fixtures stay offline), same precedent as Gate 8's
        # BSOD_SKIP_MICROCODE_PROBE.
        _lat=""
        if pq_available; then
          _lat=$(pq_vm_worst_latency "$current_ns" "$v" 2>/dev/null) || _lat=""
        fi
        if [ -n "$_lat" ]; then
          _lat_ms=$(awk -v s="$_lat" 'BEGIN{printf "%.1f", s*1000}')
          if awk -v s="$_lat" -v c="$LAT_CRIT_SECONDS" 'BEGIN{exit !(s>=c)}'; then
            flag "storage latency ${_lat_ms}ms/op (worst direction, 1h mean) is at or above the ${LAT_CRIT_SECONDS}s severe-degradation threshold -- individual I/Os in this regime routinely exceed the 60s VirtIO IoTimeoutValue, triggering MEMORY_MANAGEMENT (0x1A) or KERNEL_DATA_INPAGE_ERROR (0x7A) (KCS-7132512)"
          elif awk -v s="$_lat" -v w="$LAT_WARN_SECONDS" 'BEGIN{exit !(s>=w)}'; then
            warn "storage latency ${_lat_ms}ms/op (worst direction, 1h mean) is at or above the ${LAT_WARN_SECONDS}s sustained-degradation threshold -- a LEADING indicator of the tail spikes that breach the 60s VirtIO IoTimeoutValue. Investigate backing storage; consider raising IoTimeoutValue (KCS-7132512)"
          else
            ok "storage latency ${_lat_ms}ms/op (worst direction, 1h mean) is below the ${LAT_WARN_SECONDS}s threshold"
          fi
        else
          "$(pq_unknown_kind)" "storage latency NOT measured (${PQ_UNAVAILABLE_REASON:-no matching Prometheus series for this VM}) -- absence of data is not evidence of health. Verify via Prometheus BSODRisk_StorageLatency* or guest I/O baselines. If spikes approach the ~60s VirtIO IoTimeoutValue, increase IoTimeoutValue (KCS-7132512)."
        fi
      else
        ok "no PVC-backed disks detected"
      fi
    else
      # H3 follow-up (v0.16.0 #1): "no VMI" is ambiguous -- it could mean
      # the VM is genuinely stopped (defer with an inline note, as below), or
      # it could mean the VMI list itself was unreadable, in which case we
      # cannot even confirm whether the VM is running. Make the latter
      # visible instead of folding it into the same deferral.
      if ! _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v in namespace $current_ns"; then
        :
      else
        # R-49: a stopped VM has no PVC-backed I/O in flight, so "no risk is
        # currently materializing" is a real, spec-independent fact -- not a
        # guess -- unlike Gate 13's QGA channel, which has no fact to check at
        # all while stopped. ok() (not defer_note()) is deliberate here,
        # mirroring Gate 6's identical stopped-VM idiom.
        ok "no active guest I/O while VM is stopped (no latency risk currently materializing); storage-latency measurement deferred -- $v is not running"
        GATE_DEFERRED_COUNT[11]=$(( ${GATE_DEFERRED_COUNT[11]:-0} + 1 ))
      fi
    fi
  fi
}
