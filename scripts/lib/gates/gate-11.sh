#!/usr/bin/env bash
# gate-11.sh -- Gate 11 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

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
        # The latency comes from Prometheus. Without an answer the result is UNKNOWN, never OK.
        # BSOD_SKIP_PROM_QUERY=1 turns the query off (tests).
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
      # No VMI: the VM is stopped, or the VMIs could not be read.
      if ! _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v in namespace $current_ns"; then
        :
      else
        # OK and not deferred: a stopped VM has no disk I/O, so there is no risk now.
        ok "no active guest I/O while VM is stopped (no latency risk currently materializing); storage-latency measurement deferred -- $v is not running"
        GATE_DEFERRED_COUNT[11]=$(( ${GATE_DEFERRED_COUNT[11]:-0} + 1 ))
      fi
    fi
  fi
}
