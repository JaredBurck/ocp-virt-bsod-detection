#!/usr/bin/env bash
# gate-26.sh -- Gate 26 (per-VM scope).
#
# KCS-7140879: when the storage network hangs, the busy time of a disk stays flat, because the kernel waits
# for an answer that never comes. A crash of the guest shortly after is only a result of that.
# An idle disk is flat too, so we also ask for a high busy time. That is our addition, and the limits are
# [UNVALIDATED]. Same values as in insights-rules/plugins/bsod_storage_checks.py.
#
# The numbers are those of the node where the VM runs, from Prometheus. Without them the result is UNKNOWN,
# never OK. BSOD_SKIP_PROM_QUERY=1 turns the query off (tests).
# Messages may use only the public part of the article.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop.
# shellcheck disable=SC2154

_G26_BUSY_THRESHOLD="0.95"
_G26_EPSILON="0.01"
_G26_WINDOW="15m"

gate_26_evaluate_vm() {
  # ---- GATE 26: storage fabric stall (KCS-7140879, UNVALIDATED thresholds) ----
  if gate_enabled 26; then
    set_gate 26 "7140879" "0x1A,0x7A,0x50,0xEF"
    info "-- Gate 26: storage fabric stall (KCS-7140879) --"

    if [ -z "${vmi_exists:-}" ]; then
      # Stopped-VM deferred idiom (mirrors Gate 11/24): no scheduled node to
      # evaluate, so the hazard is inapplicable at assessment time.
      ok "VM is not running -- storage fabric stall exposure deferred, no scheduled node to evaluate"
      GATE_DEFERRED_COUNT[26]=$(( ${GATE_DEFERRED_COUNT[26]:-0} + 1 ))
    elif [ -z "${_vmi_node_name:-}" ]; then
      unknown_info "VM has no recorded scheduled node (it may still be waiting for one) -- cannot evaluate KCS-7140879"
    elif ! pq_available; then
      "$(pq_unknown_kind)" "storage fabric stall NOT measured (${PQ_UNAVAILABLE_REASON:-Prometheus/Thanos query unavailable}) -- absence of data is not evidence of health"
    else
      _g26_stalled=$(pq_node_stalled_disks "$_vmi_node_name" "$_G26_BUSY_THRESHOLD" "$_G26_EPSILON" "$_G26_WINDOW")
      case $? in
        0)
          if [ -n "$_g26_stalled" ]; then
            warn "node $_vmi_node_name: disk(s) $_g26_stalled stayed at or above 95% busy with almost no variation for $_G26_WINDOW -- a storage fabric stall signature (KCS-7140879, [UNVALIDATED] thresholds): the kernel is waiting for an I/O acknowledgment that never arrives. A guest BSOD or 'Dirty Shutdown' on this node in that time is likely a SECONDARY effect, not a guest-side root cause (stop codes 0x1A/0x7A/0x50/0xEF possible). Investigate the storage fabric/backend, not the guest"
          else
            ok "node $_vmi_node_name: no disk shows a storage fabric stall signature over the last $_G26_WINDOW"
          fi ;;
        2) unknown_info "storage fabric stall NOT measured -- Prometheus has no disk data for node $_vmi_node_name (KCS-7140879)" ;;
        *) unknown "storage fabric stall NOT measured -- the Prometheus query failed for node $_vmi_node_name (KCS-7140879)" ;;
      esac
    fi
  fi
}
