#!/usr/bin/env bash
# gate-26.sh -- Gate 26 (per-VM scope).
#
# wave-d-fabric: KCS-7140879 -- "Identifying Storage Fabric Instability as
# the Root Cause of Guest OS Restarts". The article's public method is a
# FLATLINE of rate(node_disk_io_time_seconds_total[5m]): normal I/O is
# "spiky" (variable); a storage fabric stall loses all variance and pegs the
# metric at a horizontal plateau because the kernel is waiting indefinitely
# for an I/O acknowledgment that never arrives. Any guest-level BSOD or
# "Dirty Shutdown" event observed shortly after such a plateau is a
# SECONDARY effect of this infrastructure-level hang, not a guest root
# cause.
#
# A flatline alone is not enough: a genuinely IDLE disk also has near-zero
# variance. This framework's own addition (not stated by the article) is to
# require the flatline be pegged at a HIGH busy ratio before calling it a
# stall -- see FABRIC_STALL_BUSY_THRESHOLD in
# insights-rules/plugins/bsod_storage_checks.py, mirrored here.
#
# WINDOW/BUSY_THRESHOLD/EPSILON are [UNVALIDATED] -- not yet calibrated
# against a real cluster. 7140879 is deliberately NOT on
# shared/risk-scoring.json's kcs_trigger_articles for this reason; this gate
# always calls warn()/unknown() directly rather than going through a
# confidence auto-derivation path, keeping the UNVALIDATED tier explicit in
# the message text itself.
#
# This is a NODE-level signal graded on behalf of the VM's own scheduled
# node (same CACHED_NODE_* / _vmi_node_name idiom as Gate 24), queried live
# via scripts/lib/prom-query.sh -- the cluster API has no node-level
# flatline-detection field, so (like Gate 11) this gate degrades to UNKNOWN
# whenever a live Prometheus/Thanos query cannot be made, never to a PASS.
# Opt out with BSOD_SKIP_PROM_QUERY=1 (same precedent as Gate 11).
#
# The article's "Private Notes" section mentions the pod-level symptom
# string "SyncVMI: context deadline exceeded" as what an administrator may
# observe a few minutes AFTER a stall begins. That string is explicitly
# Private Notes, not the article's public Resolution/Root Cause text, and
# must never appear in this gate's customer-facing output.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `_vmi_node_name`,
# `vmi_exists`. This file is linted standalone, so that loop is invisible to
# the linter and it reports them unassigned. That is the documented
# interface, not an oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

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
    elif [ -z "${_vmi_node_name:-}" ]; then
      unknown "VM is running but has no recorded scheduled node -- cannot evaluate KCS-7140879"
    elif ! pq_available; then
      unknown "storage fabric stall NOT measured (${PQ_UNAVAILABLE_REASON:-Prometheus/Thanos query unavailable}) -- absence of data is not evidence of health"
    else
      _g26_stddev=$(pq_node_fabric_stddev "$_vmi_node_name" 2>/dev/null) || _g26_stddev=""
      _g26_avg=$(pq_node_fabric_avg "$_vmi_node_name" 2>/dev/null) || _g26_avg=""
      if [ -z "$_g26_stddev" ] || [ -z "$_g26_avg" ]; then
        unknown "storage fabric stall NOT measured -- no node_disk_io_time_seconds_total series for node $_vmi_node_name (KCS-7140879)"
      else
        _g26_avg_pct=$(awk -v a="$_g26_avg" 'BEGIN{printf "%.0f", a*100}')
        if awk -v s="$_g26_stddev" -v a="$_g26_avg" -v e="$_G26_EPSILON" -v b="$_G26_BUSY_THRESHOLD" \
            'BEGIN{exit !(a>=b && s<=e)}'; then
          warn "node $_vmi_node_name: rate(node_disk_io_time_seconds_total[5m]) is pegged at ${_g26_avg_pct}% busy with near-zero variance (stddev $_g26_stddev) over the last $_G26_WINDOW -- a storage fabric stall signature (KCS-7140879, [UNVALIDATED] thresholds): the kernel is waiting indefinitely for an I/O acknowledgment that never arrives. Any guest BSOD or 'Dirty Shutdown' on a Windows VM scheduled on this node during this window is likely a SECONDARY effect of this infrastructure-level hang, not a guest-side root cause (stop codes 0x1A/0x7A/0x50/0xEF possible as a downstream effect). Investigate the underlying storage fabric/backend, not the guest"
        else
          ok "node $_vmi_node_name: rate(node_disk_io_time_seconds_total[5m]) shows normal variance (stddev $_g26_stddev, avg busy ${_g26_avg_pct}%) over the last $_G26_WINDOW -- no storage fabric stall signature"
        fi
      fi
    fi
  fi
}
