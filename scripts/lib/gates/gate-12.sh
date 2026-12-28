#!/usr/bin/env bash
# gate-12.sh -- Gate 12: TSC frequency. Runs once for the cluster, not for each VM.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, which sets the variables that this file reads.
# shellcheck disable=SC2154

gate_12_evaluate_cluster() {
  if gate_enabled 12; then
    set_gate 12 "" "0x101"
    info "-- Gate 12: TSC frequency consistency across nodes --"
    if [ -n "$CACHED_TSC_LABELS" ]; then
      tsc_values=$(echo "$CACHED_TSC_LABELS" | cut -d= -f2 | sort -u)
      tsc_count=$(echo "$tsc_values" | wc -l)
      if [ "$tsc_count" -gt 1 ]; then
        warn "TSC frequency mismatch across nodes (found $tsc_count distinct values) -- live-migration 0x101 risk"
        [ "$JSON_MODE" = "" ] && echo "$CACHED_TSC_LABELS" | head -5 | while read -r line; do echo "    $line"; done
      else
        ok "TSC frequency consistent across labeled nodes"
      fi
    else
      # Without these labels, KubeVirt does not live-migrate VMs that use Hyper-V reenlightenment, as the Windows
      # templates of Red Hat do. Warn only if there is such a VM.
      _g12_reenl=0
      if [ -n "${CACHED_SCOPE_VM_JSON:-}" ]; then
        _g12_reenl=$(echo "$CACHED_SCOPE_VM_JSON" | jq "[.items[]
          | $_WIN_VM_JQ_SELECT
          | select(.spec.template.spec.domain.features.hyperv.reenlightenment != null)] | length" 2>/dev/null)
      fi
      if [ "${_g12_reenl:-0}" -gt 0 ]; then
        warn "no tsc-frequency scheduling labels on any worker node, and ${_g12_reenl} Windows VM(s) in scope use HyperV Reenlightenment -- KubeVirt reports those VMIs LiveMigratable=False (NoTSCFrequencyNotLiveMigratable), so a node drain cannot migrate them. See Gate 6 for the per-VM consequence: with evictionStrategy=LiveMigrate the VM blocks the drain. Fix by exposing TSC frequency on the nodes, or set evictionStrategy=LiveMigrateIfPossible"
      else
        info "  no TSC frequency labels found on worker nodes (tsc-frequency scheduling labels not set; no in-scope Windows VM uses HyperV Reenlightenment, so no live-migration exposure)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 12: [SKIP] ($(gate_skip_reason 12)) --"
  fi
}
