#!/usr/bin/env bash
# gate-17.sh -- Gate 17: Windows templates. Runs once for the cluster, not for each VM.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, which sets the variables that this file reads.
# shellcheck disable=SC2154

gate_17_evaluate_cluster() {
  # --- Gate 17: Legacy template compliance audit ---
  if gate_enabled 17; then
    set_gate 17 "7132519,7144828,7025407" "0x20001,0x7B"
    info "-- Gate 17: Legacy template compliance (openshift namespace) --"
    if [ -n "$CACHED_TEMPLATES_JSON" ] && [ "$CACHED_TEMPLATES_JSON" != '{"items":[]}' ]; then
      # any(), so that a template with labels for two Windows versions counts once.
      _WIN_TMPL_FILTER='select(any(.metadata.labels // {} | keys[];
                                   test("os\\.template\\.kubevirt\\.io/win")))'
      win_templates=$(echo "$CACHED_TEMPLATES_JSON" | jq "[.items[] | $_WIN_TMPL_FILTER] | length")
      # One missing feature counts, not only a missing hyperv block.
      no_hyperv_count=$(echo "$CACHED_TEMPLATES_JSON" | jq --argjson req "$REQUIRED_HYPERV_JSON" "[.items[]
        | $_WIN_TMPL_FILTER
        | select(any(.objects[]? | select(.kind == \"VirtualMachine\");
                     ([.spec.template.spec.domain.features.hyperv // {} | to_entries[] | select(.value.enabled? != false) | .key]) as \$have
                     | any(\$req[]; . as \$f | (\$have | index(\$f)) == null)))] | length")
      non_virtio_count=$(echo "$CACHED_TEMPLATES_JSON" | jq "[.items[]
        | $_WIN_TMPL_FILTER
        | select(any(.objects[]? | select(.kind == \"VirtualMachine\");
                     .spec.template.spec.domain.devices.disks[0].disk.bus != \"virtio\"))] | length")
      if [ "${no_hyperv_count:-0}" -gt 0 ]; then
        warn "${no_hyperv_count}/${win_templates} Windows template(s) missing one or more REQUIRED Hyper-V enlightenments (need: $(echo "$REQUIRED_HYPERV_JSON" | jq -r 'join(", ")')) -- 0x20001 risk; missing timer features (vpindex/synic/synictimer) also risk CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration"
      fi
      if [ "${non_virtio_count:-0}" -gt 0 ]; then
        warn "${non_virtio_count}/${win_templates} Windows template(s) with non-virtio boot disk (0x7B risk)"
      fi
      if [ "${no_hyperv_count:-0}" -eq 0 ] && [ "${non_virtio_count:-0}" -eq 0 ]; then
        ok "${win_templates} Windows template(s) compliant"
      fi
    else
      if _require_evidence "${CACHED_TEMPLATES_JSON_ERR:-0}" "Windows templates"; then
        ok "no Windows templates found in openshift namespace (or templates not collected)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 17: [SKIP] ($(gate_skip_reason 17)) --"
  fi
}
