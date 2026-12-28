#!/usr/bin/env bash
# gate-19.sh -- Gate 19: preferences. Runs once for the cluster, not for each VM.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, which sets the variables that this file reads.
# shellcheck disable=SC2154

gate_19_evaluate_cluster() {
  # --- Gate 19: Preference compliance audit ---
  if gate_enabled 19; then
    set_gate 19 "7132519,7144828,7025407,7125237" "0x20001,0x7B,0x5D"
    info "-- Gate 19: Preference compliance audit --"
    if [ "$INSTANCETYPE_GA" != "true" ]; then
      info "  [SKIP] Preference API not GA for stream $STREAM (OCP < 4.14)"
    elif [ -n "$CACHED_CLUSTER_PREFERENCES_JSON" ] && [ "$CACHED_CLUSTER_PREFERENCES_JSON" != '{"items":[]}' ]; then
      # Windows preferences have the label os.template.kubevirt.io/win* or, in newer releases,
      # instancetype.kubevirt.io/os-type=windows. any() counts each one once.
      _WIN_PREF_FILTER='select(
        any(.metadata.labels // {} | keys[]; test("os\\.template\\.kubevirt\\.io/win"))
        or ((.metadata.labels // {} | .["instancetype.kubevirt.io/os-type"] // "") | test("^windows$";"i"))
      )'
      win_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[] | $_WIN_PREF_FILTER] | length")
      if [ "${win_prefs:-0}" -gt 0 ]; then
        # As in Gate 17 and bsod_template_checks.py.
        PREFS_WITHOUT_HYPERV_JSON=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq -c --argjson req "$REQUIRED_HYPERV_JSON" "[.items[]
          | $_WIN_PREF_FILTER
          | select(([.spec.features.preferredHyperv // {} | to_entries[] | select(.value.enabled? != false) | .key]) as \$have
                   | any(\$req[]; . as \$f | (\$have | index(\$f)) == null)) | .metadata.name]")
        no_hyperv_prefs=$(jq 'length' <<<"$PREFS_WITHOUT_HYPERV_JSON")
        non_virtio_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[]
          | $_WIN_PREF_FILTER
          | select(.spec.devices.preferredDiskBus != \"virtio\")] | length")
        # Whether AMD nodes exist comes from the list of nodes. If that could not be read, do not say OK.
        no_arch_cap_prefs=0
        _g19_archcap_unknown=0
        if [ "${CACHED_NODES_JSON_ERR:-0}" -ne 0 ]; then
          _g19_archcap_unknown=1
          unknown "arch-capabilities compliance of ${win_prefs} Windows preference(s) cannot be assessed -- the worker node list was unreadable, so AMD-vendor presence is unknown (KCS-7125237, 0x5D)"
        elif [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
          no_arch_cap_prefs=$(echo "$CACHED_CLUSTER_PREFERENCES_JSON" | jq "[.items[]
            | $_WIN_PREF_FILTER
            | select(([.spec.cpu.preferredCPUFeatures // [] | .[] | .name // .] | map(ascii_downcase) | index(\"arch-capabilities\")) == null)] | length")
        fi
        if [ "${no_hyperv_prefs:-0}" -gt 0 ]; then
          flag "${no_hyperv_prefs}/${win_prefs} Windows preference(s) missing one or more REQUIRED preferredHyperv features (need: $(echo "$REQUIRED_HYPERV_JSON" | jq -r 'join(", ")')) -- absent or partial enlightenments risk 0x20001, and missing timer features (vpindex/synic/synictimer) risk CLOCK_WATCHDOG_TIMEOUT (0x101) on live migration. Preferences: $(jq -r '(.[:5] | join(", ")) + (if length > 5 then " and \(length - 5) more" else "" end)' <<<"$PREFS_WITHOUT_HYPERV_JSON")"
        fi
        if [ "${non_virtio_prefs:-0}" -gt 0 ]; then
          warn "${non_virtio_prefs}/${win_prefs} Windows preference(s) without preferredDiskBus=virtio (0x7B risk)"
        fi
        if [ "${no_arch_cap_prefs:-0}" -gt 0 ] && [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
          warn "${no_arch_cap_prefs}/${win_prefs} Windows preference(s) missing arch-capabilities on AMD cluster (0x5D risk)"
        fi
        # OK only if all checks ran.
        if [ "${no_hyperv_prefs:-0}" -eq 0 ] && [ "${non_virtio_prefs:-0}" -eq 0 ] \
           && [ "${no_arch_cap_prefs:-0}" -eq 0 ] && [ "$_g19_archcap_unknown" -eq 0 ]; then
          ok "${win_prefs} Windows preference(s) compliant"
        fi
      else
        ok "no Windows-labeled cluster preferences found"
      fi
    else
      if _require_evidence "${CACHED_CLUSTER_PREFERENCES_JSON_ERR:-0}" "cluster preferences"; then
        ok "no cluster preferences found"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 19: [SKIP] ($(gate_skip_reason 19)) --"
  fi
}
