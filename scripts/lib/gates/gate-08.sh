#!/usr/bin/env bash
# gate-08.sh -- Gate 8: AMD microcode. Runs once for the cluster, not for each VM.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, which sets the variables that this file reads.
# shellcheck disable=SC2154

probe_node_microcode() {
  local node="$1"
  local raw=""
  # Must-gather has already read the nodes. An unreadable file gives UNKNOWN, as a failed probe does.
  if [ -n "${BSOD_MICROCODE_DIR:-}" ]; then
    awk 'NF { v = $NF } END { print v }' "$BSOD_MICROCODE_DIR/$node/microcode_version.txt" 2>/dev/null
    return
  fi
  # shellcheck disable=SC2016
  raw=$(timeout 45 oc debug "node/${node}" --quiet -- \
    bash -c \
    'cat /host/sys/devices/system/cpu/cpu0/microcode/version 2>/dev/null || grep -m1 -i microcode /host/proc/cpuinfo 2>/dev/null | awk "{print \$NF}" || true' \
    2>/dev/null | tr -d '\r' | tail -n1 | tr -d '[:space:]')
  echo "$raw"
}

gate_08_evaluate_cluster() {
  if gate_enabled 8; then
    set_gate 8 "7132511" "0x4E"
    info "-- Gate 8: AMD microcode version (0x4E PFN_LIST_CORRUPT risk) --"
    if [ "$CACHED_AMD_RISK" -eq 1 ]; then
      while IFS= read -r amd_node; do
        [ -z "$amd_node" ] && continue
        if [ "$SKIP_MICROCODE_PROBE" = "1" ]; then
          unknown_info "node $amd_node: AMD Family 1Ah -- microcode probe skipped (BSOD_SKIP_MICROCODE_PROBE=1); verify >= $AMD_MICROCODE_FIX manually -- this is a hardware-vendor firmware/BIOS update, not a Red Hat or kernel fix (KCS-7132511)"
          continue
        fi
        mc_raw=$(probe_node_microcode "$amd_node")
        if [ -z "$mc_raw" ] || echo "$mc_raw" | grep -qiE 'UNAVAILABLE|error|denied|forbidden'; then
          unknown "node $amd_node: AMD Family 1Ah -- could not read microcode via oc debug; verify >= $AMD_MICROCODE_FIX manually -- this is a hardware-vendor firmware/BIOS update, not a Red Hat or kernel fix (KCS-7132511)"
          continue
        fi
        mc_norm="${mc_raw#0[xX]}"
        if ! printf '%d' "0x${mc_norm}" >/dev/null 2>&1; then
          unknown "node $amd_node: AMD Family 1Ah -- unparseable microcode '$mc_raw'; verify >= $AMD_MICROCODE_FIX manually"
          continue
        fi
        mc_dec=$(printf '%d' "0x${mc_norm}")
        if [ "$mc_dec" -lt "$AMD_MICROCODE_FIX_DEC" ]; then
          flag "node $amd_node: AMD microcode 0x${mc_norm} < $AMD_MICROCODE_FIX -- PFN_LIST_CORRUPT (0x4E) risk. Fix: check with your hardware vendor for a firmware/BIOS update that includes this microcode version -- not a Red Hat or kernel-side fix (KCS-7132511)"
        else
          ok "node $amd_node: AMD microcode 0x${mc_norm} >= $AMD_MICROCODE_FIX"
        fi
      done < <(printf '%s' "$CACHED_AMD_FAMILY1A_NODES")
    elif [ "${CACHED_AMD_UNKNOWN_FAMILY:-0}" -gt 0 ]; then
      # Not OK: without the label, nobody knows whether these nodes are family 1Ah (0x4E, KCS-7132511).
      unknown_info "${CACHED_AMD_UNKNOWN_FAMILY} AMD node(s) present but cpu-family label missing -- cannot determine Family 1Ah / 0x4E exposure. Verify microcode >= $AMD_MICROCODE_FIX manually, or label the node(s) (KCS-7132511)"
    else
      if _require_evidence "${CACHED_NODES_JSON_ERR:-0}" "worker node list"; then
        if [ -n "$CACHED_AMD_FAMILY_SOURCE" ]; then
          ok "no AMD Family 1Ah nodes detected -- family inferred from host-model-cpu label(s): $(printf '%s' "$CACHED_AMD_FAMILY_SOURCE" | tr '\n' ' ' | sed 's/ $//'). KCS-7132511 (0x4E) applies only to Family 1Ah (EPYC Turin)"
        else
          ok "no AMD Family 1Ah nodes detected (or no worker nodes schedulable)"
        fi
      fi
    fi
    if [ -n "$CACHED_AMD_INFO" ]; then
      while IFS= read -r info_line; do
        [ -n "$info_line" ] && info "  [INFO] $info_line"
      done < <(printf '%b' "$CACHED_AMD_INFO")
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 8: [SKIP] ($(gate_skip_reason 8)) --"
  fi
}
