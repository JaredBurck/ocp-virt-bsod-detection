#!/usr/bin/env bash
# gate-09.sh -- Gate 9 (per-VM and cluster scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_09_evaluate_vm() {
  # ---- GATE 9 (per-VM): arch-capabilities CPU feature (UNSUPPORTED_PROCESSOR 0x5D) ----
  if gate_enabled 9; then
    set_gate 9 "7125237" "0x5D"
    info "-- Gate 9: arch-capabilities CPU feature (0x5D UNSUPPORTED_PROCESSOR) --"
    arch_cap_disabled="${_F[6]}"
    if [ "${_F[2]}" = "EPYC" ]; then
      # The article's alternate workaround. It names "EPYC" only, so EPYC-Rome,
      # EPYC-Milan and the rest are still reported. Same rule in Python's
      # check_arch_capabilities.
      ok "cpu.model is EPYC, the KCS-7125237 alternate workaround"
    elif [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ] && [ "${arch_cap_disabled:-0}" -eq 0 ]; then
      # KCS-7125237 is only about Windows Server 2025 and Windows 11. Another known version is OK; an unknown
      # one gets the warning. Same as check_arch_capabilities in bsod_cpu_checks.py.
      if echo "$os" | grep -Eqi 'win(dows)?[[:space:]]*2k[[:space:]]*25|win(dows)?[[:space:]]*(server[[:space:]]*)?2025|win(dows)?[[:space:]]*11'; then
        warn_strict "AMD cluster + arch-capabilities NOT disabled in VM CPU features -- 0x5D risk with June 2025+ Windows Updates on Windows Server 2025 / Windows 11 Desktop (KCS-7125237's exact Issue scope; os_hint='$os')"
        info "         Preferred fix: Microsoft update KB5060829."
        info "         Workaround: add cpu feature {name: arch-capabilities, policy: disable} to VM spec or use a preference with preferredCpuFeatures, or set cpu.model to EPYC"
      elif echo "$os" | grep -Eqi 'win(dows)?[[:space:]]*2k[[:space:]]*(8r2|12r2|8|12|16|19|22|25)|win(dows)?[[:space:]]*(server[[:space:]]*)?(2003|2008|2012|2016|2019|2022|2025)|win(dows)?[[:space:]]*(81|8|10|11|7|xp)'; then
        ok "arch-capabilities not disabled, but guest is positively identified as '$os' -- KCS-7125237's Issue is scoped to Windows Server 2025 and Windows 11 Desktop specifically, not this OS"
      else
        warn_strict "AMD cluster + arch-capabilities NOT disabled in VM CPU features -- 0x5D risk with June 2025+ Windows Updates on Windows Server 2025 / Windows 11 Desktop (KCS-7125237's exact Issue scope; os_hint='${os:-unknown}' does not rule this out)"
        info "         Preferred fix: Microsoft update KB5060829."
        info "         Workaround: add cpu feature {name: arch-capabilities, policy: disable} to VM spec or use a preference with preferredCpuFeatures, or set cpu.model to EPYC"
      fi
    elif [ "${CACHED_NODES_JSON_ERR:-0}" = "1" ]; then
      # The number of AMD nodes is also 0 if the nodes could not be read. That is not OK.
      unknown "arch-capabilities risk cannot be assessed for $v -- the worker node list was unreadable, so AMD-vendor presence is unknown (KCS-7125237, 0x5D)"
    else
      ok "arch-capabilities check passed (disabled=$arch_cap_disabled, amd_nodes=$CACHED_CPU_VENDOR_AMD)"
    fi
  fi
}

# Runs once for the cluster.
gate_09_evaluate_cluster() {
  if gate_enabled 9; then
    set_gate 9 "7125237" "0x5D"
    info "-- Gate 9 (cluster): AMD nodes present --"
    if [ "${CACHED_CPU_VENDOR_AMD:-0}" -gt 0 ]; then
      # Only a hint: the check of each VM below reports the problem. A warning here would hit every AMD cluster.
      info "AMD worker nodes detected -- per-VM arch-capabilities check follows below"
    else
      if _require_evidence "${CACHED_NODES_JSON_ERR:-0}" "worker node list"; then
        ok "no AMD worker nodes detected (arch-capabilities check not required)"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 9 (cluster): [SKIP] ($(gate_skip_reason 9)) --"
  fi
}
