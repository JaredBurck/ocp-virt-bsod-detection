#!/usr/bin/env bash
# gate-05.sh -- Gate 5 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_05_evaluate_vm() {
  # ---- GATE 5: Hyper-V enlightenments (clock/perf bugchecks) ----
  if gate_enabled 5; then
    set_gate 5
    info "-- Gate 5: Hyper-V enlightenments --"
    if [ "${_F[3]}" = "absent" ]; then
      warn "no hyperv feature block -- Windows guests need enlightenments; use a Red Hat Windows template"
      info "         Fix: recreate VM from a Red Hat-provided Windows template, or manually add hyperv features to spec.domain.features"
    elif [ -n "${_F[28]}" ]; then
      warn "required Hyper-V features are missing or disabled: ${_F[28]} -- risk of CLOCK_WATCHDOG_TIMEOUT (0x101)"
    else
      ok "all required Hyper-V features are present"
    fi
  fi
}
