#!/usr/bin/env bash
# gate-05.sh -- Gate 5 (per-VM scope).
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

gate_05_evaluate_vm() {
  # ---- GATE 5: Hyper-V enlightenments (clock/perf bugchecks) ----
  if gate_enabled 5; then
    set_gate 5
    info "-- Gate 5: Hyper-V enlightenments --"
    if [ "${_F[3]}" = "absent" ]; then
      warn "no hyperv feature block -- Windows guests need enlightenments; use a Red Hat Windows template"
      info "         Fix: recreate VM from a Red Hat-provided Windows template, or manually add hyperv features to spec.domain.features"
    else
      ok "hyperv block present"
    fi
  fi
}
