#!/usr/bin/env bash
# gate-20.sh -- Gate 20 (per-VM scope).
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

gate_20_evaluate_vm() {
  # ---- GATE 20 (per-VM component): alert-blindness for THIS VM -- Issue I ----
  # Gate 20's cluster-scope block (above, run once per cluster) has always
  # reported this as an aggregate WARN listing up to ten VM names. Gemini's
  # review (Issue I) flagged that a coverage gap this consequential --
  # BSODRisk_MemoryPressure and BSODRisk_EvictionBlocked cannot fire for a
  # VM in this state, ever, with no error anywhere -- deserves a finding on
  # the VM's OWN verdict line, not only membership in a separate list an
  # operator has to cross-reference. Gate 6 already demonstrated the cost of
  # that gap concretely: it now catches five VMs the eviction alert is
  # structurally blind to for exactly this reason.
  #
  # Deliberately weighted into the LOWEST domain (coverage, 1.0x in
  # shared/risk-scoring.json's domain_weights, gate_domains["20"] already
  # maps here) rather than any risk domain: this finding says "not being
  # watched", not "at risk". A CRITICAL-tier VM stays CRITICAL; this alone
  # cannot push a clean VM out of LOW.
  if gate_enabled 20; then
    set_gate 20 "" ""
    if echo "${_F[20]}" | grep -qiE '^(windows|win.*)$'; then
      ok "carries a vm.kubevirt.io/os annotation the alerts can select"
    elif [ "$_vmi_guest_os" = "mswindows" ]; then
      ok "the guest agent reports Windows, so the alerts can select this VM"
    else
      warn "INVISIBLE to annotation-dependent alerts: no vm.kubevirt.io/os annotation matching 'windows|win.*' on spec.template.metadata, and no guest agent reports Windows, so BSODRisk_MemoryPressure + BSODRisk_EvictionBlocked cannot fire for this VM. This is a coverage gap, not a directly detected risk. Fix: annotate spec.template.metadata.annotations['vm.kubevirt.io/os']"
      if [ "$SUGGEST_ANNOTATE" -eq 1 ]; then
        _gate20_suggest_cmd "$current_ns" "$v" "${_F[21]}" "${_F[22]}"
      fi
    fi
  fi
}
