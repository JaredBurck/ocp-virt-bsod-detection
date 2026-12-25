#!/usr/bin/env bash
# gate-07.sh -- Gate 7 (per-VM scope).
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

gate_07_evaluate_vm() {
  # ---- GATE 7: WSL / nested virt (HYPERVISOR_ERROR 0x20001 ex-VMware) ----
  if gate_enabled 7; then
    set_gate 7 "7132519" "0x20001"
    info "-- Gate 7: nested-virt / WSL marker (0x20001 after VMware migration) --"
    if [ "$GATE7_ADVISORY_SHOWN" -eq 0 ]; then
      info "  ADVISORY: cluster-side annotation checks are unreliable. The guest-side"
      info "  PowerShell collector (collect-windows-guest-info.ps1) is the authoritative"
      info "  source for WSL/VBS/Hyper-V feature detection."
      GATE7_ADVISORY_SHOWN=1
    fi
    nested="${_F[5]}"
    migsrc="${_F[19]}"
    # R-11 (v0.19.0 unified review U-10): three branches, matching
    # bsod_enlightenment_checks.py::check_wsl_nested_virt and KCS-7132519.
    #
    # This gate previously tested ONE boolean (the nested/WSL hint) and had no
    # migration-source dimension at all, so it could not express the compound
    # condition the KCS is actually about. Bash and Python therefore disagreed
    # in BOTH directions and no mode reconciled them: default under-reported
    # the compound case (WARN where Python said FAIL), while --strict
    # over-reported the standalone case (FAIL where Python said WARN),
    # because warn_strict promotes unconditionally.
    if [ "${nested:-0}" -gt 0 ] && [ "${migsrc:-0}" -gt 0 ]; then
      # Compound: migrated from VMware/oVirt AND WSL/Hyper-V present. This is
      # the KCS-7132519 scenario -- hard finding regardless of --strict.
      # KCS-7132519's own Resolution points at removing a leftover VMware
      # VMMemCtl driver, NOT at enabling nested virt on the host -- KCS 4234591
      # marks Nesting (vmx/svm) unsupported (Technology Preview only,
      # KCS-6692341) for every currently-shipping Windows guest.
      flag "migrated guest (${migsrc} migration annotation(s)) WITH WSL/nested-virt indicators -- high 0x20001 HYPERVISOR_ERROR risk (KCS-7132519). Check for a leftover VMware VMMemCtl driver (KCS-7132519) and, on Sapphire Rapids hardware, a post-January-2025 Windows update or lower CPU model (KCS-7129650); nested virt on the host is NOT a supported fix (KCS 4234591)"
    elif [ "${nested:-0}" -gt 0 ]; then
      # Standalone nested/WSL, no migration evidence: real but lower risk.
      warn_strict "annotation hints at WSL/nested-virt (no migration-source annotation) -- 0x20001 risk (KCS-7132519); check for leftover VMware drivers or SPR nested-virt causes, confirm with the guest-side PS collector. Nested virt on the host is NOT a supported fix (KCS 4234591)"
    else
      info "  no WSL/nested-virt annotation detected -- confirm inside the guest via PS collector"
    fi
  fi
}
