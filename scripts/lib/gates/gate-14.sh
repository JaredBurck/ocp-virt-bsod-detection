#!/usr/bin/env bash
# gate-14.sh -- Gate 14 (per-VM scope).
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

gate_14_evaluate_vm() {
  # ---- GATE 14: CPU topology / socket count (Windows Desktop licensing) ----
  if gate_enabled 14; then
    set_gate 14
    info "-- Gate 14: CPU topology (Windows socket licensing limit) --"
    sockets="${_F[9]}"
    cores="${_F[10]}"
    threads="${_F[11]}"
    vcpu_cores="${_F[12]}"
    info "  topology: sockets=$sockets, cores=$cores, threads=$threads (total vCPUs=$vcpu_cores)"
    # L-15: the 2-socket cap is a Windows *Desktop* (10/11) licensing limit.
    # Server SKUs are licensed per-core and support up to 64 sockets, so
    # warning on a 4-socket Server 2022 VM was pure noise -- and this gate is
    # customer-facing. Fall back to warning when the edition is unknown
    # (over-report rather than miss a real Desktop violation).
    # Match on lowercased hint. Server tokens are checked FIRST because
    # "windows2k22" contains neither "win2k" nor "win10/11" -- the substring
    # between "win" and the version digits ("dows") breaks naive globs.
    _os_lc=$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')
    case "$_os_lc" in
      *2k[0-9]*|*server*|*2008*|*2012*|*2016*|*2019*|*2022*|*2025*)
        _is_desktop_edition=0 ;;
      *win10*|*win11*|*win7*|*win8*|*winxp*|*windows10*|*windows11*|*windows7*|*windows8*|*windowsxp*|*"windows 10"*|*"windows 11"*|*"windows 7"*|*"windows 8"*|*"windows xp"*)
        # Master remediation plan (Phase 3): Windows 7/8/8.1/XP are also
        # Desktop-licensed editions subject to the same 2-socket cap as
        # 10/11 -- this branch previously only recognized win10/win11,
        # so a legacy-client VM with >2 sockets fell through to the
        # "unknown edition" WARN below instead of the correct one.
        _is_desktop_edition=1 ;;
      *) _is_desktop_edition=2 ;;   # unknown edition
    esac
    if [ "${sockets:-1}" -gt 2 ] && [ "$_is_desktop_edition" -eq 1 ]; then
      warn "sockets=$sockets exceeds the Windows Desktop limit (max 2). Windows 10/11 will only use 2 sockets -- use cores instead of sockets for full vCPU utilization."
    elif [ "${sockets:-1}" -gt 2 ] && [ "$_is_desktop_edition" -eq 2 ]; then
      warn "sockets=$sockets and the Windows edition could not be determined from '$os'. If this is a Desktop edition (10/11) only 2 sockets will be used; Server editions are unaffected."
    elif [ "${sockets:-1}" -gt 2 ]; then
      ok "socket count ($sockets) -- Server edition, licensed per-core (no 2-socket cap)"
    elif [ "$_TOPOLOGY_UNCONFIRMED" -eq 1 ]; then
      # H3 follow-up (v0.16.0 #1): sockets<=2 here came from a sparse spec
      # default, not a confirmed source -- see the _TOPOLOGY_UNCONFIRMED
      # comment above. Do not report a resolved socket count as passing.
      _require_evidence "${CACHED_VMI_LIST_JSON_ERR:-0}" "VMI status for $v (needed to confirm CPU topology for the socket-licensing check)"
    else
      ok "socket count ($sockets) within Windows licensing limits"
    fi
  fi
}
