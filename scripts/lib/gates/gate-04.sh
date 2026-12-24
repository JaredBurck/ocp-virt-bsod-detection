#!/usr/bin/env bash
# gate-04.sh -- Gate 4 (per-VM scope).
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

gate_04_evaluate_vm() {
  # ---- GATE 4: CPU model (live-migration 0x101/0x9C across mixed nodes) ----
  if gate_enabled 4; then
    set_gate 4 "" "0x101,0x9C"
    info "-- Gate 4: CPU model (live-migration stability) --"
    cpumodel="${_F[2]}"
    info "  cpu.model: $cpumodel"
    # Issue H (assumption-vs-evidence audit): an EXPLICIT `cpu.model:
    # host-model` carries the EXACT SAME live-migration risk as leaving
    # cpu.model unset -- both resolve to a concrete, node-specific model at
    # boot time, not a portable pinned baseline. The `unset*` pattern below
    # only ever matched the jq extraction's own default string
    # ("unset(host-model)", substituted when the field is ABSENT), so a VM
    # whose spec wrote the literal string "host-model" fell through to the
    # `*)` catch-all and was reported as an "explicit CPU model" -- the same
    # class of false reassurance as pre-fix Gates 6/8/10.
    #
    # Live-confirmed on cluster-f5rfz: the shipped `good`/`win2k22-good`
    # fixture VM (and every scenario cloned from it -- the majority of this
    # harness) sets `cpu.model: "host-model"` explicitly, and
    # `virsh dumpxml` on the running VM showed `<cpu mode='custom'>` with a
    # concrete `<model fallback='forbid'>EPYC-Milan</model>` -- resolved at
    # boot, on a cluster independently confirmed (Issue D1) to mix
    # EPYC-Rome and EPYC-Milan nodes. `fallback='forbid'` means libvirt will
    # refuse to start/migrate this exact CPU configuration on a target that
    # cannot supply it, which is precisely the 0x101/0x9C risk this gate
    # exists to catch -- and it was clearing every VM that hit this path.
    #
    # insights-rules/plugins/bsod_cpu_checks.py::check_cpu_model_live_migration
    # already excludes "host-model" from its "explicit model" PASS branch
    # (`cpu_model not in ("host-passthrough", "host-model", "")`) -- Python
    # was always correct here; this brings bash into agreement with it.
    case "$cpumodel" in
      *host-passthrough*) warn "host-passthrough blocks live migration across dissimilar CPUs" ;;
      unset*|host-model) warn "cpu.model is unset or explicitly 'host-model' -- KubeVirt/libvirt resolves this to a concrete, node-specific model at boot (confirmed live via domain XML: fallback='forbid'), not a portable pinned baseline. Pin an explicit CPU model shared across all potential migration targets for mixed-node clusters" ;;
      *) ok "explicit CPU model '$cpumodel'" ;;
    esac
  fi
}
