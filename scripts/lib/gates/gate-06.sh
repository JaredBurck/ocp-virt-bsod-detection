#!/usr/bin/env bash
# gate-06.sh -- Gate 6 (per-VM scope).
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

gate_06_evaluate_vm() {
  # ---- GATE 6: eviction strategy (migration-as-hard-reset, dirty bugcheck) ----
  if gate_enabled 6; then
    set_gate 6
    info "-- Gate 6: eviction strategy (graceful live migrate) --"
    evict="${_F[4]}"
    info "  evictionStrategy: $evict"

    # R-03 (v0.19.0 unified review U-02): declared intent is not migration
    # reality. This gate previously returned [ OK ] for evictionStrategy=
    # LiveMigrate on the strength of the SPEC FIELD ALONE, never consulting
    # the VMI's LiveMigratable status condition -- the field KubeVirt itself
    # uses to answer this exact question.
    #
    # Measured live: 19 of 20 running Windows VMIs across two clusters had
    # evictionStrategy=LiveMigrate AND LiveMigratable=False (reason
    # NoTSCFrequencyNotLiveMigratable, from HyperV Reenlightenment in the
    # stock Red Hat Windows templates plus absent TSC node labels). Every one
    # was cleared here while BSODRisk_EvictionBlocked was concurrently FIRING
    # on nine of them -- the customer-facing gate and the shipped alert
    # returning opposite answers on the same cluster in the same hour.
    #
    # The condition is read from CACHED_VMI_INDEX_DIR, which already holds the
    # full VMI object -- no additional API call.
    _lm_status=""; _lm_reason=""; _vmi_present=0
    if [ -n "${CACHED_VMI_INDEX_DIR:-}" ]; then
      IFS=$'\x1f' read -r _vmi_present _lm_status _lm_reason < <(
        _index_get "$CACHED_VMI_INDEX_DIR" "$v" | jq -r '
          . as $vmi
          | if $vmi == null or (($vmi.status.phase // "Running") | IN("Running", "Unknown") | not) then ["0","",""]
            else ["1",
                  (($vmi.status.conditions // []) | map(select(.type=="LiveMigratable")) | .[0].status // ""),
                  (($vmi.status.conditions // []) | map(select(.type=="LiveMigratable")) | .[0].reason // "")]
            end | join("\u001f")' 2>/dev/null)
      # An absent VMI yields no output at all, so the reader above leaves the
      # fields empty -- normalise to the same "0" the null branch produced.
      [ -z "$_vmi_present" ] && _vmi_present=0
    fi

    case "$evict" in
      LiveMigrate)
        _gate6_livemigrate_verdict "explicit"
        ;;
      LiveMigrateIfPossible)
        # Deliberately NOT warned when non-migratable: this strategy stops the
        # VM gracefully when migration is impossible, which is precisely the
        # remedy BSODRisk_EvictionBlocked's own description recommends. The
        # dirty-shutdown hazard is specific to LiveMigrate.
        if [ "${_vmi_present:-0}" = "1" ] && [ "$_lm_status" = "False" ]; then
          info "  VMI reports LiveMigratable=False${_lm_reason:+ (reason: $_lm_reason)} -- drain will stop this VM gracefully rather than migrate it"
        fi
        ok "LiveMigrateIfPossible (drain migrates if it can, otherwise shuts the VM down)"
        ;;
      None)
        flag "evictionStrategy=None -> node drain will shut down the VM instead of live-migrating it: Windows gets terminationGracePeriodSeconds to shut down, and is stopped by force only if it is still running after that (not a direct BSOD trigger). [GENERAL-KNOWLEDGE] Recommend LiveMigrate or LiveMigrateIfPossible"
        info "         Fix: oc patch vm/$v -n $current_ns --type merge -p '{\"spec\":{\"template\":{\"spec\":{\"evictionStrategy\":\"LiveMigrate\"}}}}'"
        ;;
      *)
        if [ -n "$CACHED_CLUSTER_EVICTION" ]; then
          info "  cluster default: $CACHED_CLUSTER_EVICTION"
          case "$CACHED_CLUSTER_EVICTION" in
            LiveMigrate)
              # R-03: an INHERITED LiveMigrate carries exactly the same
              # blocked-drain problem as an explicit one -- KubeVirt resolves
              # the default onto the VMI either way. Found live: win11-oversocket
              # has evictionStrategy unset, inherits LiveMigrate, and reports
              # LiveMigratable=False; BSODRisk_EvictionBlocked fired on it while
              # this branch still reported OK because the first version of this
              # fix only wired the condition into the explicit branch above.
              _gate6_livemigrate_verdict "inherited from cluster default"
              ;;
            LiveMigrateIfPossible)
              ok "VM inherits cluster default '$CACHED_CLUSTER_EVICTION'" ;;
            None)
              flag "VM unset and cluster default is None -> node drain will shut down the VM instead of live-migrating it. Recommend setting LiveMigrate on the VM or cluster" ;;
            *)
              warn "VM unset and cluster default is '$CACHED_CLUSTER_EVICTION' (unexpected value)" ;;
          esac
        else
          warn "evictionStrategy '$evict' and unable to determine cluster default; confirm cluster default is LiveMigrate"
        fi
        ;;
    esac
  fi
}
