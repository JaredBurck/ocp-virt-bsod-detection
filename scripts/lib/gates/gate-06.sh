#!/usr/bin/env bash
# gate-06.sh -- Gate 6 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

gate_06_evaluate_vm() {
  # ---- GATE 6: eviction strategy (migration-as-hard-reset, dirty bugcheck) ----
  if gate_enabled 6; then
    set_gate 6
    info "-- Gate 6: eviction strategy (graceful live migrate) --"
    evict="${_F[4]}"
    info "  evictionStrategy: $evict"

    # The setting alone does not mean that the VM can migrate; the VMI says so (_lm_status, _lm_reason).
    case "$evict" in
      LiveMigrate)
        _gate6_livemigrate_verdict "explicit"
        ;;
      LiveMigrateIfPossible)
        # No warning if the VM cannot migrate: this setting then stops it cleanly.
        if [ -n "$vmi_exists" ] && [ "$_lm_status" = "False" ]; then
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
              # KubeVirt copies the cluster's default into the VMI, so the same check applies.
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
