#!/usr/bin/env bash
# gate-24.sh -- Gate 24 (per-VM scope).
#
# wave-c-gate24: KCS-7147022 -- the hv-tlbflush Hyper-V enlightenment causes
# Windows guest memory corruption on AMD hosts below a fixed kernel/OCP
# floor, manifesting as stop codes 0x3B (SYSTEM_SERVICE_EXCEPTION), 0xA
# (IRQL_NOT_LESS_OR_EQUAL), 0x19 (BAD_POOL_HEADER), or 0x4E
# (PFN_LIST_CORRUPT). 0x4E is ALSO independently caused by KCS-7132511 (AMD
# microcode, Gate 8) -- the two root causes are unrelated; ruling out one
# does not rule out the other.
#
# Precedence for "has the fix landed", mirroring
# insights-rules/plugins/bsod_cpu_checks.py::check_amd_tlbflush exactly:
#   1. this VM's own scheduled node's kernel version (CACHED_NODE_KERNEL_VERSIONS,
#      keyed by VMI status.nodeName), if its RHEL stream has a published floor
#   2. the cluster's OCP z-stream version, if its minor has a published floor
#   3. UNKNOWN -- an unlisted stream/minor has no published fix at all and
#      must never grade [ OK ] (shared/amd-hv-tlbflush-kernel-thresholds.json's
#      unpublished_floor_streams)
#
# The workaround (disabling tlbflush) carries a TLB-shootdown performance
# penalty and is documented ONLY for a VM actively exhibiting these stop
# codes -- never recommended fleet-wide or preventively here.
#
# tlbflush's three-state spec value (absent/enabled/disabled) comes from
# _F[24] (see the batch field-extraction jq in cnv-win-bsod-audit.sh) --
# deliberately NOT collapsed via a bare "present" test, the same
# three-state fix applied in parsers/hyperv_features.py.
#
# LINT CONTRACT (SC2154): the caller owns `v`, `current_ns`, `_F[]`,
# `_vmi_node_name`, `vmi_exists`, `CACHED_NODE_AMD_FLAG`,
# `CACHED_NODE_KERNEL_VERSIONS`, `OCP_VERSION` (full z-stream string, e.g.
# "4.20.37", set once at script start from `oc get clusterversion`). This
# file is linted standalone, so that loop is invisible to the linter and it
# reports them unassigned. That is the documented interface, not an
# oversight.
# shellcheck disable=SC2154
#
# Sourced by scripts/cnv-win-bsod-audit.sh; not executable on its own.

# wave-c-gate24: kernel-version floor table, mirrors
# shared/amd-hv-tlbflush-kernel-thresholds.json exactly (M6 pattern: this
# hardcoded fallback is used when the shared JSON cannot be read via jq, so a
# missing/malformed shared config degrades gracefully rather than aborting
# Gate 24 for the whole audit).
declare -A _G24_KERNEL_FLOORS=(
  [el9_6]="5.14.0-570.137.1.el9_6"
  [el9_8]="5.14.0-687.39.1.el9_8"
  [el10_2]="6.12.0-211.47.1.el10_2"
)
declare -A _G24_OCP_FLOORS=(
  [4.20]="4.20.37"
  [4.21]="4.21.32"
  [4.22]="4.22.8"
)

# _g24_load_thresholds: overrides the hardcoded tables above from
# $TLBFLUSH_THRESHOLDS_FILE (resolved once at script start, same
# SHARED_CONFIG/CONTAINER_CONFIG pattern as every other shared/*.json this
# project loads) when it is readable via jq, matching the Python side's
# load_json_config()-over-hardcoded-defaults pattern. Safe to call once; a
# missing/malformed file leaves the hardcoded defaults in place.
_g24_load_thresholds() {
  [ -n "${TLBFLUSH_THRESHOLDS_FILE:-}" ] && [ -f "$TLBFLUSH_THRESHOLDS_FILE" ] || return 0
  local _g24_json
  _g24_json=$(jq -c '.kernel_floors // {}' "$TLBFLUSH_THRESHOLDS_FILE" 2>/dev/null) || return 0
  [ "$_g24_json" = "null" ] || [ -z "$_g24_json" ] && return 0
  local _g24_key _g24_val
  while IFS=$'\t' read -r _g24_key _g24_val; do
    [ -n "$_g24_key" ] && _G24_KERNEL_FLOORS["$_g24_key"]="$_g24_val"
  done < <(echo "$_g24_json" | jq -r 'to_entries[] | [.key, .value] | @tsv' 2>/dev/null)
  _g24_json=$(jq -c '.ocp_zstream_floors // {}' "$TLBFLUSH_THRESHOLDS_FILE" 2>/dev/null) || return 0
  while IFS=$'\t' read -r _g24_key _g24_val; do
    [ -n "$_g24_key" ] && _G24_OCP_FLOORS["$_g24_key"]="$_g24_val"
  done < <(echo "$_g24_json" | jq -r 'to_entries[] | [.key, .value] | @tsv' 2>/dev/null)
}
_g24_load_thresholds

# _g24_kernel_stream: "elN_M" detected in a kernel-version string, or empty.
_g24_kernel_stream() {
  local _k="$1"
  [[ "$_k" =~ \.el([0-9]+)_([0-9]+) ]] || { echo ""; return; }
  echo "el${BASH_REMATCH[1]}_${BASH_REMATCH[2]}"
}

# _g24_numeric_prefix: the dot/dash-delimited numeric prefix before the
# ".elN_M" tag, as a normalized "NNNN.NNNN..." string `sort -V` can compare.
# Mirrors parsers/node_kernel_info.py::_numeric_kernel_tuple.
_g24_numeric_prefix() {
  local _k="$1"
  _k="${_k%%.el[0-9]*_[0-9]*}"
  echo "$_k" | tr '-' '.'
}

# _g24_at_or_above: "yes"/"no"/"" (uncomparable) -- compares two normalized
# numeric-prefix version strings with `sort -V`, the same tool this
# project's build/lint commands already depend on (no new binary
# dependency). Mirrors parsers/node_kernel_info.py::kernel_at_or_above_floor.
_g24_at_or_above() {
  local _actual="$1" _floor="$2"
  [ -z "$_actual" ] || [ -z "$_floor" ] && { echo ""; return; }
  local _a _f
  _a=$(_g24_numeric_prefix "$_actual")
  _f=$(_g24_numeric_prefix "$_floor")
  [ -z "$_a" ] || [ -z "$_f" ] && { echo ""; return; }
  if [ "$_a" = "$_f" ]; then
    echo "yes"
  elif [ "$(printf '%s\n%s\n' "$_a" "$_f" | sort -V | tail -1)" = "$_a" ]; then
    echo "yes"
  else
    echo "no"
  fi
}

gate_24_evaluate_vm() {
  # ---- GATE 24: AMD hv-tlbflush memory corruption (0x3B/0xA/0x19/0x4E) -- KCS-7147022 ----
  if gate_enabled 24; then
    set_gate 24 "7147022" "0x3B,0xA,0x19,0x4E"
    info "-- Gate 24: AMD hv-tlbflush memory corruption (KCS-7147022) --"

    if [ -z "${vmi_exists:-}" ]; then
      # Stopped-VM deferred idiom (mirrors Gate 6/_grade_live_migrate): no
      # scheduled node to evaluate, so the hazard is inapplicable at
      # assessment time, not unmeasured.
      ok "VM is not running -- AMD tlbflush exposure deferred, no scheduled node to evaluate"
      GATE_DEFERRED_COUNT[24]=$(( ${GATE_DEFERRED_COUNT[24]:-0} + 1 ))
    else
      _g24_node="${_vmi_node_name:-}"
      _g24_node_known=""
      _g24_is_amd=""
      _g24_kernel=""
      if [ -n "$_g24_node" ]; then
        # CACHED_NODE_KERNEL_VERSIONS carries one "name=value" line for EVERY
        # worker node, AMD or not (populated unconditionally in the node
        # pre-compute loop) -- a matching line means the node itself was
        # seen, even if its kernel-version VALUE is empty. Do not use
        # is_amd-emptiness as a proxy for "node unknown": CACHED_NODE_AMD_FLAG
        # only ever carries POSITIVE AMD matches, so an Intel node is always
        # absent from it by design, which is NOT the same as "we have no data
        # on this node at all" -- conflating the two previously UNKNOWNed
        # every known-Intel-node Windows VM fixture in this suite.
        _g24_kernel_line=$(printf '%s\n' "$CACHED_NODE_KERNEL_VERSIONS" | grep -m1 "^${_g24_node}=")
        if [ -n "$_g24_kernel_line" ]; then
          _g24_node_known="1"
          _g24_kernel="${_g24_kernel_line#*=}"
        fi
        _g24_is_amd=$(printf '%s\n' "$CACHED_NODE_AMD_FLAG" | grep -m1 "^${_g24_node}=" | cut -d= -f2-)
      fi

      if [ -z "$_g24_node" ] || [ -z "$_g24_node_known" ]; then
        unknown "VM is running but its scheduled node ('${_g24_node:-unknown}') has no collected CPU/kernel data -- cannot evaluate KCS-7147022"
      elif [ "${_g24_is_amd:-0}" != "1" ]; then
        ok "node $_g24_node is not AMD -- KCS-7147022 does not apply"
      elif [ "${_F[24]}" = "disabled" ]; then
        ok "tlbflush explicitly disabled on AMD host $_g24_node -- KCS-7147022 workaround already applied (remove once the host kernel/OCP z-stream fix is in place; takes effect only on a full VM stop/start)"
      else
        _g24_stream=$(_g24_kernel_stream "$_g24_kernel")
        _g24_fixed=""
        _g24_evidence=""
        if [ -n "$_g24_stream" ] && [ -n "${_G24_KERNEL_FLOORS[$_g24_stream]+set}" ]; then
          _g24_fixed=$(_g24_at_or_above "$_g24_kernel" "${_G24_KERNEL_FLOORS[$_g24_stream]}")
          _g24_evidence="node $_g24_node kernel $_g24_kernel vs. fix floor ${_G24_KERNEL_FLOORS[$_g24_stream]} ($_g24_stream)"
        elif [ -n "${OCP_VERSION:-}" ]; then
          _g24_ocp_minor=$(echo "$OCP_VERSION" | cut -d. -f1-2)
          if [ -n "${_G24_OCP_FLOORS[$_g24_ocp_minor]+set}" ]; then
            _g24_fixed=$(_g24_at_or_above "$OCP_VERSION" "${_G24_OCP_FLOORS[$_g24_ocp_minor]}")
            _g24_evidence="OCP $OCP_VERSION vs. fix floor ${_G24_OCP_FLOORS[$_g24_ocp_minor]}"
          fi
        fi

        if [ -z "$_g24_fixed" ]; then
          unknown_info "AMD host $_g24_node, tlbflush enabled, but no published KCS-7147022 fix floor is known for this node's kernel or the cluster's OCP stream -- cannot confirm fixed or vulnerable (stop codes 0x3B/0xA/0x19/0x4E if hit; 0x4E is also an independent KCS-7132511 microcode cause)"
        elif [ "$_g24_fixed" = "yes" ]; then
          ok "AMD host $_g24_node is at or above the KCS-7147022 fix floor ($_g24_evidence)"
        else
          warn "AMD host $_g24_node is BELOW the KCS-7147022 fix floor ($_g24_evidence) with tlbflush enabled -- stop codes 0x3B/0xA/0x19/0x4E possible (0x4E is also an independent KCS-7132511 microcode cause, not ruled out by this finding). If this VM is ACTIVELY crashing with one of these stop codes, disable tlbflush only on it (takes effect only on the VM's next full stop/start, not a live migration or in-guest reboot); do NOT disable fleet-wide or preventively due to the TLB-shootdown performance penalty. Otherwise plan the host kernel/OCP z-stream upgrade"
          info "         Fix: oc patch vm $v -n $current_ns --type merge -p '{\"spec\":{\"template\":{\"spec\":{\"domain\":{\"features\":{\"hyperv\":{\"tlbflush\":{\"enabled\":false}}}}}}}}'"
        fi
      fi
    fi
  fi
}
