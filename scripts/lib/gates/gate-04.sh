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
# PURE MOVE (v0.29.0; the node label check came later): the body keeps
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

# Which nodes can take a VM, from KubeVirt's node labels. Same rules as cpu_migration in
# insights-rules/parsers/cpu_migration.py; tests/fixtures/cpu-migration-vectors.json
# checks both. The result only depends on these arguments, so it is kept per process.
# _cpu_migration <model> <node or ""> <migrated from or ""> <nodeSelector JSON>
# reads CACHED_NODES_JSON, sets _CM_STATUS and _CM_TEXT.
declare -gA _CM_CACHE=()
_cpu_migration() {
  local key="$1|$2|$3|$4"
  [ -n "${_CM_CACHE[$key]:-}" ] || _CM_CACHE[$key]=$(jq -r --arg model "$1" --arg node "$2" --arg from "$3" \
    --argjson sel "$4" '
    def names($kind): [keys[] | select(startswith($kind + ".node.kubevirt.io/")) | sub("^[^/]*/"; "")];
    def out($s; $t): [$s, $t] | join("\u001f");
    [.items[] | .metadata | .name as $n | (.labels // {}) | {name: $n, labels: ., host: (names("host-model-cpu") | first // ""),
       needs: names("host-model-required-features"), features: names("cpu-feature"),
       takes: names("cpu-model-migration"), models: names("cpu-model")}
     | select(.host != "" or .models != [])] | sort_by(.name) as $all
    | [$all[] | select(.labels as $l | $sel | to_entries | all($l[.key] == .value))] as $allowed
    | [$allowed[].name] as $names
    | if $allowed == [] or ($node != "" and ($names | index($node)) == null) then out("unknown"; "")
      elif ($all | length) == 1 then out("single"; "")
      elif $model != "host-model" then
        [$allowed[] | select(.models | index($model)) | .name] as $able
        | if any($allowed[]; .models == []) or ($node != "" and ($able | index($node)) == null) then out("unknown"; "")
          elif ($able | length) > 1 then out("ok"; "")
          elif $able == [] then out("none"; "")
          else out("stuck"; "no other node can take a VM from \($able[0]) (CPU \($model))") end
      elif any($allowed[]; .host == "" or .needs == [] or .takes == []) then out("unknown"; "")
      # A migrated VM keeps the CPU of the first node it ran on. All we know is that the
      # node it came from could run it.
      elif $from != "" then
        (if $from != $node and ($names | index($from)) != null then out("ok"; "") else out("unknown"; "") end)
      else
        # VMs can always move between equal nodes. Comparing each kind of node once
        # keeps a large cluster fast.
        ($allowed | group_by([.host, .needs, .features, .takes])) as $kinds
        | [$kinds[] | select(length == 1) | .[0] | select($node == "" or .name == $node) | . as $s
           | [$kinds[][0] | select(.name != $s.name)] as $others
           | select(any($others[]; (.takes | index($s.host)) != null and ($s.needs - .features) == []) | not)
           | {name, host, gap: ([$others[] | {name, missing: ($s.needs - .features)}] | sort_by([(.missing | length), .name]) | first)}]
        | sort_by(.name)
        | if . == [] then out("ok"; "") else length as $n | .[0]
          | out("stuck"; "no other node can take a VM from \(.name) (CPU \(.host))"
              + (if (.gap.missing // []) == [] then "" else ": \(.gap.name) lacks \(.gap.missing[:5] | join(", "))"
                   + (if (.gap.missing | length) > 5 then " and \((.gap.missing | length) - 5) more" else "" end) end)
              + (if $n > 1 then "; the same is true for \($n - 1) other node(s)" else "" end)) end
      end' <<<"${CACHED_NODES_JSON:-null}" 2>/dev/null)
  IFS=$'\x1f' read -r _CM_STATUS _CM_TEXT <<<"${_CM_CACHE[$key]:-unknown}"
}

# _cpu_migration_vm <config|running>: the same for the current VM ($spec, $_vmi_json).
# config: from every node it can start on. running: from the node where it runs now.
_cpu_migration_vm() {
  local node from selector
  IFS=$'\x1f' read -r _CM_MODEL node from selector < <(
    jq -r --arg mode "$1" --arg own "${_F[2]}" --argjson kv "$(jq -c '.items[0].spec.configuration.cpuModel // null' <<<"${CACHED_KUBEVIRT_JSON:-null}" 2>/dev/null || echo null)" \
      --argjson vmi "${_vmi_json:-null}" '
      (if ($vmi.status.phase // "Running") | IN("Running", "Unknown") then $vmi else null end) as $vmi
      | ($own | select(startswith("unset") | not) // null) as $own
      | $vmi.spec.domain.cpu.model as $booted
      | ($vmi.status.migrationState // {}) as $m
      | [([if $mode == "running" then $booted, $own else $own, $booted end, $kv, "host-model"]
          | map(select(. != null and . != "")) | first),
         (if $mode == "running" then $vmi.status.nodeName // "" else "" end),
         (if $mode == "running" and $m.completed == true and $m.failed != true then $m.sourceNode // "?" else "" end),
         ((if $mode == "running" then $vmi.spec.nodeSelector else .spec.template.spec.nodeSelector end) // {} | tojson)]
      | join("\u001f")' <<<"$spec" 2>/dev/null)
  if [ -z "$selector" ]; then _CM_MODEL="${_F[2]/#unset*/host-model}" _CM_STATUS=unknown _CM_TEXT=""; return; fi
  _cpu_migration "$_CM_MODEL" "$node" "$from" "$selector"
}

gate_04_evaluate_vm() {
  # ---- GATE 4: CPU model (live-migration 0x101/0x9C across mixed nodes) ----
  if gate_enabled 4; then
    set_gate 4 "" "0x101,0x9C"
    info "-- Gate 4: CPU model (live-migration stability) --"
    cpumodel="${_F[2]}"
    info "  cpu.model: $cpumodel"
    # An explicit host-model is the same as no model: both become the CPU of the node
    # where the VM starts, which libvirt then requires (fallback='forbid').
    _cpu_migration_vm config
    case "$_CM_MODEL" in
      *host-passthrough*) warn "host-passthrough blocks live migration across dissimilar CPUs" ;;
      host-model)
        case "$_CM_STATUS" in
          ok) ok "cpu.model is unset or 'host-model', and every node has another node that can take the VM" ;;
          single) ok "cpu.model is unset or 'host-model', and only one node runs VMs, so nodes cannot differ" ;;
          stuck) warn "VMs with host-model cannot live-migrate from every node: $_CM_TEXT. Pin a CPU model that all your nodes support" ;;
          *) warn "cpu.model is unset or explicitly 'host-model' -- KubeVirt/libvirt resolves this to a concrete, node-specific model at boot (confirmed live via domain XML: fallback='forbid'), not a portable pinned baseline. The node labels do not show whether another node can take the VM. Pin an explicit CPU model shared across all potential migration targets for mixed-node clusters" ;;
        esac ;;
      *)
        case "$_CM_STATUS" in
          stuck) warn "only one node supports CPU model '$_CM_MODEL': $_CM_TEXT. Pin a CPU model that all your nodes support" ;;
          none) warn "no node supports CPU model '$_CM_MODEL' -- the VM cannot start on this cluster. Pin a CPU model that all your nodes support" ;;
          *) ok "explicit CPU model '$_CM_MODEL'" ;;
        esac ;;
    esac
  fi
}
