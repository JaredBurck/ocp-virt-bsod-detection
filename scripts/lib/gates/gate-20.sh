#!/usr/bin/env bash
# gate-20.sh -- Gate 20 (per-VM and cluster scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

# _gate20_suggest_cmd <ns> <name> <os_label> <template_prefix>
# Prints the command that adds the OS annotation, for the cluster check and for a single VM.
_gate20_suggest_cmd() {
  local _sa_ns="$1" _sa_name="$2" _sa_os_label="$3" _sa_tmpl_prefix="$4"
  local _sa_value="" _sa_source=""
  if echo "$_sa_os_label" | grep -qiE '^(windows|win.*)$'; then
    _sa_value="$_sa_os_label"; _sa_source="from existing vm.kubevirt.io/os label"
  elif echo "$_sa_tmpl_prefix" | grep -qiE '^(windows|win.*)$'; then
    _sa_value="$_sa_tmpl_prefix"; _sa_source="from vm.kubevirt.io/template label prefix"
  else
    _sa_value="windows"; _sa_source="GENERIC FALLBACK -- VERIFY the exact edition/version against the guest before applying"
  fi
  note "    oc patch vm $_sa_name -n $_sa_ns --type=merge -p '{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"vm.kubevirt.io/os\":\"$_sa_value\"}}}}}'   # $_sa_source"
}

gate_20_evaluate_vm() {
  # ---- GATE 20 for one VM: do the alerts see it? ----
  # "Not watched" is not "at risk", so the weight is low (domain coverage).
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

# Runs once for the cluster.
gate_20_evaluate_cluster() {
  # ---- GATE 20 for the cluster: alert coverage ----
  # BSODRisk_MemoryPressure and BSODRisk_EvictionBlocked find Windows VMs by the `os` label of
  # kubevirt_vmi_info, which comes from the annotation vm.kubevirt.io/os in the VM's template, or by the
  # guest agent. For a VM with neither, they never fire, and nobody notices.
  if gate_enabled 20; then
    set_gate 20 "" ""
    info "-- Gate 20: Prometheus alert coverage (annotation-dependent alerts) --"

    # The same VMs as in Gate 12.
    _ac_all_json="$CACHED_SCOPE_VM_JSON"
    _ac_fetch_failed="$CACHED_SCOPE_VM_JSON_ERR"

    if [ "$_ac_fetch_failed" -eq 1 ] || [ -z "$_ac_all_json" ]; then
      unknown "could not list VirtualMachines to assess alert coverage -- cannot determine whether BSODRisk_MemoryPressure / BSODRisk_EvictionBlocked can see this fleet"
    else
      # Prometheus compares the whole value, so "server2022" does not match os=~"windows|win.*".
      _ac_total=$(echo "$_ac_all_json" | jq "[.items[] | $_WIN_VM_JQ_SELECT] | length" 2>/dev/null)
      _AC_BLIND_JQ=".items[] | $_WIN_VM_JQ_SELECT
        | select(((.spec.template.metadata.annotations[\"vm.kubevirt.io/os\"] // \"\")
                  | test(\"^(windows|win.*)\$\")) | not)"
      # The alerts also select a VM whose guest agent reports Windows. Drop those
      # VMs from the list. If the VMIs cannot be read, the VMs stay on it.
      if [ -n "$(echo "$_ac_all_json" | jq -r "[$_AC_BLIND_JQ][0].metadata.name // empty" 2>/dev/null)" ]; then
        _ac_vmis=""
        if [ "$ALL_NAMESPACES" -eq 1 ]; then
          _oc_fetch _ac_vmis "VMIs across all namespaces" -- get vmi -A
        else
          for _scope_ns in "${NAMESPACES[@]}"; do
            _scope_doc=""
            _oc_fetch _scope_doc "VMIs in namespace $_scope_ns (cluster-scope)" -- get vmi -n "$_scope_ns"
            _ac_vmis="$_ac_vmis$_scope_doc"$'\n'
          done
        fi
        _ac_all_json=$(jq --slurpfile vmis <(printf '%s' "$_ac_vmis" | jq -c '.items[]?
            | select((.status.phase // "Running") | IN("Running", "Unknown"))
            | select(.status.guestOSInfo.id == "mswindows") | .metadata | .namespace + "/" + .name' 2>/dev/null) '
          (reduce $vmis[] as $k ({}; .[$k] = true)) as $seen
          | .items |= map(select($seen[.metadata.namespace + "/" + .metadata.name] | not))' <<<"$_ac_all_json")
      fi
      _ac_blind_list=$(echo "$_ac_all_json" | jq -r "$_AC_BLIND_JQ
        | .metadata.namespace + \"/\" + .metadata.name" 2>/dev/null)
      _ac_blind=0
      [ -n "$_ac_blind_list" ] && _ac_blind=$(printf '%s\n' "$_ac_blind_list" | grep -c .)

      if [ "${_ac_total:-0}" -eq 0 ]; then
        ok "no Windows VMs in scope -- alert coverage not applicable"
      elif [ "$_ac_blind" -gt 0 ]; then
        warn "${_ac_blind}/${_ac_total} Windows VM(s) are INVISIBLE to annotation-dependent alerts: no vm.kubevirt.io/os annotation matching 'windows|win.*' on spec.template.metadata, and no guest agent reports Windows, so BSODRisk_MemoryPressure + BSODRisk_EvictionBlocked cannot fire for them. Fix: annotate spec.template.metadata.annotations['vm.kubevirt.io/os']"
        _ac_shown=0
        while IFS= read -r _ac_vm; do
          [ -z "$_ac_vm" ] && continue
          if [ "$_ac_shown" -ge 10 ]; then
            info "    ... and $((_ac_blind - 10)) more"
            break
          fi
          info "    uncovered: $_ac_vm"
          _ac_shown=$((_ac_shown+1))
        done <<< "$_ac_blind_list"

        # Prints the command and never runs it. The value comes from the VM's OS label or from the name of its
        # template, for example "windows2k22-server-medium". Otherwise it is "windows", marked as a guess.
        if [ "$SUGGEST_ANNOTATE" -eq 1 ]; then
          note "  -- Gate 20: --suggest-annotate (dry-run; commands are NOT executed) --"
          # Joined with "|", because `read` drops empty fields between tabs. A label cannot contain "|".
          echo "$_ac_all_json" | jq -r "
            $_AC_BLIND_JQ
            | [
                .metadata.namespace,
                .metadata.name,
                (.metadata.labels[\"vm.kubevirt.io/os\"] // \"\"),
                ((.spec.template.metadata.labels[\"vm.kubevirt.io/template\"]
                   // .metadata.labels[\"vm.kubevirt.io/template\"] // \"\") | split(\"-\")[0])
              ] | join(\"|\")" 2>/dev/null | while IFS='|' read -r _sa_ns _sa_name _sa_os_label _sa_tmpl_prefix; do
            [ -z "$_sa_name" ] && continue
            # oc patch and not oc annotate: annotate changes the VM, but the alerts need the annotation in
            # spec.template.metadata.
            _gate20_suggest_cmd "$_sa_ns" "$_sa_name" "$_sa_os_label" "$_sa_tmpl_prefix"
          done
        fi
      else
        ok "the alerts can select all ${_ac_total} Windows VM(s), by annotation or guest agent"
      fi
    fi

    # BSODRisk_AMDNodeRequiresMicrocodeVerification and BSODRisk_HeterogeneousCPUMigration need the node
    # labels in kube_node_labels. OCP exports them by default from 4.14 on.
    if ! [[ "$OCP_VER" =~ ^[0-9]+\.[0-9]+$ ]]; then
      unknown "OCP version could not be determined -- cannot tell whether kube-state-metrics exports node labels; if it does not, BSODRisk_AMDNodeRequiresMicrocodeVerification and BSODRisk_HeterogeneousCPUMigration never fire. Verify with: kube_node_labels{label_cpu_vendor_node_kubevirt_io_amd=\"true\"}"
    elif ! version_gte "$OCP_VER" 4.14; then
      warn "OCP ${OCP_VER} predates the kube-state-metrics nodes=[*] label default (4.14+) -- kube_node_labels likely carries no label_cpu_vendor_node_kubevirt_io_* series, so BSODRisk_AMDNodeRequiresMicrocodeVerification and BSODRisk_HeterogeneousCPUMigration silently never fire. Upgrade to OCP 4.14 or later"
    else
      ok "OCP ${OCP_VER} exports node labels by default (kube-state-metrics nodes=[*]) -- node-label-dependent alerts can evaluate"
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 20: [SKIP] ($(gate_skip_reason 20)) --"
  fi
}
