#!/usr/bin/env bash
# gate-18.sh -- Gate 18: instance types. Runs once for the cluster, not for each VM.
#
# Sourced by scripts/cnv-win-bsod-audit.sh, which sets the variables that this file reads.
# shellcheck disable=SC2154

gate_18_evaluate_cluster() {
  # --- Gate 18: InstanceType compliance audit ---
  if gate_enabled 18; then
    set_gate 18 "7150614" "0x7B"
    info "-- Gate 18: InstanceType vCPU limit --"
    if [ "$INSTANCETYPE_GA" != "true" ]; then
      info "  [SKIP] InstanceType API not GA for stream $STREAM (OCP < 4.14)"
    elif [ -n "$CACHED_CLUSTER_INSTANCETYPES_JSON" ] && [ "$CACHED_CLUSTER_INSTANCETYPES_JSON" != '{"items":[]}' ]; then
      it_count=$(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq '.items | length')
      # The same calculation as Gate 14, as if each vCPU is a socket. With CPU hotplug
      # the result is the same for other topologies. Gate 14 checks the real one of each VM.
      _g18_over=() _g18_projected=no
      while IFS=$'\x1f' read -r _g18_cpu _g18_names; do
        [ -n "$_g18_cpu" ] || continue
        read -r _ _g18_max _ _ _g18_kind < <(_g14_size_limits \
          "{\"spec\":{\"template\":{\"spec\":{\"domain\":{\"cpu\":$_g18_cpu}}}}}" null "${CACHED_KUBEVIRT_JSON:-null}" 2>/dev/null)
        [ "${_g18_max:-0}" -gt 255 ] || continue
        [ "$_g18_kind" = "yes" ] && _g18_projected=yes
        # shellcheck disable=SC2206  # Kubernetes names have no spaces or wildcards
        _g18_over+=($_g18_names)
      done < <(echo "$CACHED_CLUSTER_INSTANCETYPES_JSON" | jq -r '[.items[] | {name: .metadata.name,
          cpu: ({sockets: (.spec.cpu.guest // 1), cores: 1, threads: 1, maxSockets: .spec.cpu.maxSockets} | tojson)}]
        | group_by(.cpu)[] | "\(.[0].cpu)\u001f\(map(.name) | join(" "))"')
      if [ "${#_g18_over[@]}" -eq 0 ]; then
        ok "${it_count} instancetype(s) checked -- none can give a VM more than 255 vCPUs"
      elif [ "$_g18_projected" = "no" ] || _require_evidence "${CACHED_KUBEVIRT_JSON_ERR:-0}" \
          "the KubeVirt configuration (needed to calculate the largest vCPU count of instancetypes for KCS-7150614)"; then
        warn "${#_g18_over[@]}/${it_count} instancetype(s) can give a VM more than 255 vCPUs including CPU hotplug: ${_g18_over[*]} -- Windows may not find its boot disk (INACCESSIBLE_BOOT_DEVICE, KCS-7150614)"
      fi
    else
      if _require_evidence "${CACHED_CLUSTER_INSTANCETYPES_JSON_ERR:-0}" "cluster instancetypes"; then
        ok "no cluster instancetypes found"
      fi
    fi
  elif [ "$VERBOSE" -eq 1 ]; then
    info "-- Gate 18: [SKIP] ($(gate_skip_reason 18)) --"
  fi
}
