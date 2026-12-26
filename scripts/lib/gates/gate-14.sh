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

# The largest CPU and memory size a VM can grow to. KubeVirt reserves room for
# hotplug at boot: 4 times the sockets (up to 512 vCPUs) and 4 times the memory,
# unless the VM or the cluster sets a limit. Same rules as setupCPUHotplug and
# setupMemoryHotplug in KubeVirt, and parsers/size_limits.py. A running VM's VMI
# already holds the result (checked with a dry run on OCP 4.19), unless a changed VM still waits for its restart.
# Prints: vCPUs, largest vCPUs, memory, largest memory (bytes), and "yes" when
# the result depends on the cluster settings.
_g14_size_limits() {
  jq -rn --argjson vm "$1" --argjson vmi "${2:-null}" --argjson kubevirt "${3:-null}" --arg ocp "${OCP_VERSION:-}" '
    def bytes:
      if . == null then 0 else tostring
        | (capture("^(?<n>[0-9.]+)(?<u>[A-Za-z]*)$") // {n: "0", u: ""})
        | (.n | tonumber) * ({"": 1, k: 1e3, M: 1e6, G: 1e9, T: 1e12, P: 1e15, Ki: 1024, Mi: 1048576,
            Gi: 1073741824, Ti: 1099511627776, Pi: 1125899906842624}[.u] // 0) | floor
      end;
    ($vmi != null and (any($vm.status.conditions[]?; .type == "RestartRequired" and .status == "True") | not)) as $booted
    | (if $booted then $vmi.spec.domain else $vm.spec.template.spec.domain end) as $d
    | ($kubevirt.items[0].spec.configuration // {}) as $config
    | ($config.liveUpdateConfiguration // {}) as $live
    | ($booted | not) as $projected
    # Without a setting, KubeVirt turns hotplug on from 1.6, which is OCP 4.20. When the
    # configuration could not be read, assume that it is on: callers then report UNKNOWN.
    | (([$ocp | scan("[0-9]+") | tonumber] | .[:2]) as $v | $v == [] or $v >= [4, 20] or $kubevirt.items[0] == null) as $default_on
    | ($projected and (if $config.vmRolloutStrategy then $config.vmRolloutStrategy == "LiveUpdate"
         else $default_on end)) as $hotplug
    | ($live.maxHotplugRatio // 4) as $ratio
    # Without any topology, the CPU limit or request becomes the socket count.
    | ([$d.cpu | .sockets, .cores, .threads | . // 0]) as [$s, $c, $t]
    | (if [$s, $c, $t] == [0, 0, 0]
       then $d.resources | .limits.cpu // .requests.cpu // 1 | tostring
         | if endswith("m") then rtrimstr("m") | tonumber / 1000 else tonumber end | ceil
       else $s end) as $set_sockets
    | (if [$s, $c, $t] == [0, 0, 0] then 1 else $c * $t end) as $set_per_socket
    | ([$set_sockets, 1] | max) as $sockets
    | (([$c, 1] | max) * ([$t, 1] | max)) as $per_socket
    # KubeVirt calculates with the values as set. So without sockets there is no
    # hotplug, and without cores or threads the limit of 512 does not apply.
    | (if ($d.cpu.maxSockets // 0) > 0 then $d.cpu.maxSockets
       elif $hotplug | not then $sockets
       elif ($live.maxCpuSockets // 0) > 0 then [$live.maxCpuSockets, $sockets] | max
       elif $set_sockets * $ratio * $set_per_socket > 512 then [(512 / $set_per_socket | floor), $sockets] | max
       else [$set_sockets * $ratio, $sockets] | max end) as $max_sockets
    | ($d.memory.guest // $d.resources.requests.memory // $d.resources.limits.memory | bytes) as $memory
    | (if $d.memory.maxGuest != null then ($d.memory.maxGuest | bytes)
       elif ($hotplug | not) or $d.cpu.realtime != null or $d.cpu.numa.guestMappingPassthrough != null
         or $d.launchSecurity != null then $memory
       elif $live.maxGuest != null then ($live.maxGuest | bytes)
       else $memory * $ratio end) as $max_memory
    | [$sockets * $per_socket, $max_sockets * $per_socket, $memory, ([$max_memory, $memory] | max),
       (if $projected then "yes" else "no" end)]
    | map(tostring) | join(" ")'
}

# KCS-7150614 and KCS-7150086. Sizes above these limits can stop Windows from booting.
_g14_check_size_limits() {
  local vcpus max_vcpus memory max_memory projected vmi=null amd=0 no_config="${CACHED_KUBEVIRT_JSON_ERR:-0}" size
  [ -n "${vmi_exists:-}" ] && vmi="${_vmi_json:-null}"
  read -r vcpus max_vcpus memory max_memory projected \
    < <(_g14_size_limits "$spec" "$vmi" "${CACHED_KUBEVIRT_JSON:-null}" 2>/dev/null)
  if [ -z "${projected:-}" ]; then
    set_gate 14 "" "none"
    unknown "the CPU and memory limits of $v could not be interpreted from its settings (KCS-7150614, KCS-7150086)"
    return
  fi
  [ "$(jq '.items | length' <<<"${CACHED_KUBEVIRT_JSON:-null}" 2>/dev/null)" = "0" ] && no_config=1
  [ "$projected" = "no" ] && no_config=0
  info "  largest size, including hotplug: $max_vcpus vCPUs, $((max_memory / 1073741824)) GiB memory"

  if [ "$max_vcpus" -gt 255 ]; then
    set_gate 14 "7150614" "0x7B"
    if [ "$projected" = "no" ] && [ -n "${_vmi_guest_os:-}" ]; then
      ok "up to $max_vcpus vCPUs, which can stop Windows from booting (KCS-7150614), but Windows already runs with this limit"
    elif _require_evidence "$no_config" "the KubeVirt configuration (needed to calculate the largest vCPU count for KCS-7150614)"; then
      warn_strict "the VM can grow to $max_vcpus vCPUs including CPU hotplug (set now: $vcpus) -- above 255, OpenShift Virtualization adds a virtual IOMMU, and Windows may not find its boot disk (INACCESSIBLE_BOOT_DEVICE, KCS-7150614)"
    fi
  fi

  # The article is about Windows 11 on AMD. Its example is 384 GiB, so 1.5 TiB with
  # hotplug; its root cause is that Windows 11 cannot use PCI addresses above 1 TB.
  [[ "$_os_lc" =~ win(dows)?[[:space:]]*11 ]] || return 0
  if [ "$memory" -eq 0 ] && [ -n "${VM_FILE:-}" ]; then
    # MTV writes the memory of an OpenShift source VM without its number.
    set_gate 14 "7150086" "none"
    unknown_info "the memory size of $v is not in the migration data -- Windows 11 with much memory can fail to boot on AMD (KCS-7150086)"
    return 0
  fi
  if [ "$max_memory" -ge 1099511627776 ]; then
    # 0xc0000001 and 0xc000000f are boot status codes, not bug check codes.
    set_gate 14 "7150086" "none"
    size="$((max_memory / 1073741824)) GiB"
    if [ "$projected" = "no" ] && [ -n "${_vmi_guest_os:-}" ]; then
      ok "up to $size memory, which can stop Windows 11 from booting on AMD (KCS-7150086), but Windows already runs with this limit"
      return
    fi
    _require_evidence "${CACHED_NODES_JSON_ERR:-0}" "worker nodes (needed to know if Windows 11 runs on AMD, KCS-7150086)" || return 0
    if [ -n "${vmi_exists:-}" ]; then
      grep -qxF "${_vmi_node_name:-}=1" <<<"${CACHED_NODE_AMD_FLAG:-}" && amd=1
    else
      amd="${CACHED_CPU_VENDOR_AMD:-0}"
    fi
    if [ "${amd:-0}" != "1" ]; then
      ok "up to $size memory, but not on AMD -- KCS-7150086 does not apply"
    elif _require_evidence "$no_config" "the KubeVirt configuration (needed to calculate the largest memory size for KCS-7150086)"; then
      warn "Windows 11 on AMD can grow to $size memory including memory hotplug (set now: $((memory / 1073741824)) GiB) -- from about 1 TiB, Windows 11 cannot use the addresses of its virtual devices and stops during boot or installation (0xc0000001 or 0xc000000f, KCS-7150086)"
    fi
  fi
}

gate_14_evaluate_vm() {
  # ---- GATE 14: CPU topology (Windows Desktop socket limit), and size limits ----
  if gate_enabled 14; then
    set_gate 14 "" "none"   # too many sockets cost speed, not a crash
    info "-- Gate 14: CPU and memory size --"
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
    # Without the VMI list the settings of a sparse VM are not known.
    [ "$_TOPOLOGY_UNCONFIRMED" -eq 1 ] || _g14_check_size_limits
  fi
}
