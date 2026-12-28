#!/usr/bin/env bash
# gate-07.sh -- Gate 7 (per-VM scope).
#
# Sourced by scripts/cnv-win-bsod-audit.sh, inside its VM loop. It shares all variables with that loop,
# such as v, current_ns, os, _F[] and CACHED_*. Do not add `local` without a check: later gates can read
# what this one sets.
# shellcheck disable=SC2154

# KCS-7129650: Windows with nested virtualization can fail to boot on Sapphire Rapids. Same rule as
# check_sapphire_rapids_nested_virt in insights-rules/plugins/bsod_cpu_checks.py;
# tests/fixtures/sapphire-rapids-vectors.json checks both.
# _g7_sapphire <CPU model> <annotation count> <guest folder or ""> reads CACHED_NODES_JSON and
# SPR_FIXED_BUILDS, and sets:
#   _G7_STATUS    none (no such node, or another CPU model), FIXED (Windows has the update), FAIL, WARN, UNKNOWN or PASS
#   _G7_BUILD     Windows build and update revision, such as 20348.3091
#   _G7_EVIDENCE  what shows nested virtualization
#   _G7_FEATURES  enabled Windows features that use it
_g7_sapphire() {
  local dir="$3" bcd="" vbs="null" features="null"
  _G7_BUILD=""
  if [ -n "$dir" ]; then
    # PowerShell writes a byte order mark.
    [ -f "$dir/BcdHypervisorLaunchType.txt" ] && bcd=$(sed '1s/^\xef\xbb\xbf//' "$dir/BcdHypervisorLaunchType.txt" | tr -d '[:space:]')
    [ -f "$dir/WindowsBuild.txt" ] && _G7_BUILD=$(sed '1s/^\xef\xbb\xbf//' "$dir/WindowsBuild.txt" | tr -d '[:space:]')
    [ -f "$dir/DeviceGuardStatus.json" ] && vbs=$(sed '1s/^\xef\xbb\xbf//' "$dir/DeviceGuardStatus.json" |
      jq -c '.VirtualizationBasedSecurityStatus | numbers' 2>/dev/null)
    [ -f "$dir/GuestFeatures.json" ] && features=$(sed '1s/^\xef\xbb\xbf//' "$dir/GuestFeatures.json" |
      jq -c 'if type == "array" then . else [.] end | map(strings)' 2>/dev/null)
  fi
  IFS=$'\x1f' read -r _G7_STATUS _G7_EVIDENCE _G7_FEATURES < <(jq -r --arg model "$1" --argjson hints "${2:-0}" \
    --arg bcd "${bcd,,}" --argjson vbs "${vbs:-null}" --argjson features "${features:-null}" \
    --arg build "$_G7_BUILD" --argjson fixed "${SPR_FIXED_BUILDS:-null}" '
    any(.items[]?.metadata.labels // {} | keys[]; test("^host-model-cpu\\.node\\.kubevirt\\.io/sapphire-?rapids"; "i")) as $node
    | ($model | test("^(host-model|host-passthrough|sapphire-?rapids.*)$"; "i")) as $cpu
    | [($features // [])[] | select(test("subsystem-linux|virtualmachineplatform|hyper-v"; "i")
        and (test("-drivers-package$"; "i") | not))] as $on
    | [if $hints > 0 then "annotation" else empty end,
       if $bcd == "on" or $bcd == "auto" then "hypervisorlaunchtype=\($bcd)" else empty end,
       if ($vbs // 0) >= 1 then "VBS status=\($vbs)" else empty end] as $evidence
    | (if $fixed != null and ($build | test("^[0-9]+\\.[0-9]+$")) then
         ($build | split(".")) as [$number, $revision]
         | if $fixed[$number] then ($revision | tonumber) >= $fixed[$number]
           else ($number | tonumber) > ($fixed | keys | map(tonumber) | max) end
       else false end) as $has_fix
    | [if ($node and $cpu) | not then "none"
       elif $has_fix then "FIXED"
       elif $evidence != [] then "FAIL"
       elif $bcd == "off" or ($vbs == 0 and $features != null and $on == []) then "PASS"
       elif $on != [] then "WARN"
       else "UNKNOWN" end, ($evidence | join(", ")), ($on | join(", "))] | join("\u001f")' \
    <<<"${CACHED_NODES_JSON:-null}" 2>/dev/null)
}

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
    guest_root="${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}" _g7_dir=""
    for candidate in "$guest_root/pre-flight/vms/$current_ns/$v/guest" "$guest_root/vms/$current_ns/$v/guest" \
        "$guest_root/$current_ns/$v/guest"; do
      [ -d "$candidate" ] && { _g7_dir="$candidate"; break; }
    done
    _cpu_migration_vm config   # sets _CM_MODEL, with the default of the cluster
    _g7_sapphire "$_CM_MODEL" "$nested" "$_g7_dir"
    # Windows features are as good a sign as the annotation.
    [ -n "$_G7_FEATURES" ] && nested=$((nested + 1))
    # Same three results as check_wsl_nested_virt in bsod_enlightenment_checks.py.
    if [ "${nested:-0}" -gt 0 ] && [ "${migsrc:-0}" -gt 0 ]; then
      # KCS-7132519: migrated and WSL or Hyper-V in use, so FAIL also without --strict. The fix is to remove
      # VMware's VMMemCtl driver, not to enable nested virtualization, which is not supported for Windows
      # guests (KCS 4234591, KCS-6692341).
      flag "migrated guest (${migsrc} migration annotation(s)) WITH WSL/nested-virt indicators -- high 0x20001 HYPERVISOR_ERROR risk (KCS-7132519). Check for a leftover VMware VMMemCtl driver (KCS-7132519) and, on Sapphire Rapids hardware, a post-January-2025 Windows update or lower CPU model (KCS-7129650); nested virt on the host is NOT a supported fix (KCS 4234591)"
    elif [ "$_G7_STATUS" = "FAIL" ]; then
      set_gate 7 "7129650" ""
      flag "Windows uses nested virtualization ($_G7_EVIDENCE) with CPU model $_CM_MODEL, and the cluster has Sapphire Rapids nodes -- it may fail to boot there (KCS-7129650). Install a Windows update released after January 2025 (KB5049983 on Server 2022) or set a lower CPU model${_G7_BUILD:+. The guest files show build $_G7_BUILD}. Nested virt on the host is NOT a supported fix (KCS 4234591)"
    elif [ "${nested:-0}" -gt 0 ]; then
      # Standalone nested/WSL, no migration evidence: real but lower risk.
      warn_strict "signs of WSL/nested-virt: ${_G7_FEATURES:-annotation} (no migration-source annotation) -- 0x20001 risk (KCS-7132519); check for leftover VMware drivers or SPR nested-virt causes, confirm with the guest-side PS collector. Nested virt on the host is NOT a supported fix (KCS 4234591)"
    elif [ "$_G7_STATUS" = "UNKNOWN" ]; then
      set_gate 7 "7129650" ""
      unknown_guest "not known if Windows uses WSL, Hyper-V or VBS: with CPU model $_CM_MODEL on Sapphire Rapids nodes, it may then fail to boot (KCS-7129650). Collect the guest files with cnv-qga-fleet-collect.sh"
    elif [ "$_G7_STATUS" = "FIXED" ]; then
      ok "Sapphire Rapids nodes, but Windows build $_G7_BUILD has the fix for nested virtualization there (KCS-7129650)"
    elif [ "$_G7_STATUS" = "PASS" ]; then
      ok "Sapphire Rapids nodes, but the guest files show no nested virtualization (KCS-7129650)"
    else
      info "  no WSL/nested-virt annotation detected -- confirm inside the guest via PS collector"
    fi
  fi
}
