#!/usr/bin/env bash
# windows-vm-selector.sh -- the jq filter for Windows VMs, from shared/windows-vm-selector.json.
#
# cnv-qga-fleet-collect.sh and cnv-windows-exporter-fleet-install.sh must also work as single files, so they
# have a copy of the filter. scripts/ci/validate-windows-vm-selector.py checks that it is the same.
#
# Sourced by those two, cnv-win-bsod-audit.sh and must-gather/collection-scripts/common_bsod.sh.
# Requires: jq
# shellcheck shell=bash

_WVS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd 2>/dev/null)" || _WVS_LIB_DIR="."

# Locate the shared config the same way every other shared/*.json consumer does:
# repo-relative first, then the container path used by the must-gather image.
wvs_config_path() {
  local c
  for c in "${BSOD_WIN_SELECTOR_OVERRIDE:-}" \
           "$_WVS_LIB_DIR/../../shared/windows-vm-selector.json" \
           "/usr/share/bsod-detection/shared/windows-vm-selector.json"; do
    [ -n "$c" ] && [ -f "$c" ] && { printf '%s' "$c"; return 0; }
  done
  return 1
}

# wvs_build_selector: prints the filter `select(...)`. Returns 1 if the file or jq is missing, so that the
# caller uses its copy. A filter that finds no VMs would look like a clean fleet.
wvs_build_selector() {
  local cfg
  cfg=$(wvs_config_path) || return 1
  command -v jq >/dev/null 2>&1 || return 1
  jq -r '
    (.os_hint_pattern) as $p
    | ([.os_hint_fields[] | "(\(.) // \"\" | test(\"\($p)\";\"i\"))"]
       + [.structural_predicates[]]
       + ["(\(.name_field) | test(\"\(.name_fallback_pattern)\";\"i\"))"])
    | "select(\n    " + join("\n    or ") + "\n  )"
  ' "$cfg" 2>/dev/null || return 1
}
