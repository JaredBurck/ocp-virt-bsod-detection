#!/usr/bin/env bash
# driver-verdict.sh -- stream-aware driver version verdict logic.
# Single source of truth for the bash layer. Sourced by:
#   - scripts/cnv-win-bsod-audit.sh (production)
#   - tests/test_bash_verdict.sh (CI harness)
#
# Expects callers to set: STREAM_MAX, STREAM_FAIL, STREAM_WARN,
#   TOOLING_FLOOR, DRIVER_BASELINE
# Sets: DRIVER_VERDICT ("FAIL", "WARN", or "PASS")

# stream_for_ocp <x.y> <thresholds file>: print the stream and the listed release that it
# comes from. A release that is not listed uses the closest older one. Prints nothing when
# the version is unknown or older than the list. Same rule in Python (stream_for_ocp) and
# PowerShell (Get-StreamForOcpVersion).
stream_for_ocp() {
  jq -r --arg v "$1" '
    def nums: split(".") | .[:2] | map(tonumber);
    ($v | nums) as $want
    | [.streams | to_entries[] | .key as $s | .value.ocp_versions[] | {n: nums, v: ., s: $s}
       | select(.n <= $want)]
    | sort_by(.n) | last // empty | "\(.s) \(.v)"' "$2" 2>/dev/null
}

# version_gte: return 0 (true) if $1 >= $2 using sort -V
version_gte() {
  [ "$(printf '%s\n%s' "$1" "$2" | sort -V | head -1)" = "$2" ]
}

# read_guest_driver_version <namespace> <vm>: set guest_dir and guest_ver from the
# collected guest files. Both are empty when there are none. Gates 10, 15, 21 and 23 use them.
# shellcheck disable=SC2034
read_guest_driver_version() {
  local current_ns="$1" v="$2" guest_root candidate
  guest_root="${BSOD_GUEST_EVIDENCE_DIR:-./bsod-qga-collect}"
  guest_dir=""
  for candidate in \
      "$guest_root/pre-flight/vms/$current_ns/$v/guest" \
      "$guest_root/vms/$current_ns/$v/guest" \
      "$guest_root/$current_ns/$v/guest"; do
    if [ -d "$candidate" ]; then
      guest_dir="$candidate"
      break
    fi
  done
  guest_ver=""
  guest_ver_note=""          # says so if Windows has no package version and the build numbers gave it
  guest_restart_state=""     # "pending", "none" or "unknown"; empty without the file (older collectors)
  guest_restart_services=""  # drivers that wait for a restart, for example "viostor vioser"
  guest_restart_devices=""
  if [ -n "$guest_dir" ]; then
    load_virtio_restart_pending "$guest_dir/VirtioRestartPending.json"
    if [ -f "$guest_dir/virtio_version.txt" ]; then
      # PowerShell 5.1 writes a BOM, and tr does not remove it.
      guest_ver=$(sed '1s/^\xef\xbb\xbf//' "$guest_dir/virtio_version.txt" | tr -d '[:space:]' | head -c 32)
    fi
    if [ -z "$guest_ver" ] && [ -f "$guest_dir/drv_list.csv" ]; then
      guest_ver=$(package_from_builds "$guest_dir/drv_list.csv")
      [ -z "$guest_ver" ] || guest_ver_note=" (found from the driver build numbers)"
    fi
    if [ -z "$guest_ver" ] && [ -f "$guest_dir/drv_list.csv" ]; then
      guest_ver=$(awk -F',' '
        NR==1 {
          for (i=1;i<=NF;i++) {
            h=tolower($i); gsub(/"/,"",h)
            if (h ~ /devicename|device name/) dn=i
            if (h ~ /driverversion|driver version|version/) dv=i
          }
          next
        }
        {
          name=tolower($dn); gsub(/"/,"",name)
          ver=$dv; gsub(/"/,"",ver); gsub(/[^0-9.]/,"",ver)
          if (name ~ /virtio|red hat/ && ver ~ /^[0-9]+\.[0-9]+/) {
            print ver; exit
          }
        }' "$guest_dir/drv_list.csv" 2>/dev/null || true)
    fi
  fi
}

# package_from_builds <drv_list.csv>: the newest virtio-win package that has no newer storage driver than
# this guest. Prints nothing if a build is not known. MTV installs drivers without a package version.
# Same rule in Python (package_from_builds), both tested with tests/fixtures/driver-build-vectors.json.
package_from_builds() {
  sed '1s/^\xef\xbb\xbf//' "$1" | tr -d '\r"' | jq -Rnr --argjson config "${THRESHOLDS_JSON:-null}" '
    {"red hat virtio scsi controller": "viostor", "red hat virtio scsi pass-through controller": "vioscsi"} as $names
    | [inputs | split(",")] as $rows
    | ($rows[0] | map(ascii_downcase) | [index("devicename", "driverversion")]) as [$name, $version]
    | [$rows[1:][] | $names[.[$name] // "" | ascii_downcase] as $driver | select($driver)
       | {$driver, build: ((.[$version] // "") | if test("^100(\\.[0-9]+){3}$") then split(".")[3] | tonumber else 0 end)}]
      as $found
    | select($found | length > 0)
    | [$config.storage_driver_builds | to_entries[]
       | select(.value as $package | all($found[]; .build >= $package[.driver])) | .key]
    | sort_by(split(".") | map(tonumber)) | last // empty' 2>/dev/null || true
}

# load_virtio_restart_pending <file>: after an update, the old driver runs until Windows
# restarts, but the collected version is already the new one. Sets guest_restart_*.
load_virtio_restart_pending() {
  [ -f "$1" ] || return 0
  local parsed
  parsed=$(sed '1s/^\xef\xbb\xbf//' "$1" | jq -r '
    (.Devices | if type == "array" then . else error("no device list") end) as $d
    | (if ($d | length) > 0 then "pending" elif .Checked == true then "none" else "unknown" end),
      ([$d[].Service | ascii_downcase] | join(" ")), ([$d[].Name] | join(", "))' 2>/dev/null)
  # shellcheck disable=SC2034  # Gate 15 reads them
  { IFS= read -r guest_restart_state; IFS= read -r guest_restart_services; IFS= read -r guest_restart_devices; } <<<"${parsed:-unknown}"
  return 0
}

# disk_driver_restart_pending: true if the driver of one of this VM's virtio disks waits
# for a restart. Reads blk_disks and scsi_disks from Gate 10.
disk_driver_restart_pending() {
  [[ "${blk_disks:-0}" -gt 0 && " $guest_restart_services " == *" viostor "* ]] ||
    [[ "${scsi_disks:-0}" -gt 0 && " $guest_restart_services " == *" vioscsi "* ]]
}

# multiqueue_fix_verdict <version>: "fixed", "old", or "unknown". A Windows build number
# (100.x) is not a package version, and community drivers (0.1.x) have their own numbers,
# so both are "unknown".
multiqueue_fix_verdict() {
  local upstream="${1%%-*}"
  if [[ ! "$upstream" =~ ^[0-9]+(\.[0-9]+)+$ ]] || [ "$((10#${upstream%%.*}))" -gt 50 ] || community_driver "$1"; then
    echo unknown
  elif version_gte "$upstream" "$MULTIQUEUE_FIX_BASELINE"; then
    echo fixed
  else
    echo old
  fi
}

# only_build_number <version>: true for a Windows build number (100.x). The drivers are
# installed, but Windows has no virtio-win package version for them. MTV installs them this
# way (seen on MTV 2.10), so collecting the guest files again does not help.
only_build_number() {
  [[ "$1" =~ ^([0-9]+)\. ]] && [ "$((10#${BASH_REMATCH[1]}))" -gt 50 ]
}

# community_driver <version>: true for the community (Fedora) virtio-win builds, 0.1.x. Their
# numbers do not compare with Red Hat's 1.9.x, so they say nothing about the known fixes.
community_driver() {
  [[ "$1" =~ ^0+\.[0-9] ]]
}

# single_queue_machine <machine type>: true for machine types from before QEMU 5.2. Later
# ones give virtio disks one queue per vCPU, whatever blockMultiQueue says (CNV-76705).
single_queue_machine() {
  [[ "$1" =~ rhel7\.|rhel8\.[0-2]\. || "$1" =~ ^pc-q35-([0-4]\.[0-9]+|5\.[01])$ ]]
}

# evaluate_driver_version_stream <version>: grades a driver version with the limits of the release.
# Sets DRIVER_VERDICT (FAIL, WARN or PASS) and DRIVER_VERDICT_REASON (empty for PASS).
# Python and PowerShell use the same reasons; shared test vectors compare all three.
# shellcheck disable=SC2034
evaluate_driver_version_stream() {
  local ver="$1"
  DRIVER_VERDICT="PASS"
  DRIVER_VERDICT_REASON=""
  if [ -z "$ver" ]; then
    DRIVER_VERDICT="WARN"
    DRIVER_VERDICT_REASON="empty_version"
    return
  fi
  # Only numbers with dots are a version. sort -V puts text such as "N/A" above every version, so it would
  # pass. The part after the first "-" (1.9.57-2.el9) is allowed.
  local _dv_upstream="${ver%%-*}"
  case "$_dv_upstream" in
    ''|*[!0-9.]*|.*|*.|*..*)
      DRIVER_VERDICT="WARN"
      DRIVER_VERDICT_REASON="unparseable_version"
      return
      ;;
    *.*) : ;;
    *)
      # Bare major ('2') -- too little precision to grade against an x.y.z
      # threshold. Two components ('1.9') is the documented minimum.
      DRIVER_VERDICT="WARN"
      DRIVER_VERDICT_REASON="unparseable_version"
      return
      ;;
  esac
  # A build number such as 100.85.104.20700 is not a package version such as 1.9.57 and would pass every
  # limit. Package versions start with 1.
  local major="${ver%%.*}"
  case "$major" in
    ''|*[!0-9]*) : ;;
    *)
      if [ "$major" -gt 50 ]; then
        DRIVER_VERDICT="WARN"
        DRIVER_VERDICT_REASON="binary_format_version"
        return
      fi
      ;;
  esac
  if community_driver "$ver"; then
    DRIVER_VERDICT="WARN"
    DRIVER_VERDICT_REASON="community_driver"
    return
  fi
  if [ -n "$STREAM_FAIL" ] && ! version_gte "$ver" "$STREAM_FAIL"; then
    DRIVER_VERDICT="FAIL"
    DRIVER_VERDICT_REASON="below_stream_fail"
    return
  fi
  if [ -n "$STREAM_WARN" ] && ! version_gte "$ver" "$STREAM_WARN"; then
    DRIVER_VERDICT="WARN"
    DRIVER_VERDICT_REASON="below_stream_warn"
    return
  fi
  # A driver with every known fix passes on any stream: it can come from the ISO (KCS-7142138).
  # Only a stream without its own limits gets here (OCP 4.12): no virtio-win image with the
  # fixes is known for it. Tagged so that the caller scores it in the weight-0 `platform`
  # domain (gate 22), not `driver` (gate 15). Python does the same with its own rule_id
  # (BSOD_PLATFORM_DRIVER_STREAM_CAPPED); keep the two in sync.
  if [ -n "$STREAM_MAX" ] && version_gte "$ver" "$STREAM_MAX" && ! version_gte "$ver" "$DRIVER_BASELINE"; then
    DRIVER_VERDICT="WARN"
    DRIVER_VERDICT_REASON="at_stream_max"
    return
  fi
  if ! version_gte "$ver" "$TOOLING_FLOOR"; then
    # The driver is too old for our collection tools. Gate 15 cites KCS-7128506 for this, as Python does.
    DRIVER_VERDICT_REASON="below_tooling_floor"
    # No newer driver is known for this release, so a FAIL would not help.
    if [ -n "$STREAM_MAX" ] && ! version_gte "$STREAM_MAX" "$TOOLING_FLOOR"; then
      DRIVER_VERDICT="WARN"
    else
      DRIVER_VERDICT="FAIL"
    fi
    return
  fi
  if ! version_gte "$ver" "$DRIVER_BASELINE"; then
    DRIVER_VERDICT="WARN"
    DRIVER_VERDICT_REASON="below_remediation_baseline"
    return
  fi
}

# evaluate_guest_os_driver_compatibility <os_hint> [driver_version]: does Red Hat support this Windows
# version (KCS 4234591)? No driver update changes the answer, so it does not need a driver version.
# Sets OS_COMPAT_VERDICT ("INCOMPATIBLE" or ""), OS_COMPAT_OS_NAME and OS_COMPAT_CEILING.
# Without OS_SUPPORT_FILE or jq the result is empty.
declare -gA _OS_COMPAT_KEYS=()
# shellcheck disable=SC2034
evaluate_guest_os_driver_compatibility() {
  local os_hint="$1"
  local ver="${2:-}"
  OS_COMPAT_VERDICT=""
  OS_COMPAT_OS_NAME=""
  OS_COMPAT_CEILING=""
  [ -z "$os_hint" ] && return 0
  [ -z "${OS_SUPPORT_FILE:-}" ] && return 0
  command -v jq >/dev/null 2>&1 || return 0

  # A fleet has only a few Windows versions, so the answer is kept for each of them.
  local match_key="${_OS_COMPAT_KEYS[$os_hint]-unset}"
  if [ "$match_key" = unset ]; then
    match_key=$(jq -r --arg os "$os_hint" '
    . as $root
    | ($root._match_order // [])[] as $k
    | ($root.os_support[$k].match_pattern) as $p
    | select($os | test($p; "i"))
    | $k
  ' "$OS_SUPPORT_FILE" 2>/dev/null | head -1)
    _OS_COMPAT_KEYS[$os_hint]="$match_key"
  fi
  [ -z "$match_key" ] && return 0

  local incompatible ceiling display
  incompatible=$(jq -r --arg k "$match_key" '.os_support[$k].incompatible_with_any_tracked_version' "$OS_SUPPORT_FILE" 2>/dev/null)
  ceiling=$(jq -r --arg k "$match_key" '.os_support[$k].last_supported_package_version // empty' "$OS_SUPPORT_FILE" 2>/dev/null)
  display=$(jq -r --arg k "$match_key" '.os_support[$k].display_name' "$OS_SUPPORT_FILE" 2>/dev/null)
  OS_COMPAT_OS_NAME="$display"
  OS_COMPAT_CEILING="$ceiling"

  if [ "$incompatible" = "true" ]; then
    OS_COMPAT_VERDICT="INCOMPATIBLE"
    return 0
  fi
  # For an OS that is supported only up to some driver version. No OS in the file has such a limit yet.
  case "$ver" in
    *[0-9]*.*[0-9]*)
      if [ -n "$ceiling" ] && ! version_gte "$ceiling" "$ver"; then
        OS_COMPAT_VERDICT="INCOMPATIBLE"
      fi
      ;;
  esac
}
