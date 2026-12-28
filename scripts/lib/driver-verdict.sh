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
  guest_restart_state=""     # "pending", "none" or "unknown"; empty without the file (older collectors)
  guest_restart_services=""  # drivers that wait for a restart, for example "viostor vioser"
  guest_restart_devices=""
  if [ -n "$guest_dir" ]; then
    load_virtio_restart_pending "$guest_dir/VirtioRestartPending.json"
    if [ -f "$guest_dir/virtio_version.txt" ]; then
      # collect-windows-guest-info.ps1 writes this file via PowerShell
      # 5.1's `Out-File -Encoding utf8`, which ALWAYS prepends a 3-byte
      # UTF-8 BOM (0xEF 0xBB 0xBF) -- PS 5.1 has no `-Encoding
      # utf8NoBOM` (CLAUDE.md's "PowerShell scripts must target PS 5.1"
      # pitfall). Confirmed live 2026-08-13: a real registry-sourced
      # "1.9.57" collected from a live Windows guest came through as
      # "\xef\xbb\xbf""1.9.57" and graded [WARN] unparseable_version
      # instead of its real stream verdict -- the single highest-value
      # evidence this framework collects (per the "Guest-side evidence"
      # peer-review issue) had never once been successfully parsed on
      # any real PS-5.1 collection before this fix, on either AMD review
      # cluster or this repo's own first live QGA run. `tr -d
      # '[:space:]'` does not strip a BOM (not whitespace), so strip it
      # explicitly first. `insights-rules/plugins/common.py::parse_version`
      # has the matching fix on the Python side.
      guest_ver=$(sed '1s/^\xef\xbb\xbf//' "$guest_dir/virtio_version.txt" | tr -d '[:space:]' | head -c 32)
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

# evaluate_driver_version_stream: apply stream-aware threshold logic.
# Called by Gate 15 in cnv-win-bsod-audit.sh when guest evidence exists under
# BSOD_GUEST_EVIDENCE_DIR (QGA/collector artifacts). Also used by the bash
# verdict CI harness.
# Usage: evaluate_driver_version_stream <version>
# Sets DRIVER_VERDICT to "FAIL", "WARN", or "PASS"
#
# DRIVER_VERDICT / DRIVER_VERDICT_REASON are this library's RETURN VALUES --
# bash functions cannot return strings, so callers read these globals
# (cnv-win-bsod-audit.sh Gate 15, tests/test_bash_verdict.sh). shellcheck lints
# this file standalone and cannot see those consumers, so it reports them as
# unused. Suppressed rather than exported: they are read by sourcing, never by
# a subprocess.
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
  # R-01 (v0.19.0 unified review U-01): FORMAT ANCHOR -- must run before any
  # threshold comparison.
  #
  # version_gte() ranks with `sort -V`, in which a non-numeric-leading string
  # sorts ABOVE every real version. Such a value therefore satisfied every
  # threshold comparison below and fell through to this function's initial
  # DRIVER_VERDICT="PASS" -- so 'N/A', 'unknown', 'virtio-win-1.9.20' and
  # 'v1.9.20' all graded PASS on the framework's single most important guest
  # check, while Python's parse_version() correctly returned None -> WARN for
  # the same inputs.
  #
  # Note this is the same bug CLASS as v0.7.0's V7-1 (a wrong-identity version
  # string producing a false PASS). The `major > 50` guard added for V7-1 is
  # immediately below and only covers NUMERIC majors -- its own non-numeric
  # arm is a deliberate no-op, which is precisely the hole this anchor closes.
  # Fail SAFE (WARN), never open: an unparseable version is unassessed
  # evidence, and this framework's first principle is that a PASS must never
  # be reported on evidence that was never successfully collected.
  #
  # Only the UPSTREAM portion is validated. A real RPM NEVRA suffix
  # ('1.9.57-2.el9', '1.9.41-1') is legitimate collector output and must keep
  # grading as before, so strip from the first '-' and anchor the remainder.
  # 'virtio-win-1.9.20' strips to 'virtio' and is correctly rejected.
  # Threshold comparisons below still use the ORIGINAL string so `sort -V`
  # ordering of release suffixes is unchanged.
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
  # Sanity guard: a Win32_PnPSignedDriver "binary" DriverVersion (e.g.
  # 100.85.104.20700 -- confirmed real-world via Red Hat Bugzilla #1998933 for
  # the VirtIO SCSI driver) is easy to mistake for the virtio-win *package*
  # version (e.g. 1.9.57): both are dotted-numeric strings. virtio-win package
  # majors are 1.x for the foreseeable future, so major > 50 unambiguously
  # signals the wrong identity was captured upstream. Never let this silently
  # evaluate as PASS (sort -V would otherwise treat 100.x as "way above" any
  # real threshold).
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
    return
  fi
  if [ -n "$STREAM_WARN" ] && ! version_gte "$ver" "$STREAM_WARN"; then
    DRIVER_VERDICT="WARN"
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
    # F-06 (v0.25.0 peer review follow-up): tag the reason so Gate 15 can cite
    # KCS-7128506 ("Windows guest data collection") rather than its default
    # KCS-7141291. That distinction is worth real score: 7128506 is a UTILITY
    # article, deliberately excluded from shared/risk-scoring.json's
    # kcs_trigger_articles because "how to collect data" is not "this causes a
    # BSOD". This branch says the driver is too old for the COLLECTION TOOLING
    # to work, which is a tooling-capability statement, not a crash trigger.
    #
    # Python has always cited 7128506 here and scored 3.15
    # (WARN 3 x driver 1.5 x GENERAL-KNOWLEDGE 0.7); bash emitted under Gate
    # 15's 7141291 and scored 4.50 (KCS-VALIDATED). Same finding, two numbers,
    # and the (severity, gate, kcs)-keyed contract vectors could never catch it
    # because they never see which kcs the audit script actually passes.
    # Reachable in production on el8_6 (OCP 4.12) only.
    DRIVER_VERDICT_REASON="below_tooling_floor"
    # H-2: on capped streams where max < tooling floor, FAIL is unactionable
    if [ -n "$STREAM_MAX" ] && ! version_gte "$STREAM_MAX" "$TOOLING_FLOOR"; then
      DRIVER_VERDICT="WARN"
    else
      DRIVER_VERDICT="FAIL"
    fi
    return
  fi
  if ! version_gte "$ver" "$DRIVER_BASELINE"; then
    DRIVER_VERDICT="WARN"
    return
  fi
}

# evaluate_guest_os_driver_compatibility: N-06 (Wave 7, R-47) -- a SEPARATE
# axis from evaluate_driver_version_stream above, deliberately not fused into
# it. That function answers "is this driver version current for the
# host-stream running it"; this one answers "is this guest OS a Red Hat
# Certified OpenShift Virtualization guest at all (KCS 4234591), and does ANY
# virtio-win '1.9.x' package this framework tracks even claim to support it",
# which is independent of the specific version reported -- for every legacy
# OS this framework recognizes (XP, Server 2003/2008/2012, Windows 7/8/8.1),
# KCS 4234591 places it outside the Certified tier (either "Known to work" +
# EOL, or absent from all four support tiers entirely), so the answer is "no"
# regardless of driver_version, even if driver_version was never collected.
# See shared/virtio-win-guest-os-support.json's
# _incompatible_with_any_tracked_version_semantics for why this is not
# modeled as a numeric ceiling of "0.0.0".
#
# Usage: evaluate_guest_os_driver_compatibility <os_hint> [driver_version]
# Sets OS_COMPAT_VERDICT ("INCOMPATIBLE" or ""), OS_COMPAT_OS_NAME,
# OS_COMPAT_CEILING (last supported package version, if any is established).
# Requires OS_SUPPORT_FILE (shared/virtio-win-guest-os-support.json or the
# container path) and jq; fails SILENT (empty verdict), not fail-open on
# DRIVER_VERDICT above -- this is an ADDITIONAL finding on top of that
# verdict, never a substitute for it.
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

  local match_key
  match_key=$(jq -r --arg os "$os_hint" '
    . as $root
    | ($root._match_order // [])[] as $k
    | ($root.os_support[$k].match_pattern) as $p
    | select($os | test($p; "i"))
    | $k
  ' "$OS_SUPPORT_FILE" 2>/dev/null | head -1)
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
  # Ceiling-based path: no os_support token carries a non-null
  # last_supported_package_version as of this writing (win7/win8/win81 are
  # all CEILING_NOT_YET_ESTABLISHED -- see the shared JSON's citations), so
  # this branch is currently unreached in production. Implemented now so a
  # future citation only requires filling in the JSON value, not new code
  # here. Only compare against a version string that already looks
  # dotted-numeric -- evaluate_driver_version_stream's own format anchor is
  # the authority on parseability; this function does not duplicate it.
  case "$ver" in
    *[0-9]*.*[0-9]*)
      if [ -n "$ceiling" ] && ! version_gte "$ceiling" "$ver"; then
        OS_COMPAT_VERDICT="INCOMPATIBLE"
      fi
      ;;
  esac
}
