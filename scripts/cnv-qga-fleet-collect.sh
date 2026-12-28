#!/usr/bin/env bash
# cnv-qga-fleet-collect.sh -- Zero-touch guest data collection via QEMU Guest Agent
#
# Runs collect-windows-guest-info.ps1 inside Windows VMs through QGA exec
# without requiring RDP/console access. Uses virsh qemu-agent-command to
# execute PowerShell in the guest and retrieves artifacts via guest-file-read.
#
# Prerequisites:
#   - QEMU Guest Agent installed and running inside the Windows VM
#   - oc logged in to the cluster; jq installed
#   - this script's own directory layout (scripts/, scripts/lib/, shared/), used
#     to upload the collector and to check its SHA-256
#
# The collector is uploaded for each run. If the guest agent blocks
# guest-file-write, a copy the customer placed in
# %ProgramFiles%\bsod-detection is used, provided its SHA-256 matches. If the
# agent blocks other required commands, nothing is run and manual steps are
# printed. A copy in C:\DebugInfo is never run: standard users can write there.
#
# Usage:
#   ./cnv-qga-fleet-collect.sh --namespace <ns> [--vm <vm>] [--all-windows]
#   ./cnv-qga-fleet-collect.sh --namespace <ns> --all-windows --output /path/to/bsod
#
# Output: places guest artifacts into <output>/pre-flight/vms/<ns>/<vm>/guest/
#         compatible with analyze.py must-gather tree format.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

COMMON="$SCRIPT_DIR/../must-gather/collection-scripts/common_bsod.sh"
if [ -f "$COMMON" ]; then
  # shellcheck source=SCRIPTDIR/../must-gather/collection-scripts/common_bsod.sh
  source "$COMMON"
else
  log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }
  ensure_dir() { mkdir -p "$1" 2>/dev/null || true; }
fi

# --- Defaults ---
NAMESPACE=""
VM_NAME=""
ALL_WINDOWS=0
OUTPUT_DIR="./bsod-qga-collect"
QGA_TIMEOUT=300
DRY_RUN=0
REMEDIATE=0
CONFIRM_REMEDIATE=0
EXPORT_FMT=""
START_HALTED=0
CONFIRM_START_HALTED=0
INCLUDE_SENSITIVE=0
# guest-file-read streams in 64KB chunks, one `oc exec` round-trip per chunk,
# buffering the entire base64 payload in memory before decoding -- unsuitable
# for multi-GB MEMORY.DMP files. This caps automatic retrieval of the
# CollectSystemInfo.ps1 SystemInfo_*.zip bundle (which contains MEMORY.DMP
# when --include-sensitive-data is used) to a safe size; larger bundles are
# left on the guest with a manual-retrieval hint instead of risking a hang.
MAX_DUMP_MB=200
red()   { printf '\033[31m%s\033[0m\n' "$*"; }
amber() { printf '\033[33m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }

# Reject shell/JSON metacharacters in operator-supplied Kubernetes names.
validate_k8s_name() {
  local label="$1" value="$2"
  if [ -z "$value" ]; then
    return 0
  fi
  if [[ ! "$value" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$ ]]; then
    red "ERROR: invalid $label '$value' (allowed: alphanumeric, '.', '_', '-'; must start/end alphanumeric)"
    exit 2
  fi
  if [ "${#value}" -gt 253 ]; then
    red "ERROR: $label exceeds 253 characters"
    exit 2
  fi
}

usage() {
  echo "Usage: $0 --namespace <ns> [OPTIONS]"
  echo ""
  echo "Options:"
  echo "  --namespace <ns>    Target namespace (required)"
  echo "  --vm <name>         Specific VM to collect from"
  echo "  --all-windows       Collect from every Windows VM in the namespace given by --namespace"
  echo "  --stage             Accepted for compatibility; the collector is always uploaded"
  echo "                       unless the guest agent blocks uploads (see docs/guest-collection.md)"
  echo "  --output <path>     Output directory (default: ./bsod-qga-collect)"
  echo "  --timeout <sec>     QGA exec timeout (default: 300)"
  echo "  --dry-run           Show what would be collected without executing"
  echo "  --include-sensitive-data  Pass -IncludeSensitiveData (MEMORY.DMP opt-in; default off)."
  echo "                       Also attempts size-guarded retrieval of the resulting"
  echo "                       SystemInfo_*.zip (see --max-dump-mb); bundles over the"
  echo "                       threshold are left on the guest with a manual-retrieval hint."
  echo "  --max-dump-mb <MB>   Max SystemInfo_*.zip size to auto-retrieve via QGA (default: 200)"
  echo "  --remediate         Pass -Remediate to guest PS script (requires --confirm-remediate,"
  echo "                       unless --export is also given -- see below)"
  echo "  --confirm-remediate Double-opt-in for fleet remediation"
  echo "  --export <fmt>      Peer-review Issue J: requires --remediate. Instead of mutating"
  echo "                       each guest, evaluates the same conditions -Remediate would act on"
  echo "                       and retrieves a reviewable artifact per VM -- 'reg' (.reg file),"
  echo "                       'ansible' (playbook), or 'both'. Nothing on any guest is modified,"
  echo "                       so this does NOT require --confirm-remediate."
  echo "  --start-halted      Temporarily start Halted VMs for collection (requires --confirm-start-halted)"
  echo "  --confirm-start-halted  Double-opt-in for starting halted VMs"
  echo "  -h, --help          Show this help"
  exit 0
}

ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --namespace|-n) NAMESPACE="$2"; shift 2 ;;
    --vm)          VM_NAME="$2"; shift 2 ;;
    --all-windows) ALL_WINDOWS=1; shift ;;
    --stage)       shift ;;  # now the default
    --output|-o)   OUTPUT_DIR="$2"; shift 2 ;;
    --timeout)     QGA_TIMEOUT="$2"; shift 2 ;;
    --dry-run)     DRY_RUN=1; shift ;;
    --include-sensitive-data) INCLUDE_SENSITIVE=1; shift ;;
    --max-dump-mb) MAX_DUMP_MB="$2"; shift 2 ;;
    --remediate)   REMEDIATE=1; shift ;;
    --confirm-remediate) CONFIRM_REMEDIATE=1; shift ;;
    --export)      EXPORT_FMT="$2"; shift 2 ;;
    --start-halted) START_HALTED=1; shift ;;
    --confirm-start-halted) CONFIRM_START_HALTED=1; shift ;;
    -h|--help)     usage ;;
    *)             red "Unknown option: $1"; exit 2 ;;
  esac
done

if [ -n "$EXPORT_FMT" ]; then
  case "$EXPORT_FMT" in
    reg|ansible|both) ;;
    *) red "ERROR: --export must be one of: reg, ansible, both (got: $EXPORT_FMT)"; exit 2 ;;
  esac
  if [ "$REMEDIATE" -eq 0 ]; then
    red "ERROR: --export requires --remediate (e.g. --remediate --export $EXPORT_FMT)."
    exit 2
  fi
fi

# Issue J: --export is read-only on every targeted guest (evaluates state,
# writes an artifact, never mutates), so the dual-confirm gate that exists to
# protect against fleet-wide in-place mutation does not apply to it.
if [ "$REMEDIATE" -eq 1 ] && [ "$CONFIRM_REMEDIATE" -eq 0 ] && [ -z "$EXPORT_FMT" ]; then
  red "ERROR: --remediate requires --confirm-remediate for safety."
  red "  Fleet remediation modifies registry settings and removes phantom devices"
  red "  on ALL targeted Windows VMs. Back up your VMs before proceeding."
  red "  (If you only want a reviewable artifact with no guest mutation, use"
  red "  --remediate --export <reg|ansible|both> instead -- no --confirm-remediate needed.)"
  exit 2
fi

if [ "$START_HALTED" -eq 1 ] && [ "$CONFIRM_START_HALTED" -eq 0 ]; then
  red "ERROR: --start-halted requires --confirm-start-halted for safety."
  red "  This will temporarily start all Halted VMs in the namespace, collect"
  red "  guest data, then stop them again. Ensure no production impact."
  exit 2
fi

[ -z "$NAMESPACE" ] && { red "Error: --namespace is required"; usage; }
if [ -z "$VM_NAME" ] && [ "$ALL_WINDOWS" -eq 0 ]; then
  red "Error: specify --vm <name> or --all-windows"
  exit 2
fi

validate_k8s_name "namespace" "$NAMESPACE"
validate_k8s_name "vm" "$VM_NAME"

if ! command -v oc >/dev/null 2>&1; then red "oc is required"; exit 2; fi
if ! command -v jq >/dev/null 2>&1; then red "jq is required"; exit 2; fi

# >>> BEGIN EMBEDDED scripts/lib/qga-guest.sh (edit the library, not this copy) >>>
# shellcheck shell=bash
# qga-guest.sh -- shared QEMU Guest Agent primitives and secure staging.
#
# CANONICAL COPY. cnv-qga-fleet-collect.sh and
# cnv-windows-exporter-fleet-install.sh carry this file embedded between
# "BEGIN EMBEDDED" / "END EMBEDDED" markers so each still works when copied on
# its own. Edit THIS file, then run:
#     python3 scripts/ci/validate-embedded-libs.py --write
# CI fails if an embedded copy differs.
#
# SECURITY MODEL: the scripts staged here run in the guest as LocalSystem.
#   1. Each run gets a new, randomly named folder under %ProgramFiles%, where
#      standard users cannot create anything. It is created WITH its final ACL,
#      so it is never writable by anyone else, even briefly.
#   2. Owner and ACL are read back as SDDL (SIDs, so independent of the Windows
#      display language) and must grant access to SYSTEM and Administrators
#      only. Any other principal is refused.
#   3. Every file in the folder must match the local copy's SHA-256, with no
#      missing and no extra files, before anything is executed.
#
# Callers provide log(). Requires: oc, jq, base64, sha256sum, od, timeout.

QGA_CALL_TIMEOUT="${QGA_CALL_TIMEOUT:-60}"              # one guest-agent call
QGA_TRANSFER_TIMEOUT="${QGA_TRANSFER_TIMEOUT:-1800}"    # one whole file
QGA_MAX_READ_BYTES="${QGA_MAX_READ_BYTES:-67108864}"    # 64 MiB per artifact
QGA_POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
QGA_RUN_DIR=""
# State for qga_clean_up_interrupted.
QGA_RUN_ID=""           # set from before the run folder is created until it is gone
CURRENT_QGA_HANDLE=""   # guest file that is open now
QGA_LEAVE_RUN_DIR=""    # why the run folder must stay, if it must
# shellcheck disable=SC2034  # read by the caller's INT/TERM trap
CURRENT_QGA_TMPFILE=""

# During a live migration two pods are Running, so take the one on the VM's node.
find_launcher_pod() {
  local ns="$1" vm="$2" pod node
  node=$(oc get vmi "$vm" -n "$ns" -o jsonpath='{.status.nodeName}' 2>/dev/null)
  pod=$(oc get pods -n "$ns" -l "kubevirt.io/domain=$vm" \
    --field-selector="status.phase=Running${node:+,spec.nodeName=$node}" \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
  if [ -z "$pod" ]; then
    pod=$(oc get pods -n "$ns" -l "vm.kubevirt.io/name=$vm" \
      --field-selector="status.phase=Running${node:+,spec.nodeName=$node}" \
      -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
  fi
  echo "$pod"
}

# The pod the VM runs in now. A live migration moves it, and guest commands keep running.
# Prints the given pod if no other one is found.
qga_current_pod() {
  local ns="$1" pod="$2" domain="$3" now
  now=$(find_launcher_pod "$ns" "${domain#"${ns}_"}")
  echo "${now:-$pod}"
}

get_domain_name() {
  local ns="$1" pod="$2" dom
  dom=$(oc exec -n "$ns" "$pod" -c compute -- \
    bash -c 'virsh list --name 2>/dev/null | grep -v "^$" | head -1' 2>/dev/null)
  [ -z "$dom" ] && dom="1"
  echo "$dom"
}

# One guest-agent call. Bounded, so a dead pod cannot hang the fleet run.
qga_cmd() {
  local ns="$1" pod="$2" domain="$3" json="$4"
  timeout "$QGA_CALL_TIMEOUT" oc exec -n "$ns" "$pod" -c compute -- \
    virsh qemu-agent-command "$domain" "$json" 2>/dev/null
}

qga_guest_info() {
  qga_cmd "$1" "$2" "$3" '{"execute":"guest-info"}'
}

# shellcheck disable=SC2317,SC2329  # not every consumer uses it
check_qga() {
  qga_guest_info "$1" "$2" "$3" | jq -r '.return.version // empty' 2>/dev/null
}

# What the guest's own agent policy permits, from guest-info JSON. Prints:
#   upload            transfer and exec allowed
#   preplaced         exec and reads allowed, guest-file-write blocked
#   blocked:<cmds>    a command we cannot work without is disabled
# A disabled command is the customer's security control. Callers must report
# it, never route around it (for example by sending files through guest-exec).
qga_collection_mode() {
  printf '%s' "$1" | jq -r '
    .return.supported_commands as $c
    | if ($c | type) != "array" then "upload"
      else
        [$c[] | select(.enabled != false) | .name] as $on
        | (["guest-exec","guest-exec-status","guest-file-open","guest-file-read","guest-file-close"] - $on) as $missing
        | if ($missing | length) > 0 then "blocked:" + ($missing | join(","))
          elif ($on | index("guest-file-write")) == null then "preplaced"
          else "upload" end
      end' 2>/dev/null
}

# Prints the guest PID, or nothing.
_qga_exec_start() {
  local ns="$1" pod="$2" domain="$3" path="$4"
  shift 4
  local args_json="[]" cmd_json
  if [ $# -gt 0 ]; then
    args_json=$(printf '%s\n' "$@" | jq -R . | jq -s .)
  fi
  cmd_json=$(jq -n --arg path "$path" --argjson args "$args_json" \
    '{"execute":"guest-exec","arguments":{"path":$path,"arg":$args,"capture-output":true}}')
  qga_cmd "$ns" "$pod" "$domain" "$cmd_json" | jq -r '.return.pid // empty' 2>/dev/null
}

# Prints the final status JSON; returns 1 on timeout, and 3 if the guest agent no longer
# knows the process. That happens when Windows restarts, as it does after an MTV migration.
_qga_exec_wait() {
  local ns="$1" pod="$2" domain="$3" pid="$4"
  local elapsed=0 status_cmd status_json raw held="" lost=0
  status_cmd=$(jq -n --argjson pid "$pid" \
    '{"execute":"guest-exec-status","arguments":{"pid":$pid}}')
  while [ "$elapsed" -lt "$QGA_TIMEOUT" ]; do
    [ -n "$held" ] || sleep 2
    elapsed=$((elapsed + 2))
    raw=$(timeout "$QGA_CALL_TIMEOUT" oc exec -n "$ns" "$pod" -c compute -- \
      virsh qemu-agent-command "$domain" "$status_cmd" 2>&1)
    case "$raw" in *"PID "*"does not exist"*)
      [ -n "$held" ] || return 3
      break ;;
    esac
    status_json=$(printf '%s\n' "$raw" | grep -m1 '^{')
    # The agent forgets a result once it has reported it. But it keeps the results of interrupted runs,
    # and Windows reuses process IDs, so the first result can belong to an older command. Ask again
    # until the agent has no more results for this ID: the last one is ours.
    case "$(printf '%s' "$status_json" | jq -r '.return.exited' 2>/dev/null)" in
      true) held="$status_json" ;;
      false) held="" ;;
      *) if [ -n "$held" ]; then
           lost=$((lost + 1))
           [ "$lost" -lt 3 ] || break
           sleep 2
         fi
         [ -n "$status_json" ] || pod=$(qga_current_pod "$ns" "$pod" "$domain") ;;
    esac
  done
  [ -n "$held" ] || return 1
  printf '%s' "$held"
}

# Run a guest command and print its exit code. Without a result it prints TIMEOUT or
# RESTARTED, which can never be mistaken for a real exit code.
qga_exec() {
  local ns="$1" pod="$2" domain="$3" pid status_json
  pid=$(_qga_exec_start "$@")
  [ -z "$pid" ] && { echo "ERROR: failed to start guest exec"; return 1; }
  status_json=$(_qga_exec_wait "$ns" "$pod" "$domain" "$pid") || {
    if [ $? -eq 3 ]; then echo "RESTARTED"; else echo "TIMEOUT"; fi; return 1; }
  printf '%s' "$status_json" | jq -r '.return.exitcode // -1'
}

# Run a guest command and print its stdout.
# Returns 1 for no output or a failed start, 2 for a timeout.
qga_exec_capture() {
  local ns="$1" pod="$2" domain="$3" pid status_json out_b64 err
  pid=$(_qga_exec_start "$@")
  [ -z "$pid" ] && return 1
  status_json=$(_qga_exec_wait "$ns" "$pod" "$domain" "$pid") || { echo "TIMEOUT" >&2; return 2; }
  out_b64=$(printf '%s' "$status_json" | jq -r '.return."out-data" // empty')
  if [ -z "$out_b64" ]; then
    # The only place that shows why a command failed. One line, no control characters.
    err=$(printf '%s' "$status_json" | jq -r '.return."err-data" // "" | @base64d | gsub("[[:cntrl:]]+"; " ") | .[:300]' 2>/dev/null)
    [ -n "$err" ] && log "  Windows reported: $err" >&2
    return 1
  fi
  printf '%s' "$out_b64" | base64 -d 2>/dev/null
  return 0
}

# Run PowerShell in the guest and print stdout without carriage returns.
# The command must not contain double quotes: QEMU-GA and Windows disagree on
# how to escape them inside an argument, and the mismatch fails silently.
qga_powershell() {
  local ns="$1" pod="$2" domain="$3" command="$4"
  case "$command" in *'"'*) log "  ERROR: internal: double quote in guest command"; return 1 ;; esac
  qga_exec_capture "$ns" "$pod" "$domain" "$QGA_POWERSHELL" \
    "-NoProfile" "-NonInteractive" "-ExecutionPolicy" "Bypass" "-Command" \
    "\$ProgressPreference='SilentlyContinue'; $command" | tr -d '\r'
}

# Open a guest file and set CURRENT_QGA_HANDLE. Ctrl-C is held back until the
# handle is known: a file that stays open in the guest is locked.
_qga_file_open() {
  CURRENT_QGA_HANDLE=$(trap '' INT; qga_cmd "$1" "$2" "$3" "$(jq -n --arg p "$4" --arg m "$5" \
    '{"execute":"guest-file-open","arguments":{"path":$p,"mode":$m}}')" \
    | jq -r '.return // empty' 2>/dev/null)
}

# Read a guest file. Every reply must be valid, so an interrupted transfer
# fails instead of looping or leaving a truncated file that looks complete.
# Usage: qga_file_read <ns> <pod> <domain> <guest-path> <local-path> [max-bytes]
# shellcheck disable=SC2317,SC2329  # not every consumer uses it
qga_file_read() {
  local ns="$1" pod="$2" domain="$3" guest_path="$4" local_path="$5"
  local max_bytes="${6:-$QGA_MAX_READ_BYTES}"
  local handle b64_tmp read_json chunk count received=0 stalled=0 rc=1
  local deadline=$((SECONDS + QGA_TRANSFER_TIMEOUT))

  _qga_file_open "$ns" "$pod" "$domain" "$guest_path" r
  handle="$CURRENT_QGA_HANDLE"
  [ -z "$handle" ] && { log "  WARN: cannot open $guest_path"; return 1; }

  # Streamed to a file: chunks can add up to hundreds of MB. Registered in a
  # global so the caller's INT/TERM trap can remove it.
  b64_tmp=$(mktemp "${TMPDIR:-/tmp}/bsod-qga-read.XXXXXX") || {
    log "  ERROR: cannot create temp file for $guest_path"; return 1; }
  CURRENT_QGA_TMPFILE="$b64_tmp"

  read_json=$(jq -n --argjson h "$handle" \
    '{"execute":"guest-file-read","arguments":{"handle":$h,"count":65536}}')
  while :; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      log "  ERROR: transfer of $guest_path exceeded ${QGA_TRANSFER_TIMEOUT}s"; break
    fi
    chunk=$(qga_cmd "$ns" "$pod" "$domain" "$read_json")
    # Not `.eof // x`: jq's // treats a real false as missing.
    if ! printf '%s' "$chunk" | jq -e '.return.eof | type == "boolean"' >/dev/null 2>&1; then
      log "  ERROR: transfer of $guest_path was interrupted (no valid reply from the guest agent)"; break
    fi
    printf '%s' "$chunk" | jq -j '.return."buf-b64" // ""' >> "$b64_tmp"
    count=$(printf '%s' "$chunk" | jq -r '(.return."buf-b64" // "") | length * 3 / 4 | floor')
    received=$((received + count))
    if [ "$received" -gt "$max_bytes" ]; then
      log "  ERROR: $guest_path is larger than the $max_bytes byte limit"; break
    fi
    if printf '%s' "$chunk" | jq -e '.return.eof' >/dev/null 2>&1; then rc=0; break; fi
    if [ "$count" -eq 0 ]; then
      stalled=$((stalled + 1))
      [ "$stalled" -ge 5 ] && { log "  ERROR: transfer of $guest_path stalled"; break; }
    else
      stalled=0
    fi
  done

  [ "$rc" -eq 0 ] || pod=$(qga_current_pod "$ns" "$pod" "$domain")
  qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    '{"execute":"guest-file-close","arguments":{"handle":$h}}')" >/dev/null
  CURRENT_QGA_HANDLE=""

  if [ "$rc" -eq 0 ]; then
    if [ ! -s "$b64_tmp" ]; then
      rc=1
    elif ! base64 -d < "$b64_tmp" > "$local_path" 2>/dev/null; then
      log "  ERROR: base64 decode failed for $guest_path"
      rm -f "$local_path"
      rc=1
    fi
  fi
  rm -f "$b64_tmp"
  # shellcheck disable=SC2034  # read by the caller's INT/TERM trap
  CURRENT_QGA_TMPFILE=""
  return "$rc"
}

# Write a local file to the guest. Fails on a rejected or short write.
qga_file_write() {
  local ns="$1" pod="$2" domain="$3" local_path="$4" guest_path="$5"
  local handle expected_bytes written
  _qga_file_open "$ns" "$pod" "$domain" "$guest_path" w
  handle="$CURRENT_QGA_HANDLE"
  [ -z "$handle" ] && { log "  ERROR: cannot open $guest_path for write"; return 1; }

  expected_bytes=$(wc -c < "$local_path" | tr -d ' ')
  written=$(qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    --arg b "$(base64 -w 0 < "$local_path")" \
    '{"execute":"guest-file-write","arguments":{"handle":$h,"buf-b64":$b}}')" \
    | jq -r '.return.count // empty' 2>/dev/null)

  # Close before judging the write, so a failure does not leak a guest handle.
  qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    '{"execute":"guest-file-close","arguments":{"handle":$h}}')" >/dev/null
  CURRENT_QGA_HANDLE=""

  if [ -z "$written" ]; then
    log "  ERROR: guest-file-write to $guest_path returned no byte count (the guest agent may have rejected it)"
    return 1
  fi
  if [ "$written" -ne "$expected_bytes" ]; then
    log "  ERROR: short write to $guest_path -- guest reported $written of $expected_bytes byte(s)"
    return 1
  fi
  return 0
}

# True only if an SDDL string has a trusted owner and a protected DACL whose
# every entry allows SYSTEM or Administrators. This is an allowlist: an
# unexpected account, a localized group or an empty DACL all fail.
qga_sddl_admin_only() {
  local sid='(SY|BA|S-1-5-18|S-1-5-32-544)'
  local re="^O:${sid}(G:[A-Z0-9-]+)?D:(AI|AR)*P(AI|AR)*(\\(A;[A-Z]*;[A-Za-z0-9]+;;;${sid}\\))+(S:.*)?\$"
  [[ "$1" =~ $re ]]
}

# Create this run's folder and set QGA_RUN_DIR. Extra args are subfolders.
qga_create_run_dir() {
  local ns="$1" pod="$2" domain="$3"
  shift 3
  local id sub subs="" out path sddl ok_path
  QGA_RUN_DIR=""
  id=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  [ "${#id}" -eq 32 ] || { log "  ERROR: could not generate a random run ID"; return 1; }
  QGA_RUN_ID="$id" QGA_LEAVE_RUN_DIR=""
  ok_path="^[A-Za-z]:\\\\[A-Za-z0-9 ()]+\\\\bsod-run-${id}\$"
  for sub in "$@"; do subs="${subs}${subs:+,}'$sub'"; done

  # CreateDirectory(path, security) applies the ACL atomically at creation.
  out=$(qga_powershell "$ns" "$pod" "$domain" "\$ErrorActionPreference='Stop'; \
\$p=Join-Path \$env:ProgramFiles 'bsod-run-$id'; \
if (Test-Path -LiteralPath \$p) { exit 3 }; \
\$s=New-Object System.Security.AccessControl.DirectorySecurity; \
\$s.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'); \
[void][System.IO.Directory]::CreateDirectory(\$p,\$s); \
foreach (\$d in @($subs)) { [void](New-Item -ItemType Directory -Path (Join-Path \$p \$d)) }; \
Write-Output (\$p + '|' + (Get-Acl -LiteralPath \$p).Sddl)")
  # The reply can get lost although Windows created the folder (seen on Windows 11). Ask for it once more.
  if [[ ! "${out%%|*}" =~ $ok_path ]]; then
    out=$(qga_powershell "$ns" "$pod" "$domain" "\$p=Join-Path \$env:ProgramFiles 'bsod-run-$id'; \
if (Test-Path -LiteralPath \$p) { Write-Output (\$p + '|' + (Get-Acl -LiteralPath \$p).Sddl) } else { Write-Output 'MISSING' }")
  fi
  path="${out%%|*}"
  sddl="${out#*|}"
  if [[ ! "$path" =~ $ok_path ]]; then
    case "$out" in
      MISSING) log "  ERROR: Windows did not create a protected folder in Program Files"; QGA_RUN_ID="" ;;
      *) log "  ERROR: no usable reply from the guest agent about the protected folder: $(printf '%s' "${out:-empty}" | tr -d '[:cntrl:]' | cut -c1-200)"
         qga_clean_up_interrupted "$ns" "$pod" "$domain" ;;
    esac
    return 1
  fi
  if ! qga_sddl_admin_only "$sddl"; then
    log "  ERROR: $path is not restricted to SYSTEM and Administrators: $sddl"
    return 1
  fi
  QGA_RUN_DIR="$path"
  return 0
}

# Put files in the run folder and verify them.
# Usage: qga_stage_files <ns> <pod> <domain> <upload|preplaced> <local|guest-relative>...
qga_stage_files() {
  local ns="$1" pod="$2" domain="$3" mode="$4"
  shift 4
  local entry local_f rel rels="" expected="" actual="" wrong="" missing="" try
  [ -n "$QGA_RUN_DIR" ] || { log "  ERROR: no run folder"; return 1; }

  for entry in "$@"; do
    local_f="${entry%%|*}"
    rel="${entry#*|}"
    [ -f "$local_f" ] || { log "  ERROR: missing local file $local_f"; return 1; }
    expected="${expected}$(sha256sum < "$local_f" | cut -d' ' -f1) ${rel}"$'\n'
    rels="${rels}${rels:+,}'$rel'"
    if [ "$mode" = "upload" ]; then
      qga_file_write "$ns" "$pod" "$domain" "$local_f" "$QGA_RUN_DIR\\$rel" || return 1
    fi
  done

  # Pre-placed files are copied into the locked folder first and hashed there.
  # Checking them where they were found would leave time to swap them.
  if [ "$mode" = "preplaced" ]; then
    actual=$(qga_powershell "$ns" "$pod" "$domain" "\$ErrorActionPreference='Stop'; \
\$s=Join-Path \$env:ProgramFiles 'bsod-detection'; \
foreach (\$f in @($rels)) { Copy-Item -LiteralPath (Join-Path \$s \$f) -Destination (Join-Path '$QGA_RUN_DIR' \$f) }; \
Write-Output 'COPIED'")
    if [ "$actual" != "COPIED" ]; then
      log "  ERROR: the pre-placed collector is missing or incomplete in %ProgramFiles%\\bsod-detection"
      return 1
    fi
  fi

  # Just after Windows starts, PowerShell can fail without an answer (seen on Windows 11).
  # A file that is locked for a moment, for example by a virus scanner, ends the list early.
  # Only a missing answer is asked for again, never a wrong one.
  for try in 1 2 3; do
    [ "$try" -gt 1 ] && sleep 10
    actual=$(qga_powershell "$ns" "$pod" "$domain" "\$ErrorActionPreference='Stop'; \
Get-ChildItem -LiteralPath '$QGA_RUN_DIR' -Recurse -Force | Where-Object { -not \$_.PSIsContainer } | \
ForEach-Object { (Get-FileHash -LiteralPath \$_.FullName -Algorithm SHA256).Hash.ToLower() + ' ' + \$_.FullName.Substring('$QGA_RUN_DIR'.Length + 1) }")
    wrong=$(LC_ALL=C comm -23 <(printf '%s\n' "$actual" | LC_ALL=C sort) <(printf '%s' "$expected" | LC_ALL=C sort) | grep .)
    missing=$(LC_ALL=C comm -13 <(printf '%s\n' "$actual" | LC_ALL=C sort) <(printf '%s' "$expected" | LC_ALL=C sort) | cut -d' ' -f2- | paste -sd' ')
    if [ -n "$wrong" ] || [ -z "$missing" ]; then break; fi
  done
  if [ -z "$actual" ]; then
    log "  ERROR: Windows did not answer when asked to check the copied files, so nothing was run. If it has just started, try again in a few minutes"
    return 1
  fi
  if [ -z "$wrong" ] && [ -n "$missing" ]; then
    log "  ERROR: Windows could not read these copied files to check them, so nothing was run: $missing. A virus scanner may have locked them. Try again in a few minutes"
    return 1
  fi
  if [ "$(printf '%s\n' "$actual" | LC_ALL=C sort)" != "$(printf '%s' "$expected" | LC_ALL=C sort)" ]; then
    log "  ERROR: files in the guest do not match this version's SHA-256 checksums -- refusing to run them"
    return 1
  fi
  return 0
}

qga_remove_run_dir() {
  local ns="$1" pod="$2" domain="$3"
  [[ "$QGA_RUN_DIR" =~ \\bsod-run-[0-9a-f]{32}$ ]] || return 0
  if [ "$(qga_powershell "$ns" "$pod" "$domain" \
      "Remove-Item -LiteralPath '$QGA_RUN_DIR' -Recurse -Force -ErrorAction Stop; Write-Output 'REMOVED'")" != "REMOVED" ]; then
    log "  WARN: could not remove $QGA_RUN_DIR from the guest"
  fi
  QGA_RUN_DIR="" QGA_RUN_ID=""
}

# For the caller's INT/TERM trap: close the open guest file, end what this run
# still has running, and remove its folder. A file that stays open is locked.
# shellcheck disable=SC2329  # called by traps
qga_clean_up_interrupted() {
  local ns="$1" pod="$2" domain="$3"
  [ -n "${CURRENT_QGA_HANDLE:-}${QGA_RUN_ID:-}" ] || return 0
  pod=$(qga_current_pod "$ns" "$pod" "$domain")
  if [ -n "${CURRENT_QGA_HANDLE:-}" ]; then
    qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$CURRENT_QGA_HANDLE" \
      '{"execute":"guest-file-close","arguments":{"handle":$h}}')" >/dev/null
    CURRENT_QGA_HANDLE=""
  fi
  [[ "${QGA_RUN_ID:-}" =~ ^[0-9a-f]{32}$ ]] || return 0
  if [ -n "$QGA_LEAVE_RUN_DIR" ]; then
    log "  Leaving $QGA_RUN_DIR in the guest: $QGA_LEAVE_RUN_DIR. Remove it later."
    return 0
  fi
  log "  Removing this run's folder from the guest. Press Ctrl-C again to skip this."
  if [ "$(qga_powershell "$ns" "$pod" "$domain" "\$ErrorActionPreference='Stop'; \
\$p=Join-Path \$env:ProgramFiles 'bsod-run-$QGA_RUN_ID'; \
Get-CimInstance Win32_Process | Where-Object { \$_.ProcessId -ne \$PID -and \$_.CommandLine -like '*bsod-run-$QGA_RUN_ID*' } | \
ForEach-Object { Stop-Process -Id \$_.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep -Seconds 1; \
if (Test-Path -LiteralPath \$p) { Remove-Item -LiteralPath \$p -Recurse -Force }; Write-Output 'REMOVED'")" = "REMOVED" ]; then
    log "  Removed."
  else
    log "  WARN: could not remove bsod-run-$QGA_RUN_ID from Program Files in the guest. Remove it later."
  fi
  QGA_RUN_DIR="" QGA_RUN_ID=""
}

# --- closing report ---
QGA_RESULTS=()
# qga_result <group> <vm> [reason]
qga_result() { QGA_RESULTS+=("$1"$'\x1f'"${3:-}"$'\x1f'"$2"); }
# qga_group <group> <label>: one line per reason, with every VM name.
qga_group() {
  local entry group reason vm how_many
  local -A names=() count=()
  for entry in "${QGA_RESULTS[@]}"; do
    IFS=$'\x1f' read -r group reason vm <<<"$entry"
    [ "$group" = "$1" ] || continue
    reason="${reason:+ ($reason)}."   # an array key cannot be empty
    names[$reason]="${names[$reason]:-}${names[$reason]:+, }$vm"
    count[$reason]=$(( ${count[$reason]:-0} + 1 ))
  done
  [ "${#names[@]}" -gt 0 ] || return 0
  # Sort the reasons, not the output: a wrapped line must stay in order.
  while IFS= read -r reason; do
    how_many="${count[$reason]} VMs"; [ "${count[$reason]}" -eq 1 ] && how_many="1 VM"
    printf '   %s %s: %s%s\n' "$2" "$how_many" "${names[$reason]}" "${reason%.}" \
      | fold -s -w 88 | sed '2,$s/^/     /; s/ *$//'
  done < <(printf '%s\n' "${!names[@]}" | LC_ALL=C sort)
}
# Why a script cannot use this VM now, or nothing. It only reads.
# Sets QGA_NOT_USABLE, QGA_POD, QGA_DOMAIN, QGA_INFO and QGA_MODE.
# shellcheck disable=SC2034  # the caller reads them
qga_check_vm() {
  local ns="$1" vm="$2"
  QGA_NOT_USABLE="" QGA_POD="" QGA_DOMAIN="" QGA_INFO="" QGA_MODE=""
  QGA_POD=$(find_launcher_pod "$ns" "$vm")
  [ -n "$QGA_POD" ] || { QGA_NOT_USABLE="not running"; return 1; }
  QGA_DOMAIN=$(get_domain_name "$ns" "$QGA_POD")
  QGA_INFO=$(qga_guest_info "$ns" "$QGA_POD" "$QGA_DOMAIN")
  if [ -z "$(printf '%s' "$QGA_INFO" | jq -r '.return.version // empty' 2>/dev/null)" ]; then
    QGA_NOT_USABLE="guest agent not responding"; return 1
  fi
  QGA_MODE=$(qga_collection_mode "$QGA_INFO")
  case "$QGA_MODE" in
    upload|preplaced) return 0 ;;
    *) QGA_NOT_USABLE="blocked by guest-agent policy"; return 1 ;;
  esac
}
# <<< END EMBEDDED scripts/lib/qga-guest.sh <<<

# --- Determine target VMs ---
if [ -n "$VM_NAME" ]; then
  target_vms="$VM_NAME"
else
  if type get_windows_vms >/dev/null 2>&1; then
    target_vms=$(get_windows_vms "$NAMESPACE")
  else
    # R-10 (v0.19.0 unified review U-09): EMBEDDED COPY of the canonical
    # selector in shared/windows-vm-selector.json, reached only in standalone
    # mode (this script is documented as customer-shareable as a single file,
    # so it must work with neither common_bsod.sh nor the shared JSON present).
    #
    # This copy previously OMITTED the .metadata.labels["vm.kubevirt.io/template"]
    # clause, so VMs classifiable as Windows only via that top-level label were
    # silently skipped -- under-collection in exactly the deployment mode where
    # a missing VM is least likely to be noticed.
    #
    # scripts/ci/validate-windows-vm-selector.py asserts this block stays
    # byte-identical to what scripts/lib/windows-vm-selector.sh generates.
    target_vms=$(oc get vm -n "$NAMESPACE" -o json 2>/dev/null | jq -r '
      .items[]
      | select(
          (.spec.template.metadata.annotations["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.spec.template.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.metadata.labels["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.spec.template.spec.domain.features.hyperv != null)
          or (.metadata.name | test("(^|[^a-z])win(dows|web|sql|app|dc|ad|rdp|rds|srv|term|fs|print|host|share|dns|dhcp|xp)?([^a-z]|[0-9]|$)";"i"))
        )
      | .metadata.name')
  fi
fi

[ -z "$target_vms" ] && { red "No Windows VMs found in namespace $NAMESPACE"; exit 1; }

# Guest artifacts to retrieve after script execution
GUEST_ARTIFACTS=(
  "drv_list.csv"
  # N8: separate VMware-allowlist driver snapshot (collect-windows-guest-info.ps1
  # writes this so check_vmware_leftover_drivers() has real evidence to check --
  # drv_list.csv above is filtered to virtio-only device names and can never
  # contain a VMware driver, regardless of what's actually installed).
  "vmware_drv_list.csv"
  "virtio_version.txt"
  "VirtioRestartPending.json"
  "virtio_disk.txt"
  "PhantomDevices.csv"
  "PhantomNICConfig.csv"
  "firstboot.log"
  "CrashDumpConfig.json"
  "InstalledKBs.json"
  "GuestFeatures.json"
  # wave-a-spr-bcd / wave-a-vbs-evidence: nested-virt diagnostic evidence for
  # check_sapphire_rapids_nested_virt (KCS-7129650) and check_wsl_nested_virt
  # (KCS-7132519). Same wiring pattern as GuestFeatures.json above.
  "BcdHypervisorLaunchType.txt"
  "DeviceGuardStatus.json"
  "WindowsBuild.txt"
  # wave-b-win2k8: dedicated downlevel probe output (KCS-7149435), produced
  # by scripts/collect-win2k8-kb-probe.cmd on Server 2008 (NT 6.0) guests --
  # NOT by collect-windows-guest-info.ps1, which requires PowerShell 5.1,
  # unavailable on that guest OS. Consumed by check_win2k8_sha2_signing.
  "KB4474419Status.txt"
  # F-01 follow-up (v0.27.0): the in-guest I/O baseline. Written by section 7
  # of collect-windows-guest-info.ps1 and consumed by
  # insights-rules/parsers/io_limits.py. Both ends existed for a long time with
  # nothing connecting them -- the collector printed the numbers to the console
  # and this list never asked for the file.
  "io-limits.json"
  "remediation.log"
  # Issue J: present only when --remediate --export was used; qga_file_read
  # tolerates a missing guest file the same way it already does for
  # remediation.log on a non-remediation run.
  "remediation-export.reg"
  "remediation-playbook.yml"
)

# These exist only in some guests: leftover devices were found, MTV migrated the
# VM, it runs Windows Server 2008, or --remediate was used.
OPTIONAL_ARTIFACTS=" PhantomDevices.csv PhantomNICConfig.csv firstboot.log KB4474419Status.txt remediation.log remediation-export.reg remediation-playbook.yml "

# Detect OCP version once for passing to guest scripts
FLEET_OCP_VER=""
if command -v oc >/dev/null 2>&1; then
  FLEET_OCP_VER=$(oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null | cut -d. -f1-2)
fi

# --- Collect cluster-level data once (for analyze.py self-contained runs) ---
CLUSTER_DIR="$OUTPUT_DIR/pre-flight/cluster"
if [ "$DRY_RUN" -eq 0 ]; then
  ensure_dir "$CLUSTER_DIR"
  oc get clusterversion version -o json > "$CLUSTER_DIR/clusterversion.json" 2>/dev/null || true
fi

# Track nodes we've already collected to avoid re-fetching per VM
declare -A SEEN_NODES

echo "=============================================================="
echo " Guest file collection"
echo " Namespace: $NAMESPACE"
echo " OCP Version: ${FLEET_OCP_VER:-unknown}"
echo " Output: $OUTPUT_DIR"
echo " Timeout: ${QGA_TIMEOUT}s per VM"
if [ "$START_HALTED" -eq 1 ]; then
echo " Start-Halted: enabled"
fi
if [ -n "$EXPORT_FMT" ]; then
echo " Remediation export: $EXPORT_FMT (read-only, no guest mutation)"
elif [ "$REMEDIATE" -eq 1 ]; then
echo " Remediation: in-place (guest registry/service/device mutation)"
fi
echo "=============================================================="
echo ""

# --- Start halted VMs if requested ---
# STARTED_VMS_LEGACY is a parallel array to STARTED_VMS: "1" if that VM uses
# the legacy spec.running boolean instead of spec.runStrategy, "0" otherwise.
# KubeVirt's admission webhook rejects a VM spec with both running AND
# runStrategy set, so the no-virtctl fallback patch below must target
# whichever field the VM actually uses -- patching runStrategy onto a
# legacy running-based VM would be rejected by the webhook.
STARTED_VMS=()
STARTED_VMS_LEGACY=()
WOULD_START=" "   # halted VMs that a run without --dry-run would start
# Only invoked indirectly via the `trap` below; shellcheck cannot see that
# call path and flags the body as unreachable/never-invoked (SC2317/SC2329).
# shellcheck disable=SC2317,SC2329
cleanup_started_vms() {
  trap - INT TERM   # a second Ctrl-C ends the clean-up
  qga_clean_up_interrupted "$NAMESPACE" "${pod:-}" "${domain:-}"
  if [ ${#STARTED_VMS[@]} -gt 0 ]; then
    echo ""
    log "Interrupt received -- stopping ${#STARTED_VMS[@]} VM(s) started by --start-halted..."
    for i in "${!STARTED_VMS[@]}"; do
      svm="${STARTED_VMS[$i]}"
      if command -v virtctl >/dev/null 2>&1; then
        virtctl stop "$svm" -n "$NAMESPACE" 2>/dev/null
      elif [ "${STARTED_VMS_LEGACY[$i]:-0}" = "1" ]; then
        oc patch vm "$svm" -n "$NAMESPACE" --type merge -p '{"spec":{"running":false}}' 2>/dev/null
      else
        oc patch vm "$svm" -n "$NAMESPACE" --type merge -p '{"spec":{"runStrategy":"Halted"}}' 2>/dev/null
      fi
      log "  Stopped: $svm"
    done
  fi
  # v0.16.0 #11: remove qga_file_read()'s in-flight streaming temp file, if
  # any -- a Ctrl-C during a multi-minute --include-sensitive-data transfer
  # otherwise leaked the partial base64 payload under /tmp indefinitely.
  if [ -n "$CURRENT_QGA_TMPFILE" ]; then
    rm -f "$CURRENT_QGA_TMPFILE"
    log "  Removed in-flight transfer temp file: $CURRENT_QGA_TMPFILE"
  fi
  exit 130
}
trap cleanup_started_vms INT TERM
if [ "$START_HALTED" -eq 1 ]; then
  log "Identifying Halted VMs to start temporarily..."
  for vm in $target_vms; do
    run_strategy=$(oc get vm "$vm" -n "$NAMESPACE" -o jsonpath='{.spec.runStrategy}' 2>/dev/null)
    # Legacy VMs (created before runStrategy existed, or still using the
    # older field) set spec.running: false instead of spec.runStrategy --
    # matching only runStrategy=="Halted" silently skips these, leaving
    # them permanently un-started by --start-halted with no error.
    legacy_running=$(oc get vm "$vm" -n "$NAMESPACE" -o jsonpath='{.spec.running}' 2>/dev/null)
    is_halted="false"
    is_legacy="0"
    if [ "$run_strategy" = "Halted" ]; then
      is_halted="true"
    elif [ -z "$run_strategy" ] && [ "$legacy_running" = "false" ]; then
      is_halted="true"
      is_legacy="1"
    fi
    pod=$(find_launcher_pod "$NAMESPACE" "$vm")
    if [ -z "$pod" ] && [ "$is_halted" = "true" ] && [ "$DRY_RUN" -eq 1 ]; then
      WOULD_START="$WOULD_START$vm "
    elif [ -z "$pod" ] && [ "$is_halted" = "true" ]; then
      log "  Starting halted VM: $vm"
      if command -v virtctl >/dev/null 2>&1; then
        virtctl start "$vm" -n "$NAMESPACE" 2>/dev/null
      elif [ "$is_legacy" = "1" ]; then
        oc patch vm "$vm" -n "$NAMESPACE" --type merge -p '{"spec":{"running":true}}' 2>/dev/null
      else
        oc patch vm "$vm" -n "$NAMESPACE" --type merge -p '{"spec":{"runStrategy":"Always"}}' 2>/dev/null
      fi
      STARTED_VMS+=("$vm")
      STARTED_VMS_LEGACY+=("$is_legacy")
    fi
  done

  if [ ${#STARTED_VMS[@]} -gt 0 ]; then
    log "Waiting for ${#STARTED_VMS[@]} VM(s) to become ready (up to 300s)..."
    waited=0
    while [ $waited -lt 300 ]; do
      all_ready=true
      for svm in "${STARTED_VMS[@]}"; do
        pod=$(find_launcher_pod "$NAMESPACE" "$svm")
        if [ -z "$pod" ]; then
          all_ready=false
          break
        fi
        qga_ver=$(check_qga "$NAMESPACE" "$pod" "$(get_domain_name "$NAMESPACE" "$pod")")
        if [ -z "$qga_ver" ]; then
          all_ready=false
          break
        fi
      done
      if [ "$all_ready" = true ]; then
        log "  All started VMs are ready."
        break
      fi
      sleep 15
      waited=$((waited + 15))
    done
    if [ "$all_ready" != true ]; then
      amber "  WARNING: Not all started VMs became ready within 300s. Proceeding with available VMs."
    fi
  fi
fi

# Everything the collector needs: <local file>|<path inside the run folder>
STAGE_FILES=(
  "$SCRIPT_DIR/collect-windows-guest-info.ps1|collect-windows-guest-info.ps1"
  "$SCRIPT_DIR/lib/Get-StreamDriverVerdict.ps1|lib\\Get-StreamDriverVerdict.ps1"
  "$SCRIPT_DIR/lib/Export-RemediationArtifact.ps1|lib\\Export-RemediationArtifact.ps1"
  "$SCRIPT_DIR/../shared/virtio-win-thresholds.json|virtio-win-thresholds.json"
)
if [ "$DRY_RUN" -eq 0 ]; then
  for _entry in "${STAGE_FILES[@]}"; do
    if [ ! -f "${_entry%%|*}" ]; then
      red "ERROR: ${_entry%%|*} is missing. Copy the whole scripts/ and shared/ folders, not only this script."
      exit 2
    fi
  done
fi

TOTAL=0
SUCCESS=0
FAILED=0
POLICY_BLOCKED=0

for vm in $target_vms; do
  TOTAL=$((TOTAL + 1))
  if [ "$DRY_RUN" -eq 1 ]; then
    if [[ "$WOULD_START" == *" $vm "* ]]; then qga_result START "$vm"
    elif qga_check_vm "$NAMESPACE" "$vm"; then qga_result OK "$vm"
    else
      qga_result SKIP "$vm" "$QGA_NOT_USABLE"
      [[ "$QGA_MODE" == blocked:* ]] && POLICY_BLOCKED=$((POLICY_BLOCKED + 1))
    fi
    continue
  fi
  echo "--- VM: $NAMESPACE/$vm ---"

  qga_check_vm "$NAMESPACE" "$vm"
  pod="$QGA_POD" domain="$QGA_DOMAIN" guest_info="$QGA_INFO" mode="$QGA_MODE"
  if [ -n "$QGA_NOT_USABLE" ] && [ -z "$mode" ]; then
    amber "  [SKIP] $vm: $QGA_NOT_USABLE"
    qga_result SKIP "$vm" "$QGA_NOT_USABLE"
    FAILED=$((FAILED + 1))
    continue
  fi
  log "  Pod: $pod | Domain: $domain"
  qga_version=$(printf '%s' "$guest_info" | jq -r '.return.version // empty' 2>/dev/null)
  log "  QGA version: $qga_version"

  # Collect cluster-side VM/VMI specs (makes output self-contained for analyze.py)
  VM_DIR="$OUTPUT_DIR/pre-flight/vms/$NAMESPACE/$vm"
  ensure_dir "$VM_DIR"
  oc get vm "$vm" -n "$NAMESPACE" -o json > "$VM_DIR/vm.json" 2>/dev/null || true
  oc get vmi "$vm" -n "$NAMESPACE" -o json > "$VM_DIR/vmi.json" 2>/dev/null || true

  # Collect node placement and labels (deduplicated across VMs)
  vm_node=$(oc get vmi "$vm" -n "$NAMESPACE" -o jsonpath='{.status.nodeName}' 2>/dev/null)
  if [ -n "$vm_node" ] && [ -z "${SEEN_NODES[$vm_node]+_}" ]; then
    NODE_DIR="$OUTPUT_DIR/pre-flight/nodes/$vm_node"
    ensure_dir "$NODE_DIR"
    oc get node "$vm_node" -o json 2>/dev/null | \
      jq '{name: .metadata.name, labels: .metadata.labels}' > "$NODE_DIR/labels.json" 2>/dev/null || true
    SEEN_NODES[$vm_node]=1
  fi

  # The guest agent's own policy decides how the collector gets into the guest.
  case "$mode" in
    upload) ;;
    preplaced)
      log "  Uploads are blocked by guest-agent policy; using the pre-placed collector" ;;
    *)
      amber "  [BLOCKED] $vm: blocked by guest-agent policy (${mode#blocked:})"
      qga_result SKIP "$vm" "$QGA_NOT_USABLE"
      POLICY_BLOCKED=$((POLICY_BLOCKED + 1))
      FAILED=$((FAILED + 1))
      continue ;;
  esac

  if ! qga_create_run_dir "$NAMESPACE" "$pod" "$domain" lib out; then
    red "  [ERROR] Could not create a protected folder on $vm -- nothing was run"
    qga_result FAIL "$vm" "could not create a protected folder in the guest"
    FAILED=$((FAILED + 1))
    continue
  fi
  GUEST_OUT_DIR="$QGA_RUN_DIR\\out"
  if [ "$REMEDIATE" -eq 1 ] && [ -z "$EXPORT_FMT" ]; then
    # shellcheck disable=SC2034  # read by qga_clean_up_interrupted
    QGA_LEAVE_RUN_DIR="it may hold the backups needed to undo remediation"
  fi
  log "  Staging the collector in $QGA_RUN_DIR ($mode)"
  if ! qga_stage_files "$NAMESPACE" "$pod" "$domain" "$mode" "${STAGE_FILES[@]}"; then
    red "  [ERROR] Could not stage a verified collector on $vm -- nothing was run"
    qga_remove_run_dir "$NAMESPACE" "$pod" "$domain"
    qga_result FAIL "$vm" "could not copy the collector and verify it"
    FAILED=$((FAILED + 1))
    continue
  fi

  # Execute the collection script inside the guest
  log "  Executing collect-windows-guest-info.ps1 in guest (timeout: ${QGA_TIMEOUT}s)..."
  qga_args=("$QGA_POWERSHELL" "-NoProfile" "-ExecutionPolicy" "Bypass" "-NonInteractive"
    "-File" "$QGA_RUN_DIR\\collect-windows-guest-info.ps1" "-OutDir" "$GUEST_OUT_DIR")
  if [ -n "$FLEET_OCP_VER" ]; then
    qga_args+=("-OCPVersion" "$FLEET_OCP_VER")
  fi
  if [ "$INCLUDE_SENSITIVE" -eq 1 ]; then
    qga_args+=("-IncludeSensitiveData")
    log "  [SENSITIVE] IncludeSensitiveData enabled for $vm (MEMORY.DMP may be collected)"
  fi
  # Issue J: --export takes precedence and needs no --confirm-remediate --
  # validated above to be mutually exclusive-safe (it still requires
  # --remediate itself). Dual-confirm is enforced above for the in-place
  # path: -Remediate is only ever passed there when both flags are set.
  if [ -n "$EXPORT_FMT" ]; then
    qga_args+=("-Remediate" "-Export" "$EXPORT_FMT")
    log "  [EXPORT] Export mode ($EXPORT_FMT) enabled for $vm -- read-only, no guest mutation"
  elif [ "$REMEDIATE" -eq 1 ] && [ "$CONFIRM_REMEDIATE" -eq 1 ]; then
    qga_args+=("-Remediate")
    log "  [REMEDIATE] Remediation mode enabled for $vm"
  fi
  exit_code=$(qga_exec "$NAMESPACE" "$pod" "$domain" "${qga_args[@]}")
  pod=$(qga_current_pod "$NAMESPACE" "$pod" "$domain")

  if [ "$exit_code" = "ERROR: failed to start guest exec" ]; then
    red "  [FAIL] QGA exec failed on $vm"
    qga_remove_run_dir "$NAMESPACE" "$pod" "$domain"
    qga_result FAIL "$vm" "the guest agent did not run the collector"
    FAILED=$((FAILED + 1))
    continue
  fi
  if [ "$exit_code" = "TIMEOUT" ]; then
    red "  [TIMEOUT] collect-windows-guest-info.ps1 did not report completion within ${QGA_TIMEOUT}s on $vm."
    red "  [TIMEOUT] The guest process may still be running (e.g. slow CollectSystemInfo.ps1 on a large system) --"
    red "  [TIMEOUT] re-run with a larger --timeout, or check the guest directly, before assuming a hang/failure."
    red "  [TIMEOUT] Its files were left in $QGA_RUN_DIR because it may still be using them. Remove that folder later."
    QGA_RUN_DIR="" QGA_RUN_ID=""
    qga_result FAIL "$vm" "no result within ${QGA_TIMEOUT}s; try a larger --timeout"
    FAILED=$((FAILED + 1))
    continue
  fi
  if [ "$exit_code" = "RESTARTED" ]; then
    red "  [ERROR] The collector is gone: Windows or its guest agent restarted on $vm."
    if [ "$REMEDIATE" -eq 1 ]; then
      red "  [ERROR] $QGA_RUN_DIR was left in the guest: it may hold the backups of the remediation."
      QGA_RUN_DIR="" QGA_RUN_ID=""
    else
      qga_remove_run_dir "$NAMESPACE" "$pod" "$domain"
    fi
    qga_result FAIL "$vm" "Windows restarted during the collection; wait a few minutes, then collect again"
    FAILED=$((FAILED + 1))
    continue
  fi
  log "  Script exit code: $exit_code"

  # Retrieve artifacts
  DEST="$OUTPUT_DIR/pre-flight/vms/$NAMESPACE/$vm/guest"
  ensure_dir "$DEST"

  retrieved=0
  keep_reason=""
  absent=""
  # Ask once which files exist. Without an answer, try every file.
  guest_files=$(qga_powershell "$NAMESPACE" "$pod" "$domain" \
    "Get-ChildItem -LiteralPath '$GUEST_OUT_DIR' | ForEach-Object { \$_.Name }" | tr -d '\r')
  for artifact in "${GUEST_ARTIFACTS[@]}"; do
    if [ -n "$guest_files" ] && ! grep -qixF -- "$artifact" <<<"$guest_files"; then
      if [[ "$OPTIONAL_ARTIFACTS" == *" $artifact "* ]]; then
        absent="$absent${absent:+, }$artifact"
      else
        amber "  [WARN] The collector did not write $artifact. Checks that need it cannot be completed."
      fi
      continue
    fi
    guest_file="${GUEST_OUT_DIR}\\${artifact}"
    local_file="$DEST/$artifact"
    if ! qga_file_read "$NAMESPACE" "$pod" "$domain" "$guest_file" "$local_file" 2>/dev/null; then
      now=$(qga_current_pod "$NAMESPACE" "$pod" "$domain")
      [ "$now" != "$pod" ] || continue
      log "  The VM moved to another node. Reading $artifact again."
      pod="$now"
      qga_file_read "$NAMESPACE" "$pod" "$domain" "$guest_file" "$local_file" 2>/dev/null || continue
    fi
    retrieved=$((retrieved + 1))
    log "  Retrieved: $artifact"
  done

  [ -n "$absent" ] && log "  Not present, which is normal: $absent"

  # --- Size-guarded retrieval of the CollectSystemInfo.ps1 SystemInfo_*.zip bundle ---
  # This bundle is guest-resident only by default -- it is NOT in GUEST_ARTIFACTS
  # above because its name is timestamped (not a fixed filename) and, with
  # -IncludeSensitiveData, it embeds MEMORY.DMP and can be many GB. qga_file_read
  # streams over one `oc exec` per 64KB chunk and buffers the whole base64 payload
  # in memory -- safe for a few hundred MB, not safe (or fast) for a multi-GB dump.
  # We discover the bundle's actual size first and only auto-retrieve under
  # $MAX_DUMP_MB; otherwise we leave it on the guest and print a manual-retrieval
  # command (KCS-7128506 / see "Protect the data" in docs/after-a-crash.md).
  if [ "$INCLUDE_SENSITIVE" -eq 1 ]; then
    log "  Locating CollectSystemInfo.ps1 output (SystemInfo_*.zip) in $GUEST_OUT_DIR..."
    # NOTE: uses PowerShell string concatenation (+), not the "$($f.Foo)"
    # subexpression syntax -- the latter needs each inner '$' escaped
    # separately for bash, which is easy to get wrong. ShellCheck (SC2154)
    # caught an earlier draft that left one '$f' unescaped, so bash tried to
    # interpolate its own undefined $f variable instead of passing it
    # through to PowerShell literally.
    zip_info=$(qga_exec_capture "$NAMESPACE" "$pod" "$domain" "powershell.exe" \
      "-NonInteractive" "-Command" \
      "\$f = Get-ChildItem -Path '${GUEST_OUT_DIR}' -Filter 'SystemInfo_*.zip' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (\$f) { Write-Output (\$f.FullName + '|' + \$f.Length) }")
    zip_info_rc=$?
    if [ "$zip_info_rc" -eq 2 ]; then
      # rc=2 is qga_exec_capture's explicit timeout signal (distinct from
      # rc=1's "ran fine, no output" / "not found") -- see its definition.
      amber "  [TIMEOUT] SystemInfo_*.zip discovery did not complete within ${QGA_TIMEOUT}s on $vm -- guest may be"
      amber "  [TIMEOUT] slow/unresponsive. This is NOT the same as 'no dump found'; re-check manually or re-run"
      amber "  [TIMEOUT] with a larger --timeout before assuming no sensitive-data bundle exists."
    elif [ -n "${zip_info:-}" ] && [[ "$zip_info" == *"|"* ]]; then
      zip_path="${zip_info%|*}"
      zip_bytes="${zip_info##*|}"
      zip_bytes="${zip_bytes//[$'\r\n' ]/}"
      if [[ "$zip_bytes" =~ ^[0-9]+$ ]]; then
        zip_mb=$((zip_bytes / 1048576))
      else
        zip_mb=-1
      fi
      if [ "$zip_mb" -ge 0 ] && [ "$zip_mb" -le "$MAX_DUMP_MB" ]; then
        log "  Found $zip_path (${zip_mb}MB, <= ${MAX_DUMP_MB}MB threshold) -- retrieving..."
        zip_local="$DEST/SystemInfo.zip"
        if qga_file_read "$NAMESPACE" "$pod" "$domain" "$zip_path" "$zip_local" "$((MAX_DUMP_MB * 1048576))"; then
          retrieved=$((retrieved + 1))
          log "  Retrieved: SystemInfo.zip (from $zip_path)"
        else
          amber "  [WARN] Found $zip_path but retrieval failed -- retrieve it manually"
          keep_reason="it holds a diagnostic bundle that was not retrieved"
        fi
      else
        amber "  [WARN] $zip_path is ${zip_mb}MB (> ${MAX_DUMP_MB}MB threshold or unknown size) -- leaving on guest."
        keep_reason="it holds a diagnostic bundle that was not retrieved"
        amber "  [WARN] Sensitive data (may include MEMORY.DMP) remains guest-resident at $zip_path on VM $vm."
        amber "  [WARN] QGA guest-file-read cannot safely transfer a file this large (chunked over many oc exec"
        amber "  [WARN] round-trips, buffered in memory) -- there is no pod-filesystem path to 'oc cp' from, since"
        amber "  [WARN] this file lives inside the Windows guest disk, not the virt-launcher pod. Retrieve it via a"
        amber "  [WARN] path with a real bulk-transfer channel instead: RDP/console file copy, a mapped SMB/network"
        amber "  [WARN] share from inside the guest, or re-run with a larger --max-dump-mb if you accept the QGA"
        amber "  [WARN] transfer time/memory cost. Delete the guest-side copy after retrieval to avoid leaving"
        amber "  [WARN] sensitive data (MEMORY.DMP may contain guest secrets/credentials) on the VM indefinitely."
      fi
    else
      log "  No SystemInfo_*.zip found in $GUEST_OUT_DIR (CollectSystemInfo.ps1 may not have run yet, or ran to a different OutDir)."
    fi
  fi

  # Remove what this run put in the guest, unless someone still needs it.
  if [ "$REMEDIATE" -eq 1 ] && [ -z "$EXPORT_FMT" ]; then
    keep_reason="${keep_reason:+$keep_reason, and }it holds the backups needed to undo remediation"
  fi
  if [ -n "$keep_reason" ]; then
    amber "  [NOTE] Keeping $GUEST_OUT_DIR on $vm: $keep_reason."
    # shellcheck disable=SC2034  # an interrupt must not remove it either
    QGA_RUN_DIR="" QGA_RUN_ID=""
  else
    qga_remove_run_dir "$NAMESPACE" "$pod" "$domain"
  fi

  # Persist QGA metadata alongside guest artifacts
  jq -n \
    --arg ver "$qga_version" \
    --arg pod_name "$pod" \
    --arg dom "$domain" \
    --arg node "${vm_node:-}" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{qga_version:$ver, pod:$pod_name, domain:$dom, node:$node, collected_at:$ts}' \
    > "$DEST/qga_info.json" 2>/dev/null || true

  if [ $retrieved -gt 0 ]; then
    green "  [OK] Collected $retrieved artifact(s) from $vm -> $DEST"
    qga_result OK "$vm"
    SUCCESS=$((SUCCESS + 1))
  else
    amber "  [WARN] No files retrieved from $vm. If Windows restarted during the collection, collect again"
    qga_result FAIL "$vm" "no files retrieved; if Windows restarted, collect again"
    FAILED=$((FAILED + 1))
  fi
  echo ""
done

# --- Stop VMs that were started by --start-halted ---
if [ ${#STARTED_VMS[@]} -gt 0 ]; then
  log "Stopping ${#STARTED_VMS[@]} VM(s) that were started by --start-halted..."
  for i in "${!STARTED_VMS[@]}"; do
    svm="${STARTED_VMS[$i]}"
    if command -v virtctl >/dev/null 2>&1; then
      virtctl stop "$svm" -n "$NAMESPACE" 2>/dev/null
    elif [ "${STARTED_VMS_LEGACY[$i]:-0}" = "1" ]; then
      oc patch vm "$svm" -n "$NAMESPACE" --type merge -p '{"spec":{"running":false}}' 2>/dev/null
    else
      oc patch vm "$svm" -n "$NAMESPACE" --type merge -p '{"spec":{"runStrategy":"Halted"}}' 2>/dev/null
    fi
    log "  Stopped: $svm"
  done
fi

echo "=============================================================="
if [ "$DRY_RUN" -eq 1 ]; then
  echo " DRY RUN: nothing was collected"
  qga_group OK "Would collect from"
  qga_group START "Would start, collect from and stop"
  qga_group SKIP "Would skip"
else
  _line=" RESULT: collected from $SUCCESS of $TOTAL VMs"
  if [ "$FAILED" -eq 0 ]; then green "$_line"; else amber "$_line"; fi
  qga_group OK "Collected from"
  qga_group SKIP "Skipped"
  qga_group FAIL "Failed on"
  [ ${#STARTED_VMS[@]} -gt 0 ] && echo "   Started for this run and stopped again: ${STARTED_VMS[*]}"
fi
echo "=============================================================="
if [ "$POLICY_BLOCKED" -gt 0 ]; then
  echo ""
  echo "Manual collection, for guests whose agent policy blocks this script:"
  echo "  1. Using your own tools (SCCM, Group Policy, Ansible), copy these files to"
  printf '%s\n' '     C:\Program Files\bsod-detection\ in the guest, keeping this layout:'
  for _entry in "${STAGE_FILES[@]}"; do printf '       %s\n' "${_entry#*|}"; done
  echo "  2. In the guest, in an elevated PowerShell window:"
  printf '%s\n' "       cd 'C:\Program Files\bsod-detection'"
  printf '%s\n' "       .\collect-windows-guest-info.ps1 -OutDir 'C:\Program Files\bsod-detection\out' -OCPVersion ${FLEET_OCP_VER:-<x.y, for example 4.18>}"
  echo "  3. Copy the contents of the out folder to:"
  echo "       $OUTPUT_DIR/pre-flight/vms/$NAMESPACE/<vm>/guest/"
fi
echo ""
echo " NEXT STEPS"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "   1. Run it without --dry-run:"
  printf '      %q' "$0"
  for _arg in "${ORIG_ARGS[@]}"; do [ "$_arg" = "--dry-run" ] || printf ' %q' "$_arg"; done
  echo
else
  _n=0
  [ "$FAILED" -gt 0 ] && { _n=1; echo "   1. Look at the skipped and failed VMs above, then collect from them again."; }
  if [ "$SUCCESS" -gt 0 ] || [ "$FAILED" -gt 0 ]; then
    _dir=$(dirname "$0"); [ -d "$_dir/lib" ] || _dir="./scripts"   # copied on its own
    echo "   $((_n + 1)). Run the audit again. It now also reads the collected files:"
    printf '      BSOD_GUEST_EVIDENCE_DIR=%q %q/cnv-win-bsod-audit.sh %q%s\n' "$OUTPUT_DIR" "$_dir" "$NAMESPACE" "${VM_NAME:+ $VM_NAME}"
  fi
  echo "   $((_n + 2)). For a support case, attach the folder $OUTPUT_DIR."
fi

[ $FAILED -gt 0 ] && exit 1
exit 0
