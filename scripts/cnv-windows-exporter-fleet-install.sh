#!/usr/bin/env bash
# cnv-windows-exporter-fleet-install.sh -- Zero-touch windows_exporter install via QEMU Guest Agent
#
# Stages windows-exporter/install-windows-exporter.ps1 (+ its dependent helper
# scripts, mirroring the repo's relative directory layout) into running
# Windows VMs via QGA guest-file-write, executes it, then runs the BSOD
# textfile collector once and restarts the service so config.yaml takes
# effect. No RDP/console access or guest-side networking config required.
#
# Prerequisites:
#   - QEMU Guest Agent installed and running inside the Windows VM
#   - oc logged in to the cluster; jq installed
#
# Usage:
#   ./cnv-windows-exporter-fleet-install.sh --namespace <ns> --vm <vm> [OPTIONS]
#   ./cnv-windows-exporter-fleet-install.sh --namespace <ns> --all-windows [OPTIONS]
#
# Output: a per-VM OK/FAIL status line to stdout plus a TSV summary
#         (see --status-file).

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

COMMON="$SCRIPT_DIR/../must-gather/collection-scripts/common_bsod.sh"
if [ -f "$COMMON" ]; then
  # shellcheck source=SCRIPTDIR/../must-gather/collection-scripts/common_bsod.sh
  source "$COMMON"
else
  log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }
  # R-10 (v0.19.0 unified review U-09): this fallback previously read
  #   oc get vm -n "$1" -o jsonpath='{.items[*].metadata.name}'
  # which applies NO Windows filter whatsoever -- it returns every VM in the
  # namespace. This script installs and executes windows_exporter inside each
  # returned guest via QGA, so in standalone mode (common_bsod.sh absent) it
  # would attempt a Windows MSI install against Linux VMs.
  #
  # Of the three Windows-selector drifts found at v0.19.0 this was the worst:
  # the other two omitted a clause, this one omitted the contract entirely.
  # Now an EMBEDDED COPY of the canonical selector in
  # shared/windows-vm-selector.json, held byte-identical by
  # scripts/ci/validate-windows-vm-selector.py.
  get_windows_vms() {
    oc get vm -n "$1" -o json 2>/dev/null | jq -r '
      .items[]
      | select(
          (.spec.template.metadata.annotations["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.spec.template.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.metadata.labels["vm.kubevirt.io/template"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.metadata.labels["vm.kubevirt.io/os"] // "" | test("windows|win2k|win10|win11|win2016|win2019|win2022|win2025|win7|win8|win81|winxp";"i"))
          or (.spec.template.spec.domain.features.hyperv != null)
          or (.metadata.name | test("(^|[^a-z])win(dows|web|sql|app|dc|ad|rdp|rds|srv|term|fs|print|host|share|dns|dhcp|xp)?([^a-z]|[0-9]|$)";"i"))
        )
      | .metadata.name'
  }
fi

# --- Defaults ---
NAMESPACE=""
VM_NAME=""
ALL_WINDOWS=0
OCP_VERSION=""
QGA_TIMEOUT=500
STATUS_FILE=""
DRY_RUN=0
WIDEN_FIREWALL=0
CONFIRM_WIDEN_FIREWALL=0
POD_NETWORK_CIDR=""

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
amber() { printf '\033[33m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }

validate_k8s_name() {
  local label="$1" value="$2"
  if [ -z "$value" ]; then return 0; fi
  if [[ ! "$value" =~ ^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$ ]]; then
    red "ERROR: invalid $label '$value' (allowed: alphanumeric, '.', '_', '-'; must start/end alphanumeric)"
    exit 2
  fi
}

# R-15 (v0.19.0 unified review U-13): POD_NETWORK_CIDR is interpolated into a
# PowerShell -Command string that runs as SYSTEM inside the guest via QGA:
#
#     Set-NetFirewallRule ... -RemoteAddress '$POD_NETWORK_CIDR'
#
# A single-quote breakout in that value therefore yields arbitrary PowerShell in
# every targeted Windows guest. VM and namespace names were already run through
# validate_k8s_name(); this one was not -- and it is the only one of the three
# that can also arrive from `oc get network.config` rather than the CLI, so
# "it's operator-supplied, they'd only hurt themselves" does not hold either.
#
# Validated STRUCTURALLY (dotted quad + prefix length, each octet 0-255, prefix
# 0-32) rather than by blocklisting quotes: an allowlist of the only shape this
# value may legitimately take cannot be bypassed by an escaping trick.
validate_cidr() {
  local label="$1" value="$2"
  if [ -z "$value" ]; then return 0; fi
  if [[ ! "$value" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
    red "ERROR: invalid $label '$value' (expected IPv4 CIDR, e.g. 10.128.0.0/14)"
    exit 2
  fi
  local ip="${value%%/*}" prefix="${value##*/}"
  local IFS=.
  local -a octets
  read -ra octets <<< "$ip"
  local o
  for o in "${octets[@]}"; do
    if [ "$o" -gt 255 ]; then
      red "ERROR: invalid $label '$value' (octet $o exceeds 255)"
      exit 2
    fi
  done
  if [ "$prefix" -gt 32 ]; then
    red "ERROR: invalid $label '$value' (prefix /$prefix exceeds /32)"
    exit 2
  fi
}

usage() {
  cat <<EOF
Usage: $0 --namespace <ns> [--vm <name> | --all-windows] [OPTIONS]

Options:
  --namespace <ns>          Target namespace (required)
  --vm <name>                Specific VM to install on
  --all-windows               Install on all running, QGA-connected Windows VMs
  --ocp-version <ver>          Passed to the installer for stream-aware bsod_virtio_driver_outdated (e.g. 4.18)
  --timeout <sec>             QGA exec timeout per command (default: 500 -- MSI download+install can take minutes)
  --status-file <path>        Write a VM<TAB>STATUS<TAB>detail TSV summary here
  --widen-firewall            After install, widen the exporter's firewall rule to -Profile Any (see below)
  --confirm-widen-firewall     Double-opt-in required alongside --widen-firewall
  --pod-network-cidr <cidr>    CIDR to scope the widened rule's -RemoteAddress to (default: auto-detected via
                               'oc get network.config cluster')
  --dry-run                   List target VMs without installing anything
  -h, --help                  Show this help

Cloned/unjoined Windows VMs on masquerade networking report NetConnectionProfile
= Public (not Private/Domain), so install-windows-exporter.ps1's default
-FirewallProfile Domain,Private rule never matches inbound Prometheus scrapes
from the pod network -- they fail with "context deadline exceeded", not
"connection refused". --widen-firewall re-scopes the rule to -Profile Any
while still restricting -RemoteAddress to the pod network CIDR, so exposure
stays bounded to cluster-internal traffic. This is a real (if scoped) increase
in network exposure, hence the explicit double opt-in -- see
windows-exporter/README.md's "Security Considerations" section before using
it against anything other than a disposable lab VM.
EOF
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --namespace|-n)         NAMESPACE="$2"; shift 2 ;;
    --vm)                   VM_NAME="$2"; shift 2 ;;
    --all-windows)          ALL_WINDOWS=1; shift ;;
    --ocp-version)          OCP_VERSION="$2"; shift 2 ;;
    --timeout)               QGA_TIMEOUT="$2"; shift 2 ;;
    --status-file)          STATUS_FILE="$2"; shift 2 ;;
    --widen-firewall)        WIDEN_FIREWALL=1; shift ;;
    --confirm-widen-firewall) CONFIRM_WIDEN_FIREWALL=1; shift ;;
    --pod-network-cidr)      POD_NETWORK_CIDR="$2"; shift 2 ;;
    --dry-run)                DRY_RUN=1; shift ;;
    -h|--help)               usage ;;
    *)                       red "Unknown option: $1"; exit 2 ;;
  esac
done

[ -z "$NAMESPACE" ] && { red "Error: --namespace is required"; usage; }
if [ -z "$VM_NAME" ] && [ "$ALL_WINDOWS" -eq 0 ]; then
  red "Error: specify --vm <name> or --all-windows"
  exit 2
fi
if [ "$WIDEN_FIREWALL" -eq 1 ] && [ "$CONFIRM_WIDEN_FIREWALL" -eq 0 ]; then
  red "ERROR: --widen-firewall requires --confirm-widen-firewall."
  red "  This widens the windows_exporter (TCP 9182) firewall rule's profile to Any"
  red "  on every targeted VM. Read the note in --help before proceeding."
  exit 2
fi

validate_k8s_name "namespace" "$NAMESPACE"
validate_k8s_name "vm" "$VM_NAME"
validate_cidr "--pod-network-cidr" "$POD_NETWORK_CIDR"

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
# shellcheck disable=SC2034  # read by the caller's INT/TERM trap
CURRENT_QGA_TMPFILE=""

# Filter on Running so a live migration does not return the wrong pod.
find_launcher_pod() {
  local ns="$1" vm="$2" pod
  pod=$(oc get pods -n "$ns" -l "kubevirt.io/domain=$vm" \
    --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
  if [ -z "$pod" ]; then
    pod=$(oc get pods -n "$ns" -l "vm.kubevirt.io/name=$vm" \
      --field-selector=status.phase=Running \
      -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
  fi
  echo "$pod"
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

# Prints the final status JSON; returns 1 on timeout.
_qga_exec_wait() {
  local ns="$1" pod="$2" domain="$3" pid="$4"
  local elapsed=0 status_cmd status_json
  status_cmd=$(jq -n --argjson pid "$pid" \
    '{"execute":"guest-exec-status","arguments":{"pid":$pid}}')
  while [ "$elapsed" -lt "$QGA_TIMEOUT" ]; do
    sleep 2
    elapsed=$((elapsed + 2))
    status_json=$(qga_cmd "$ns" "$pod" "$domain" "$status_cmd")
    if [ "$(printf '%s' "$status_json" | jq -r '.return.exited // false' 2>/dev/null)" = "true" ]; then
      printf '%s' "$status_json"
      return 0
    fi
  done
  return 1
}

# Run a guest command and print its exit code. A timeout prints TIMEOUT, so it
# can never be mistaken for a real exit code.
qga_exec() {
  local ns="$1" pod="$2" domain="$3" pid status_json
  pid=$(_qga_exec_start "$@")
  [ -z "$pid" ] && { echo "ERROR: failed to start guest exec"; return 1; }
  status_json=$(_qga_exec_wait "$ns" "$pod" "$domain" "$pid") || { echo "TIMEOUT"; return 1; }
  printf '%s' "$status_json" | jq -r '.return.exitcode // -1'
}

# Run a guest command and print its stdout.
# Returns 1 for no output or a failed start, 2 for a timeout.
qga_exec_capture() {
  local ns="$1" pod="$2" domain="$3" pid status_json out_b64
  pid=$(_qga_exec_start "$@")
  [ -z "$pid" ] && return 1
  status_json=$(_qga_exec_wait "$ns" "$pod" "$domain" "$pid") || { echo "TIMEOUT" >&2; return 2; }
  out_b64=$(printf '%s' "$status_json" | jq -r '.return."out-data" // empty')
  [ -z "$out_b64" ] && return 1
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

# Read a guest file. Every reply must be valid, so an interrupted transfer
# fails instead of looping or leaving a truncated file that looks complete.
# Usage: qga_file_read <ns> <pod> <domain> <guest-path> <local-path> [max-bytes]
# shellcheck disable=SC2317,SC2329  # not every consumer uses it
qga_file_read() {
  local ns="$1" pod="$2" domain="$3" guest_path="$4" local_path="$5"
  local max_bytes="${6:-$QGA_MAX_READ_BYTES}"
  local handle b64_tmp read_json chunk count received=0 stalled=0 rc=1
  local deadline=$((SECONDS + QGA_TRANSFER_TIMEOUT))

  handle=$(qga_cmd "$ns" "$pod" "$domain" "$(jq -n --arg p "$guest_path" \
    '{"execute":"guest-file-open","arguments":{"path":$p,"mode":"r"}}')" \
    | jq -r '.return // empty' 2>/dev/null)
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

  qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    '{"execute":"guest-file-close","arguments":{"handle":$h}}')" >/dev/null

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
  handle=$(qga_cmd "$ns" "$pod" "$domain" "$(jq -n --arg p "$guest_path" \
    '{"execute":"guest-file-open","arguments":{"path":$p,"mode":"w"}}')" \
    | jq -r '.return // empty' 2>/dev/null)
  [ -z "$handle" ] && { log "  ERROR: cannot open $guest_path for write"; return 1; }

  expected_bytes=$(wc -c < "$local_path" | tr -d ' ')
  written=$(qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    --arg b "$(base64 -w 0 < "$local_path")" \
    '{"execute":"guest-file-write","arguments":{"handle":$h,"buf-b64":$b}}')" \
    | jq -r '.return.count // empty' 2>/dev/null)

  # Close before judging the write, so a failure does not leak a guest handle.
  qga_cmd "$ns" "$pod" "$domain" "$(jq -n --argjson h "$handle" \
    '{"execute":"guest-file-close","arguments":{"handle":$h}}')" >/dev/null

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
  local id sub subs="" out path sddl
  QGA_RUN_DIR=""
  id=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  [ "${#id}" -eq 32 ] || { log "  ERROR: could not generate a random run ID"; return 1; }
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
  path="${out%%|*}"
  sddl="${out#*|}"
  if [[ ! "$path" =~ ^[A-Za-z]:\\[A-Za-z0-9\ \(\)]+\\bsod-run-${id}$ ]]; then
    log "  ERROR: could not create a protected folder in the guest"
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
  local entry local_f rel rels="" expected="" actual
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

  actual=$(qga_powershell "$ns" "$pod" "$domain" "\$ErrorActionPreference='Stop'; \
Get-ChildItem -LiteralPath '$QGA_RUN_DIR' -Recurse -Force | Where-Object { -not \$_.PSIsContainer } | \
ForEach-Object { (Get-FileHash -LiteralPath \$_.FullName -Algorithm SHA256).Hash.ToLower() + ' ' + \$_.FullName.Substring('$QGA_RUN_DIR'.Length + 1) }")
  if [ -z "$actual" ] || \
     [ "$(printf '%s\n' "$actual" | LC_ALL=C sort)" != "$(printf '%s' "$expected" | LC_ALL=C sort)" ]; then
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
  QGA_RUN_DIR=""
}
# <<< END EMBEDDED scripts/lib/qga-guest.sh <<<

# --- Determine target VMs (running + QGA-connected only) ---
if [ -n "$VM_NAME" ]; then
  candidate_vms="$VM_NAME"
else
  # R-10 follow-up: there used to be a THIRD branch here --
  #   oc get vm -n "$NAMESPACE" -o jsonpath='{.items[*].metadata.name}'
  # -- reached when get_windows_vms was undefined. Like the fallback definition
  # at the top of this file, it applied NO Windows filter and returned every VM
  # in the namespace, which this script then installs and executes a Windows MSI
  # into via QGA. It is removed rather than fixed: get_windows_vms is now always
  # defined (sourced from common_bsod.sh, or the embedded canonical selector),
  # so the branch was unreachable dead code carrying a live footgun.
  #
  # It also escaped scripts/ci/validate-windows-vm-selector.py, which matches
  # jq `select(...)` bodies -- a jsonpath one-liner has no select() to find.
  # That validator now also rejects unfiltered `oc get vm` name extraction.
  candidate_vms=$(get_windows_vms "$NAMESPACE")
fi
[ -z "$candidate_vms" ] && { red "No Windows VMs found in namespace $NAMESPACE"; exit 1; }

if [ "$WIDEN_FIREWALL" -eq 1 ] && [ -z "$POD_NETWORK_CIDR" ]; then
  POD_NETWORK_CIDR=$(oc get network.config cluster -o jsonpath='{.spec.clusterNetwork[0].cidr}' 2>/dev/null)
  if [ -z "$POD_NETWORK_CIDR" ]; then
    red "ERROR: --widen-firewall was requested but could not auto-detect the pod network CIDR."
    red "  Pass --pod-network-cidr explicitly."
    exit 2
  fi
  # Validated even though it came from the API: this is defence in depth, and
  # the value still ends up inside a PowerShell -Command string either way.
  validate_cidr "auto-detected pod network CIDR" "$POD_NETWORK_CIDR"
  log "Auto-detected pod network CIDR for firewall widening: $POD_NETWORK_CIDR"
fi

[ -n "$STATUS_FILE" ] && : > "$STATUS_FILE"

TOTAL=0
SUCCESS=0
FAILED=0
SKIPPED=0

for VM in $candidate_vms; do
  TOTAL=$((TOTAL + 1))
  echo "=== $VM: starting ==="

  if [ "$DRY_RUN" -eq 1 ]; then
    green "  [DRY-RUN] Would install windows_exporter on $VM"
    SUCCESS=$((SUCCESS + 1))
    continue
  fi

  POD=$(find_launcher_pod "$NAMESPACE" "$VM")
  if [ -z "$POD" ]; then
    amber "  [SKIP] No running virt-launcher pod for $VM"
    [ -n "$STATUS_FILE" ] && echo -e "$VM\tSKIP\tno-pod" >> "$STATUS_FILE"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi
  DOMAIN=$(get_domain_name "$NAMESPACE" "$POD")

  guest_info=$(qga_guest_info "$NAMESPACE" "$POD" "$DOMAIN")
  qga_version=$(printf '%s' "$guest_info" | jq -r '.return.version // empty' 2>/dev/null)
  if [ -z "$qga_version" ]; then
    amber "  [SKIP] QEMU Guest Agent not responding on $VM"
    [ -n "$STATUS_FILE" ] && echo -e "$VM\tSKIP\tno-qga" >> "$STATUS_FILE"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi

  mode=$(qga_collection_mode "$guest_info")
  if [ "$mode" != "upload" ]; then
    amber "  [SKIP] $VM: guest-agent policy blocks file uploads or commands. Install with your own tools instead."
    [ -n "$STATUS_FILE" ] && echo -e "$VM\tSKIP\tblocked-by-agent-policy" >> "$STATUS_FILE"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi

  # The run folder mirrors the repo layout, because the installer finds its
  # helpers relative to itself. The installer copies the scheduled collector to
  # its permanent, hardened folder.
  if ! qga_create_run_dir "$NAMESPACE" "$POD" "$DOMAIN" windows-exporter 'scripts\lib' shared \
     || ! qga_stage_files "$NAMESPACE" "$POD" "$DOMAIN" upload \
       "$REPO_DIR/windows-exporter/install-windows-exporter.ps1|windows-exporter\\install-windows-exporter.ps1" \
       "$REPO_DIR/windows-exporter/bsod-textfile-collector.ps1|windows-exporter\\bsod-textfile-collector.ps1" \
       "$REPO_DIR/scripts/lib/Protect-GuestStagingDir.ps1|scripts\\lib\\Protect-GuestStagingDir.ps1" \
       "$REPO_DIR/scripts/lib/Get-StreamDriverVerdict.ps1|scripts\\lib\\Get-StreamDriverVerdict.ps1" \
       "$REPO_DIR/shared/virtio-win-thresholds.json|shared\\virtio-win-thresholds.json"; then
    red "  [ERROR] Could not stage a verified installer on $VM -- nothing was run"
    qga_remove_run_dir "$NAMESPACE" "$POD" "$DOMAIN"
    [ -n "$STATUS_FILE" ] && echo -e "$VM\tFAIL\tstage-failed" >> "$STATUS_FILE"
    FAILED=$((FAILED + 1))
    continue
  fi

  echo "  running installer (this can take 1-3 min: MSI download + install)..."
  installer_args=("$QGA_POWERSHELL" "-NoProfile" "-ExecutionPolicy" "Bypass"
    "-File" "$QGA_RUN_DIR\\windows-exporter\\install-windows-exporter.ps1")
  if [ -n "$OCP_VERSION" ]; then
    installer_args+=("-OCPVersion" "$OCP_VERSION")
  fi
  RC=$(qga_exec "$NAMESPACE" "$POD" "$DOMAIN" "${installer_args[@]}")
  echo "  installer exit=$RC"
  if [ "$RC" = "TIMEOUT" ]; then
    amber "  [NOTE] Leaving $QGA_RUN_DIR on $VM because the installer may still be running. Remove it later."
  else
    qga_remove_run_dir "$NAMESPACE" "$POD" "$DOMAIN"
  fi

  if [ "$RC" != "0" ]; then
    red "  [FAIL] installer FAILED (exit=$RC) on $VM"
    [ -n "$STATUS_FILE" ] && echo -e "$VM\tFAIL\texit-$RC" >> "$STATUS_FILE"
    FAILED=$((FAILED + 1))
    continue
  fi

  qga_exec "$NAMESPACE" "$POD" "$DOMAIN" \
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" \
    "-NoProfile" "-ExecutionPolicy" "Bypass" "-File" "C:\\ProgramData\\windows_exporter\\bsod-textfile-collector.ps1" >/dev/null
  qga_exec "$NAMESPACE" "$POD" "$DOMAIN" \
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" \
    "-NoProfile" "-Command" "Restart-Service windows_exporter" >/dev/null

  if [ "$WIDEN_FIREWALL" -eq 1 ]; then
    fw_rc=$(qga_exec "$NAMESPACE" "$POD" "$DOMAIN" \
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" \
      "-NoProfile" "-Command" \
      "Set-NetFirewallRule -DisplayName 'windows_exporter (TCP 9182)' -Profile Any -RemoteAddress '$POD_NETWORK_CIDR'")
    if [ "$fw_rc" != "0" ]; then
      amber "  [WARN] firewall widen failed (exit=$fw_rc) on $VM -- exporter installed but may not be reachable"
    else
      log "  firewall rule widened to -Profile Any -RemoteAddress $POD_NETWORK_CIDR"
    fi
  fi

  green "  [OK] $VM: windows_exporter installed + collector run + service restarted"
  [ -n "$STATUS_FILE" ] && echo -e "$VM\tOK\t0" >> "$STATUS_FILE"
  SUCCESS=$((SUCCESS + 1))
done

echo "=============================================================="
echo " windows_exporter Fleet Install Summary"
echo "   Total VMs: $TOTAL"
echo "   Success: $SUCCESS"
echo "   Failed: $FAILED"
echo "   Skipped (no pod / no QGA): $SKIPPED"
echo "=============================================================="

[ $FAILED -gt 0 ] && exit 1
exit 0
