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
