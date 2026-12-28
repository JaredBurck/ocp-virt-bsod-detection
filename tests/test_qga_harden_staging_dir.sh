#!/usr/bin/env bash
#
# test_qga_harden_staging_dir.sh
# -----------------------------------------------------------------------------
# Offline tests for the security of scripts that run in Windows guests as
# SYSTEM: the locked run folder, the ACL allowlist, the SHA-256 check, and what
# happens when a customer's guest-agent policy blocks commands.
#
# A real Windows guest is still needed to prove that Windows applies the ACL
# (see "Live tests" C2-1 to C2-3 in the test plan). What is proven here is that
# nothing is executed unless the guest reports exactly the expected state.
#
# Exit code: 0 if every check passes, else 1.
# -----------------------------------------------------------------------------
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COLLECT="$REPO_ROOT/scripts/cnv-qga-fleet-collect.sh"
INSTALL="$REPO_ROOT/scripts/cnv-windows-exporter-fleet-install.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS_COUNT=0
FAIL_COUNT=0
pass() { echo "PASS: $1"; PASS_COUNT=$((PASS_COUNT+1)); }
fail() { echo "FAIL: $1"; FAIL_COUNT=$((FAIL_COUNT+1)); }

# --- (a) ACL allowlist, with vectors shared with the PowerShell version -------
log() { :; }
# shellcheck source=SCRIPTDIR/../scripts/lib/qga-guest.sh
source "$REPO_ROOT/scripts/lib/qga-guest.sh"
while IFS=$'\t' read -r name trusted sddl; do
  if qga_sddl_admin_only "$sddl"; then got=true; else got=false; fi
  if [ "$got" = "$trusted" ]; then pass "(a) SDDL: $name"
  else fail "(a) SDDL: $name should be trusted=$trusted"; fi
done < <(jq -r '.[] | [.name, .trusted, .sddl] | @tsv' "$SCRIPT_DIR/fixtures/sddl-test-vectors.json")

# --- A simulated guest ---------------------------------------------------------
# `oc` below keeps the guest's files in $GUEST and answers the guest-agent
# commands the scripts send. SCENARIO makes it misbehave.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/oc" <<'EOS'
#!/usr/bin/env bash
json="${*: -1}"
reply() { jq -cn --argjson r "$1" '{return:$r}'; }
output() { printf '%s' "$1" > "$GUEST/.stdout"; rm -f "$GUEST/.reported"; reply '{"pid":1}'; }
run_dir() { cat "$GUEST/.run_dir"; }
local_of() { p="${1#"$(run_dir)"\\}"; printf '%s/run/%s' "$GUEST" "${p//\\//}"; }
case "$*" in
  *"get pods"*) echo launcher; exit ;;
  *"virsh list"*) echo dom; exit ;;
  "get vm "*|"get vmi "*|"get node "*|"get clusterversion"*) echo '{}'; exit ;;
esac
case "$(jq -r '.execute // empty' <<<"$json" 2>/dev/null)" in
  guest-info)
    jq -cn --arg off "${DISABLED:-}" '($off | split(",")) as $o | {return:{version:"106",supported_commands:
      (["guest-exec","guest-exec-status","guest-file-open","guest-file-read","guest-file-write","guest-file-close"]
       | map(. as $n | {name:$n, enabled:(($o | index($n)) == null)}))}}' ;;
  guest-exec)
    args=$(jq -r '.arguments.arg | join(" ")' <<<"$json")
    echo "$args" >> "$GUEST/.exec_log"
    case "$args" in
      *CreateDirectory*)
        id=$(grep -oE 'bsod-run-[0-9a-f]{32}' <<<"$args" | head -1)
        printf '%s' "C:\\Program Files\\$id" > "$GUEST/.run_dir"
        mkdir -p "$GUEST/run/lib" "$GUEST/run/windows-exporter" "$GUEST/run/scripts/lib" "$GUEST/run/shared"
        sddl='O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        [[ "${SCENARIO:-}" = *foreign_acl ]] && sddl="$sddl(A;OICI;FA;;;S-1-5-21-1-2-3-1001)"
        printf '%s' "$sddl" > "$GUEST/.sddl"
        case "${SCENARIO:-}" in create_*) output ''; exit ;; esac  # Windows made it, but the reply is lost
        output "$(run_dir)|$sddl" ;;
      *MISSING*)
        case "${SCENARIO:-}" in
          create_fails) output 'MISSING' ;;
          create_silent) output '' ;;
          *) output "$(run_dir)|$(cat "$GUEST/.sddl")" ;;
        esac ;;
      *Copy-Item*)
        [ -d "$GUEST/preplaced" ] || { output ''; exit; }
        cp -r "$GUEST/preplaced/." "$GUEST/run/"; output 'COPIED' ;;
      *Get-FileHash*)
        echo x >> "$GUEST/.asked"
        [ "${SCENARIO:-}" = no_answer ] && { output ''; exit; }
        [ "${SCENARIO:-}" = late_answer ] && [ "$(wc -l < "$GUEST/.asked")" -lt 3 ] && { output ''; exit; }
        [ "${SCENARIO:-}" = tampered ] && echo '# x' >> "$(find "$GUEST/run" -name '*.ps1' | head -1)"
        [ "${SCENARIO:-}" = extra_file ] && echo x > "$GUEST/run/lib/extra.ps1"
        # A locked file ends PowerShell's list early
        lines=1000
        [ "${SCENARIO:-}" = locked ] && lines=1
        [ "${SCENARIO:-}" = locked_once ] && [ "$(wc -l < "$GUEST/.asked")" -lt 2 ] && lines=1
        output "$(cd "$GUEST/run" && find . -type f | head -n "$lines" | while read -r f; do
          printf '%s %s\r\n' "$(sha256sum < "$f" | cut -d' ' -f1)" "$(sed 's#^\./##; s#/#\\#g' <<<"$f")"; done)" ;;
      *Remove-Item*) output 'REMOVED' ;;
      *) echo "$args" >> "$GUEST/.executed"; output '' ;;
    esac ;;
  guest-exec-status)
    if [ "${SCENARIO:-}" = restart ] && tail -n 1 "$GUEST/.exec_log" | grep -q collect-windows-guest-info.ps1; then
      echo "error: unable to execute QEMU agent command 'guest-exec-status': PID lld does not exist" >&2; exit 1
    fi
    # Like the real agent, forget a result once it was reported
    if [ -e "$GUEST/.reported" ]; then
      echo "error: unable to execute QEMU agent command 'guest-exec-status': PID lld does not exist" >&2; exit 1
    fi
    touch "$GUEST/.reported"
    jq -cn --rawfile o "$GUEST/.stdout" '{return:({exited:true,exitcode:0} + (if $o == "" then {} else {"out-data":($o | @base64)} end))}' ;;
  guest-file-open)
    path=$(jq -r .arguments.path <<<"$json")
    if [ "$(jq -r .arguments.mode <<<"$json")" = w ]; then
      f=$(local_of "$path"); echo "$path" >> "$GUEST/.written"; printf '%s' "$f" > "$GUEST/.handle"; reply 7
    elif [[ "$path" == *virtio_version.txt ]]; then reply 8
    else echo '{"error":{}}'; fi ;;
  guest-file-write)
    f=$(cat "$GUEST/.handle"); jq -r '.arguments."buf-b64"' <<<"$json" | base64 -d > "$f"
    reply "{\"count\":$(wc -c < "$f")}" ;;
  guest-file-read) reply '{"count":6,"buf-b64":"MS45LjU3","eof":true}' ;;
  *) reply '{}' ;;
esac
EOS
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/sleep"
chmod +x "$WORK/bin/oc" "$WORK/bin/sleep"

run_script() {   # <script> <case> [args...]; sets OUT, RC, GUEST
  local script="$1"
  export GUEST="$WORK/$2"
  shift 2
  mkdir -p "$GUEST"
  : > "$GUEST/.executed"; : > "$GUEST/.written"; : > "$GUEST/.exec_log"
  OUT=$(PATH="$WORK/bin:$PATH" bash "$script" --namespace ns --vm win1 "$@" 2>&1)
  RC=$?
}
collect() { local c="$1"; shift; run_script "$COLLECT" "$c" --output "$WORK/$c-out" "$@"; }
executed() { [ -s "$GUEST/.executed" ]; }

# --- (b) normal collection -----------------------------------------------------
collect normal
if [ "$RC" -eq 0 ] && grep -q 'bsod-run-[0-9a-f]\{32\}\\collect-windows-guest-info.ps1' "$GUEST/.executed"; then
  pass "(b) runs the collector from this run's own folder"
else fail "(b) normal collection failed (rc=$RC): $OUT"; fi
if grep -q -- '-OutDir C:\\Program Files\\bsod-run-[0-9a-f]\{32\}\\out' "$GUEST/.executed"; then
  pass "(b) output also goes to the protected folder"
else fail "(b) wrong output folder: $(cat "$GUEST/.executed")"; fi
if [ "$(cat "$WORK/normal-out/pre-flight/vms/ns/win1/guest/virtio_version.txt" 2>/dev/null)" = "1.9.57" ]; then
  pass "(b) results are retrieved"
else fail "(b) results were not retrieved"; fi
if grep -q Remove-Item "$GUEST/.exec_log"; then pass "(b) the run folder is removed afterwards"
else fail "(b) the run folder was left behind"; fi
if grep -q 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' "$GUEST/.exec_log"; then
  pass "(b) the folder is created with its final ACL"
else fail "(b) the folder was not created with a restrictive ACL"; fi
first_run=$(cat "$GUEST/.run_dir")
collect normal --stage
if [ "$RC" -eq 0 ] && [ "$first_run" != "$(cat "$GUEST/.run_dir")" ]; then
  pass "(b) a second run works, uses a new folder, and still accepts --stage"
else fail "(b) second run: rc=$RC folder=$(cat "$GUEST/.run_dir")"; fi

# --- (c) nothing may run when verification fails --------------------------------
for scenario in create_fails create_silent create_lost_foreign_acl foreign_acl tampered extra_file no_answer locked; do
  for script in "$COLLECT" "$INSTALL"; do
    label="$scenario, $(basename "$script")"
    export SCENARIO="$scenario"
    run_script "$script" "$scenario-$(basename "$script" .sh)"
    unset SCENARIO
    if [ "$RC" -ne 0 ] && ! executed; then pass "(c) nothing runs: $label"
    else fail "(c) $label: rc=$RC executed=$(cat "$GUEST/.executed")"; fi
  done
done

SCENARIO=no_answer; export SCENARIO; collect no_answer_msg
if grep -q 'Windows did not answer' <<<"$OUT" && ! grep -q 'SHA-256' <<<"$OUT"; then
  pass "(c) no answer is not reported as wrong checksums"
else fail "(c) no_answer message: $OUT"; fi
SCENARIO=late_answer; collect late_answer
if [ "$RC" -eq 0 ] && executed; then pass "(c) a late answer is asked for again"
else fail "(c) late_answer: rc=$RC $OUT"; fi
SCENARIO=locked_once; collect locked_once
if [ "$RC" -eq 0 ] && executed; then pass "(c) an incomplete answer is asked for again"
else fail "(c) locked_once: rc=$RC $OUT"; fi
SCENARIO=locked; collect locked_msg
if grep -q 'could not read these copied files' <<<"$OUT" && ! grep -q 'SHA-256' <<<"$OUT"; then
  pass "(c) an incomplete answer is not reported as wrong checksums"
else fail "(c) locked message: $OUT"; fi
SCENARIO=tampered; collect tampered_once
if [ "$(wc -l < "$GUEST/.asked")" -eq 1 ]; then pass "(c) a wrong checksum is never asked for again"
else fail "(c) tampered files were checked $(wc -l < "$GUEST/.asked") times"; fi
unset SCENARIO

# --- (d) guest-agent policy ----------------------------------------------------
export DISABLED="guest-file-write"
collect preplaced_missing
if [ "$RC" -ne 0 ] && ! executed && grep -q 'missing or incomplete' <<<"$OUT"; then
  pass "(d) uploads blocked, nothing pre-placed: explains and runs nothing"
else fail "(d) preplaced_missing: rc=$RC $OUT"; fi

place() {
  mkdir -p "$1/lib"
  cp "$REPO_ROOT/scripts/collect-windows-guest-info.ps1" "$REPO_ROOT/shared/virtio-win-thresholds.json" "$1/"
  cp "$REPO_ROOT/scripts/lib/Get-StreamDriverVerdict.ps1" "$REPO_ROOT/scripts/lib/Export-RemediationArtifact.ps1" "$1/lib/"
}
place "$WORK/preplaced_ok/preplaced"
collect preplaced_ok
if [ "$RC" -eq 0 ] && executed && [ ! -s "$GUEST/.written" ]; then
  pass "(d) uploads blocked, valid pre-placed copy: runs without uploading"
else fail "(d) preplaced_ok: rc=$RC $OUT"; fi

place "$WORK/preplaced_bad/preplaced"
echo '# changed' >> "$WORK/preplaced_bad/preplaced/collect-windows-guest-info.ps1"
collect preplaced_bad
if [ "$RC" -ne 0 ] && ! executed && grep -q 'SHA-256' <<<"$OUT"; then
  pass "(d) a modified pre-placed copy is refused"
else fail "(d) preplaced_bad: rc=$RC $OUT"; fi

for DISABLED in guest-exec guest-file-open,guest-file-read,guest-file-write,guest-file-close; do
  export DISABLED
  collect "blocked-${DISABLED%%,*}"
  if [ "$RC" -ne 0 ] && [ ! -s "$GUEST/.exec_log" ] && grep -q 'blocked by guest-agent policy' <<<"$OUT" \
     && grep -q 'Manual collection' <<<"$OUT"; then
    pass "(d) $DISABLED blocked: sends no commands and prints manual steps"
  else fail "(d) $DISABLED blocked: rc=$RC log=$(cat "$GUEST/.exec_log") $OUT"; fi
done
unset DISABLED

# --- (e) remediation keeps its backups ------------------------------------------
collect remediate --remediate --confirm-remediate
if [ "$RC" -eq 0 ] && ! grep -q Remove-Item "$GUEST/.exec_log" && grep -q 'undo remediation' <<<"$OUT"; then
  pass "(e) in-place remediation keeps the folder that holds its backups"
else fail "(e) remediation: rc=$RC $OUT"; fi

# --- a lost reply after Windows created the folder ---
export SCENARIO=create_lost
collect create_lost
if [ "$RC" -eq 0 ] && executed; then pass "a lost reply about the run folder does not stop the collection"
else fail "a lost reply about the run folder: rc=$RC $OUT"; fi
export SCENARIO=create_silent
collect create_silent
if [ "$RC" -ne 0 ] && grep -q Remove-Item "$GUEST/.exec_log"; then pass "without any reply, the run folder is removed again"
else fail "the run folder may be left behind: rc=$RC $OUT"; fi
export SCENARIO=restart
collect restart
if [ "$RC" -ne 0 ] && grep -q 'Windows restarted during the collection' <<<"$OUT" && grep -q Remove-Item "$GUEST/.exec_log"; then
  pass "a restart of Windows during the collection is reported at once"
else fail "restart during the collection: rc=$RC $OUT"; fi
unset SCENARIO

# --- (f) exporter installer ----------------------------------------------------
run_script "$INSTALL" install
if [ "$RC" -eq 0 ] && grep -q 'bsod-run-[0-9a-f]\{32\}\\windows-exporter\\install-windows-exporter.ps1' "$GUEST/.executed" \
   && ! grep -vq 'bsod-run-' "$GUEST/.written"; then
  pass "(f) the exporter installer is staged only in the protected folder"
else fail "(f) installer: rc=$RC written=$(cat "$GUEST/.written") $OUT"; fi

PS_INSTALL="$REPO_ROOT/windows-exporter/install-windows-exporter.ps1"
# shellcheck disable=SC2016  # PowerShell text, not shell expansions
line_of() { grep -nF "$1" "$PS_INSTALL" | head -1 | cut -d: -f1; }
# shellcheck disable=SC2016
if [ "$(line_of 'Protect-GuestStagingDir -Path $exporterRoot')" -lt "$(line_of 'Invoke-WebRequest -Uri')" ] \
   && ! grep -q 'env:TEMP' "$PS_INSTALL"; then
  pass "(f) the MSI is downloaded to a folder that is already hardened, not shared temp"
else fail "(f) the MSI could be replaced between its checksum and msiexec"; fi
# Installing over a running exporter made Windows Installer restart the VM.
stop_line=$(grep -n "Stop-Service -Name 'windows_exporter'" "$PS_INSTALL" | head -1 | cut -d: -f1)
msi_line=$(grep -n 'Start-Process msiexec.exe' "$PS_INSTALL" | head -1 | cut -d: -f1)
if grep -q "^  '/norestart',$" "$PS_INSTALL" && [ -n "$stop_line" ] && [ "$stop_line" -lt "$msi_line" ]; then
  pass "(f) running the installer again cannot restart the VM"
else fail "(f) running the installer again can restart the VM"; fi
if grep -rhE '^ *msiexec /i' "$REPO_ROOT/windows-exporter/README.md" | grep -qv /norestart; then
  fail "(f) the README has an msiexec command that can restart the VM"
else pass "(f) the README's msiexec command cannot restart the VM"; fi
if ! grep -vE '^\s*#' "$PS_INSTALL" | grep 'Copy-Item' | grep -v 'Copy-Item -LiteralPath' | grep -q .; then
  pass "(f) existing files are deleted before being replaced"
else fail "(f) a file is overwritten in place"; fi

# --- (g) the scheduled SYSTEM task re-hardens its folder before writing ---------
COLLECTOR="$REPO_ROOT/windows-exporter/bsod-textfile-collector.ps1"
harden=$(grep -nF '_TEXTFILE_HARDEN_MARKER' "$COLLECTOR" | head -1 | cut -d: -f1)
write=$(grep -nE 'Move-Item|Set-Content|Out-File' "$COLLECTOR" | head -1 | cut -d: -f1)
if [ -n "$harden" ] && [ "$harden" -lt "$write" ] && grep -q 'lib.Protect-GuestStagingDir.ps1' "$COLLECTOR" \
   && grep -q 'protectDest' "$PS_INSTALL"; then
  pass "(g) scheduled collector re-hardens its folder with the shared helper before writing"
else fail "(g) scheduled collector does not re-harden before writing"; fi

# --- (h) re-running the installer can narrow the firewall rule (R-41) -----------
if grep -q 'Set-NetFirewallRule' "$PS_INSTALL" \
   && ! grep -v '^\s*#' "$PS_INSTALL" | grep -q 'leaving as-is' \
   && grep -qE 'profile: .*->|remote:  .*->' "$PS_INSTALL"; then
  pass "(h) an existing firewall rule is updated, and the change is logged"
else fail "(h) re-running the installer cannot narrow the firewall rule"; fi

echo
echo "=============================================="
echo " test_qga_harden_staging_dir.sh: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "=============================================="
[ "$FAIL_COUNT" -eq 0 ]
