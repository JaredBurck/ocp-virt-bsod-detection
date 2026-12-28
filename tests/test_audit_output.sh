#!/usr/bin/env bash
# test_audit_output.sh -- the text an administrator reads: the summary of
# cnv-win-bsod-audit.sh and the table of cnv-mtv-plan-gate.sh.
#
# Runs offline against tests/mock-oc.sh.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"; cp tests/mock-oc.sh "$WORK/bin/oc"; chmod +x "$WORK/bin/oc"
export PATH="$WORK/bin:$PATH" BSOD_SKIP_MICROCODE_PROBE=1 BSOD_SKIP_PROM_QUERY=1 BSOD_OC_RETRIES=0
export BSOD_GUEST_EVIDENCE_DIR="$WORK/no evidence"

PASSED=0; FAILED=0; OUT=""
check() { local label="$1"; shift
  if "$@"; then PASSED=$((PASSED+1)); echo "PASS: $label"
  else FAILED=$((FAILED+1)); echo "FAIL: $label"; fi; }
has()   { grep -qF -- "$1" <<<"$OUT"; }
lacks() { ! grep -qF -- "$1" <<<"$OUT"; }
has_flat() { grep -qF -- "$1" <<<"$(tr -s ' \n' ' ' <<<"$OUT")"; }   # ignores line breaks
audit() { local fixture="$1"; shift
  OUT=$(MOCK_OC_FIXTURE_DIR="$fixture" scripts/cnv-win-bsod-audit.sh "$@" 2>/dev/null); RC=$?; }

F=tests/fixtures/gates

# --- a VM that MTV migrated from VMware ------------------------------------------------
BSOD_GUEST_EVIDENCE_DIR="$F/vmware-mtv-migrated/guest-evidence" audit "$F/vmware-mtv-migrated" bsod-test win2k22-good
check "MTV VM: unused VMware devices are not a crash risk" has_flat "They are not known to crash Windows."
check "MTV VM: no KCS is cited for unused devices" lacks "KCS-7132519"
check "MTV VM: unused devices have no stop code" lacks "0xD1, 0x20001"
check "MTV VM: the driver builds show the version" lacks "MTV installs drivers this way."
MTV="$WORK/mtv"; mkdir -p "$MTV"; cp -r "$F/vmware-mtv-migrated/guest-evidence/." "$MTV"
sed -i 's/100\.10[23]\.104\.29[57]00/100.85.104.20700/' "$MTV"/bsod-test/win2k22-good/guest/drv_list.csv
BSOD_GUEST_EVIDENCE_DIR="$MTV" audit "$F/vmware-mtv-migrated" bsod-test win2k22-good
check "MTV VM with unknown builds: says why the driver version is missing" has_flat "MTV installs drivers this way."
check "MTV VM: Gate 10 says to install the driver" has_flat "Gate 10: Disk driver may lack the multiqueue fix"
check "MTV VM: does not ask to collect the files again" lacks "Collect the guest files"
BSOD_GUEST_EVIDENCE_DIR="$F/vmware-drv-active/guest-evidence" audit "$F/vmware-drv-active" --json --stop-code 0x20001 bsod-test win2k22-good
check "--stop-code 0x20001 finds a running VMMemCtl, KCS-confirmed" [ "$(jq -r '[.. | objects | select(.gate? == 16 and .severity? == "FAIL") | .confidence] | unique | join(",")' <<<"$OUT")" = KCS-VALIDATED ]
BSOD_GUEST_EVIDENCE_DIR="$F/vmware-drv-other/guest-evidence" audit "$F/vmware-drv-other" --json bsod-test win2k22-good
check "another running VMware driver is general advice" [ "$(jq -r '[.. | objects | select(.gate? == 16 and .severity? == "FAIL") | .confidence] | unique | join(",")' <<<"$OUT")" = GENERAL-KNOWLEDGE ]

# --- every gate message has a title, a reason and a fix ------------------------------
# shellcheck source=SCRIPTDIR/../scripts/lib/finding-text.sh
source scripts/lib/finding-text.sh
messages() {
  python3 - <<'PY'
import glob, re
call = re.compile(r'\b(?:warn|flag|warn_strict|unknown(?:_guest|_info)?) "((?:\\.|[^"\\])*)')
direct = re.compile(r'emit_finding "(?:FAIL|WARN|UNKNOWN)" "\d+" \\\n\s*"((?:\\.|[^"\\])*)')
gate_set = re.compile(r'\bset_gate (\d+)')
for path in sorted(glob.glob("scripts/lib/gates/*.sh")) + ["scripts/cnv-win-bsod-audit.sh"]:
    text = re.sub(r'(?m)^\s*#.*$', '', open(path).read())
    gate = "0"
    for m in sorted([*gate_set.finditer(text), *call.finditer(text), *direct.finditer(text)], key=lambda m: m.start()):
        if m.re is gate_set:
            gate = m.group(1)
        elif not re.fullmatch(r"\$[A-Z_*]+|\$_lm_msg", m.group(1)):
            # Gate 6's verdict function sits in the main script, outside any gate.
            number = "6" if m.group(1).startswith("evictionStrategy=") else gate
            print(number, m.group(1).replace("\n", " "))
PY
}
total=0; missing=""; unended=""
while read -r gate msg; do
  total=$((total+1)); finding_text "$gate" "$msg"
  [[ "$FT_WHY" == *. && ( "$FT_FIX" == *. || "$FT_FIX" == *": oc "* || "$FT_FIX" == *"grep queues" ) ]] || unended="$unended  Gate $gate: $FT_FIX"$'\n'
  { [ "$FT_KNOWN" -eq 1 ] && [ -n "$FT_WHY" ] && [ -n "$FT_FIX" ]; } || missing="$missing  Gate $gate: ${msg:0:100}"$'\n'
done < <(messages)
check "gate messages were found ($total)" [ "$total" -ge 60 ]
check "every gate message has a title, a reason and a fix" [ -z "$missing" ]
[ -n "$missing" ] && printf '%s' "$missing"
check "every reason and fix is a complete sentence" [ -z "$unended" ]
[ -n "$unended" ] && printf '%s' "$unended"
finding_text 99 "a new message -- with a long explanation"
check "a message without an entry is shown, not dropped" [ "$FT_TITLE / $FT_WHY" = "a new message / with a long explanation" ]
finding_text 1 "boot disk rootdisk=sata is 'sata' -- switching directly"
check "the reason names the bus" [ "${FT_WHY%%. *}" = "The boot disk uses the sata bus" ]

# The text must follow the exact message, not only the gate.
text() { finding_text "$1" "$2"; TEXT="$FT_TITLE / $FT_WHY / $FT_FIX"; }
says() { grep -qF -- "$1" <<<"$TEXT"; }
says_not() { ! grep -qF -- "$1" <<<"$TEXT"; }
bad="virtio-win source image matches a KNOWN-BAD digest"
text 21 "$bad -- guest OS is Windows Server 2025. Fix: edit the containerDisk to reg/x@sha256:2e50."
check "Gate 21: a Server 2025 guest is named as such" says_not "is not known"
text 21 "$bad -- guest OS could not be positively identified. Fix: edit the containerDisk to reg/x@sha256:2e50."
check "Gate 21: an unknown guest OS is not called Server 2025" says "The guest OS of this VM is not known"
text 11 "storage latency 300ms/op (worst) is at or above the sustained-degradation threshold"
check "Gate 11: the lower limit is an early warning" says "Storage latency is high / "
text 11 "storage latency 2100ms/op (worst) is at or above the severe-degradation threshold"
check "Gate 11: the upper limit has its own title" says "Storage latency is severe / "
text 7 "signs of WSL/nested-virt: annotation"
check "Gate 7: a VM that was not migrated is not called migrated" says_not "Migrated VM"
text 6 "evictionStrategy=LiveMigrate (explicit) but the VMI reports LiveMigratable=False (reason: DisksNotLiveMigratable) -- x"
check "Gate 6: a VM that cannot migrate blocks the drain" says "blocks node drains"
check "Gate 6: the reason is shown" says "reason: DisksNotLiveMigratable"
STREAM_MAX=1.9.46 MULTIQUEUE_FIX_BASELINE=1.9.53 DRIVER_BASELINE=1.9.57
text 10 "virtio-blk multiqueue is on (4 vCPUs) and guest virtio-win 1.9.40 is older than 1.9.53 -- x"
check "Gate 10: names the installed driver" says "The guest has virtio-win 1.9.40."
check "Gate 10: says which version fixed the crash" says "versions before 1.9.53 can crash Windows"
# Gate 15 used to recommend 1.9.46, which Gate 10 warns about (KCS-7136486).
same_fix() {  # <stream max> <month from which images have the fixes>
  STREAM_MAX="$1" STREAM_IMAGE_FIXED="${2:-}"
  local n=0 gate msg want="Install virtio-win 1.9.57 or later from Red Hat's virtio-win ISO (KCS-7142138), then restart Windows."
  while IFS='|' read -r gate msg; do
    finding_text "$gate" "$msg"; n=$((n+1))
    [[ "$FT_FIX" == "$want"* && "$FT_FIX" != *upgrade* ]] || { echo "Gate $gate: $FT_FIX"; return 1; }
    if [ -n "${2:-}" ]; then [[ "$FT_FIX" == *"images from before $2 do not have all fixes."* && "$FT_FIX" != *"only $1"* ]]
    elif [ -n "$1" ]; then [[ "$FT_FIX" == *"own virtio-win image has only $1,"* ]]; else [[ "$FT_FIX" != *"own virtio-win image"* ]]; fi ||
      { echo "Gate $gate: $FT_FIX"; return 1; }
  done <<'MSGS'
10|virtio-blk multiqueue is on (4 vCPUs) and guest virtio-win 1.9.40 is older than 1.9.53 -- x
10|virtio-scsi multiqueue is on (4 vCPUs) and guest virtio-win 1.9.40 is older than 1.9.53 -- x
15|guest virtio-win 1.9.40 -- stream el9_4 WARN -- x
15|guest virtio-win 1.9.40 -- stream el9_6 FAIL (threshold < 1.9.53) -- x
15|guest virtio-win 1.9.20 is below the 1.9.41 floor this framework's own collection tooling requires -- x
15|guest virtio-win 1.9.20 is below the 1.9.41 floor this framework's own collection tooling requires, and older virtio-win images of stream el9_2 have only 1.9.34 -- x
22|guest virtio-win 1.9.46 comes from an older virtio-win image of stream el9_4 -- x
15|guest virtio-win 0.1.285 is a community build, not a Red Hat driver -- x
10|virtio-blk multiqueue is on (4 vCPUs) and Windows has community drivers (0.1.285) -- x
MSGS
  [ "$n" -eq 9 ]
}
check "Gates 10, 15 and 22: one driver fix, and older images lack fixes (OCP 4.18)" same_fix 1.9.46 "August 2026"
check "Gates 10, 15 and 22: one driver fix, and the image is too old (OCP 4.12)" same_fix 1.9.24
check "Gates 10, 15 and 22: one driver fix, and nothing about the image (OCP 4.19)" same_fix ""
check "the driver alert recommends the version from the shared file" \
  grep -qF "Install virtio-win $(jq -r .remediation_baseline shared/virtio-win-thresholds.json) or later" alerts/bsod-risk-guest-alerts.yaml
STREAM_MAX=1.9.46
text 10 "guest virtio-win 1.9.63 has the multiqueue fix, but the old disk driver runs until Windows restarts -- x"
check "Gate 10: a new driver that waits for a restart says so" says "starts only after a restart"
text 15 "virtio driver update to 1.9.63 is not finished -- the old driver runs until Windows restarts, for: X. Restart Windows"
check "Gate 15: a driver update that waits for a restart names the version" says "virtio-win 1.9.63 is installed"
check "Gate 15: the fix is a restart, then a new collection" says "Then collect the guest files again"
for bus in blk scsi; do
  text 10 "virtio-$bus multiqueue is on (4 vCPUs) and the guest virtio-win version is not known -- BSOD risk if it is older than 1.9.53"
  check "Gate 10: an unknown driver version is called unknown (virtio-$bus)" says "The driver version is not known."
done
unset STREAM_MAX MULTIQUEUE_FIX_BASELINE DRIVER_BASELINE

# --- the summary, with and without --summary-only --------------------------------------
audit "$F/qga-fleet-mixed" bsod-test --summary-only
check "--summary-only prints the result line" has "RESULT: 3 Windows VM(s) checked: 0 need fixes, 3 need review"
check "--summary-only prints no per-check lines" lacks "[ OK ]"
check "problems have a heading, the VMs, a reason and a fix" has "Gate 13: Guest agent is not reporting"
check "the affected VMs are named" has "VMs:    1 of 3: vm-qga-warn"
check "the same problem on several VMs is one entry" [ "$(grep -c 'Gate 4: CPU model is not pinned' <<<"$OUT")" -eq 1 ]
check "the table lists the gates of each VM" grep -qE '^ vm-qga-warn .* 4, 13$' <<<"$OUT"
check "stopped VMs are named in the next steps" has "Start these VMs if you want them fully checked: vm-qga-stopped"
check "nothing is cut off" lacks "..."
check "the collector command is ready to run" \
  has "scripts/cnv-qga-fleet-collect.sh --namespace bsod-test --all-windows --output $(printf %q "$WORK/no evidence")"
check "the rerun command repeats the options" has "scripts/cnv-win-bsod-audit.sh bsod-test --summary-only"
check "the exit code is explained" has "Exit code 0: no check failed. This does not mean the VMs are safe to migrate"
check "missing guest files are not claimed as checked" has "Checked: cluster settings only."
summary=$(sed -n '/ RESULT:/,/ABOUT THIS/p' <<<"$OUT")
audit "$F/qga-fleet-mixed" bsod-test
check "the normal output ends with the same summary" [ "$(sed -n '/ RESULT:/,/ABOUT THIS/p' <<<"$OUT" | grep -v win-bsod-audit.sh)" = "$(grep -v win-bsod-audit.sh <<<"$summary")" ]

audit "$F/bad" bsod-test --summary-only
check "a failure exits 1" [ "$RC" -eq 1 ]
check "failures have their heading with --summary-only" has "ACTION REQUIRED -- fix before migrating"
check "the exit code 1 is explained" has "Exit code 1: at least one check failed."
name=$(jq -r '(.items[0] // .).metadata.name' "$F/bad/vm.json")
audit "$F/bad" bsod-test "$name" --summary-only
check "one VM: the command names that VM" has "--namespace bsod-test --vm $name --output"
audit "$F/qga-fleet-mixed" bsod-test --summary-only --fail-on-unknown
check "--fail-on-unknown explains its exit code with --summary-only" has "EXIT 1:"

mkdir "$WORK/ocp418"; cp "$F/good/"* "$WORK/ocp418/" 2>/dev/null; echo 4.18.62 > "$WORK/ocp418/clusterversion.txt"
audit "$WORK/ocp418" bsod-test
target=$(jq -r .remediation_baseline shared/virtio-win-thresholds.json)
check "the header recommends the version with every fix" grep -qE "OCP 4.18 \(el9_4\), recommended virtio-win: $target or later$" <<<"$OUT"
check "a release with a live test gets no such note" lacks "has not been tested"
check "the header says which images are too old" has "images from before August 2026"
check "the header names the version below which drivers warn" has "Guest driver limits: WARN below $target"
check "no driver version is recommended that this OCP version lacks" lacks "virtio-win >= "
echo 4.12.40 > "$WORK/ocp418/clusterversion.txt"; audit "$WORK/ocp418" bsod-test
check "OCP 4.12: no image with the fixes is known" has "(the cluster's own image has only $(jq -r '.streams.el8_6.max' shared/virtio-win-thresholds.json))"
echo 5.7.1 > "$WORK/ocp418/clusterversion.txt"; audit "$WORK/ocp418" bsod-test
check "a release that is not in the list is named" has "this tool does not know OCP 5.7 yet. It uses the driver limits of 5.0 (el10_2)."
check "a release without a live test is named" has "has not been tested on a live OCP 5.7 cluster"
check "a release that is not in the list keeps the limits" has "FAIL below 1.9.53"

# --- a VM that waits to start is not running ---------------------------------------------
# Seen live: no node had enough memory, and the audit told the admin to install
# the guest agent and that Windows "is currently running".
mkdir "$WORK/waiting"; cp "$F/no-driver-source-running/"* "$WORK/waiting/" 2>/dev/null
echo 4.18.62 > "$WORK/waiting/clusterversion.txt"
for f in "$WORK"/waiting/vmi*.json; do
  jq '(if .items then .items[] else . end) |= (del(.status.guestOSInfo, .status.nodeName) | .status.phase = "Scheduling"
    | .status.conditions = [{type: "PodScheduled", status: "False", reason: "Unschedulable",
        message: "0/6 nodes are available: 3 Insufficient memory. preemption: 0/6 nodes are available."}])' "$f" > "$WORK/x" && mv "$WORK/x" "$f"
done
audit "$WORK/waiting" bsod-test --verbose
check "waiting VM: not told to install the guest agent" lacks "QGA not reporting"
check "waiting VM: not described as running" lacks "currently running"
check "waiting VM: no missing-node complaint" lacks "has no collected CPU/kernel data"
check "waiting VM: live migration is skipped, not unknown" lacks "exposes no LiveMigratable condition"
check "waiting VM: the summary says why it does not start" has "3 Insufficient memory."
check "waiting VM: and what to do" has "Free up memory on the nodes or add a node"
check "waiting VM: checks that need a running VM are listed as skipped" has "Gate 24 (host kernel fix): 1 of 1"

# --- OS label and OS annotation: one message for each combination -----------------------
os_vm() {   # <dir> <jq that adds the label, the annotation, both or none>
  mkdir -p "$WORK/$1"; cp "$F/good/nodes.json" "$WORK/$1/"
  jq 'def bare: del(.metadata.labels, .spec.template.metadata.labels, .spec.template.metadata.annotations,
        .spec.template.spec.domain.features.hyperv) | .metadata.name = "db-01";
      if .items then .items |= map(bare | '"$2"') else bare | '"$2"' end' "$F/good/vm.json" > "$WORK/$1/vm.json"
  audit "$WORK/$1" bsod-test db-01 "${@:3}"
}
label='.metadata.labels["vm.kubevirt.io/os"]="windows2k22"'
template_label='.spec.template.metadata.labels["vm.kubevirt.io/template"]="windows2k22-server-large"'
annotation='.spec.template.metadata.annotations["vm.kubevirt.io/os"]="windows2k22"'
both="VM has no OS label and no OS annotation"; only_label="VM has an OS label but no OS annotation"; only_annotation="VM has an OS annotation but no OS label"
os_vm none .
check "no OS label, no annotation: says so" has "$both"
check "no OS label, no annotation: recommends both" has_flat "Add both"
os_vm looks '.spec.template.spec.domain.features.hyperv = {}'
check "no OS label, no annotation, looks like Windows: the same message" has "$both"
os_vm label "$label"
check "OS label only: says so" has "$only_label"
os_vm template "$template_label"
check "template label only: counts as a label" has "$only_label"
os_vm annotation "$annotation" --json
check "OS annotation only: is not a finding" jq -e '[.vms[].findings[] | select(.gate == "0" and .severity != "OK")] == []' <<<"$OUT"
os_vm annotation "$annotation"
check "OS annotation only: says so" has "$only_annotation"
os_vm complete "$label | $annotation"
check "OS label and annotation: no message" lacks " OS label"

# --- default output is short, --verbose has everything ------------------------------------
audit "$F/qga-fleet-mixed" bsod-test
check "default: no lines for passed checks" lacks "[ OK ]"
check "default: a problem is one short line" has "  [WARN] Gate 13: Guest agent is not reporting"
check "default: passed checks are counted" grep -qE '── vm-qga-ok \[.*\]: 1 WARN, [0-9]+ passed ──' <<<"$OUT"
check "default: no raw details" lacks "model=virtio"
check "default: skipped checks are not counted as passed" grep -qE '── vm-qga-stopped .* 1 WARN, [0-9]+ passed, 4 skipped \(VM is not running\) ──' <<<"$OUT"
check "default: says how to see everything" has "add --verbose"
audit "$F/qga-fleet-mixed" bsod-test --verbose
check "--verbose: passed checks and full messages" has "[ OK ] QGA reporting guest OS"
finding_text 9 "AMD cluster + arch-capabilities NOT disabled in VM CPU features"
check "Gate 9 names the preferred fix" grep -q KB5060829 <<<"$FT_FIX"

# Many VMs, long names.
mkdir "$WORK/many"; cp "$F/good/"* "$WORK/many/" 2>/dev/null
long=a-windows-server-with-a-very-long-name-that-must-stay-readable
jq --arg long "$long" '(.items[0] // .) as $v | {items: [range(12) as $i | $v | .metadata.name = "\($long)-\($i)"]}' \
  "$F/good/vm.json" > "$WORK/many/vms.json"
audit "$WORK/many" bsod-test --summary-only
check "long VM names stay whole" has " $long-11 "
check "long lists show 10 VMs and count the rest" grep -q 'and 2 more' <<<"$(tr -s ' \n' ' ' <<<"$OUT")"

audit "$F/qga-fleet-mixed" bsod-test --json
check "--json has title, why and fix beside the message" \
  jq -e '[.vms[].findings[] | select((.title | length) > 0 and (.why | length) > 0 and (.fix | length) > 0 and (.message | length) > 0)] | length > 5' <<<"$OUT" >/dev/null

lacks_call() { ! grep -qE -- "$1" "$CALLS"; }

# --- the migration plan report ---------------------------------------------------------
# A stand-in for the audit: win1 fails, win3 cannot be audited, rhel1 is not Windows.
cat > "$WORK/audit" <<'STUB'
#!/bin/bash
for vm; do :; done
echo "$*" >> "$CALLS"
case "$*" in
  *--cluster-scope-only*--verbose*|*--verbose*--cluster-scope-only*)
    printf '============ CLUSTER-SCOPE CHECKS ============\n  [ OK ] a cluster check that passed\n============ END CLUSTER-SCOPE CHECKS ============\n'; exit 0 ;;
  *--cluster-scope-only*)
    echo '{"ocp_version":"4.18","stream":"el9_4","newest_virtio_win":"1.9.46","cluster_scope":{"fail_count":0,"warn_count":1,"unknown_count":0,
      "findings":[{"severity":"WARN","gate":12,"title":"A cluster problem","why":"","fix":"Fix the cluster.","message":"m"}]},"vms":[],"summary":{}}'; exit 0 ;;
  *--verbose*) printf 'header\n############# VM: ns/%s #############\n  [ OK ] a check that passed on %s\n── %s ──\nfooter\n' "$vm" "$vm" "$vm"; exit 0 ;;
esac
case "$vm" in
  win3) echo "connection lost" >&2; exit 2 ;;
  rhel1) echo '{"summary":{},"vms":[],"not_applicable_vms":[{"name":"rhel1","os_hint":"rhel9"}]}'; exit 0 ;;
esac
[ "$vm" = win1 ] && f=1 || f=0
jq -n --arg vm "$vm" --argjson f "$f" '{summary: {}, vms: [{name: $vm, running: true, fail_count: $f, warn_count: 1, unassessed_count: 1, assessed_count: 2,
  findings: ([{severity: "WARN", gate: 6, title: "A shared warning", why: "Because.", fix: "Change it.", message: "warn message"},
    {severity: "UNKNOWN", gate: 15, title: "Driver version is not known", why: "", fix: "Collect files.", message: "unknown message"}]
    + (if $f == 1 then [{severity: "FAIL", gate: 1, title: "A short title that says what is wrong and is longer than sixty characters", why: "", fix: "Do this.", kcs: "1", stop_code: "0x7B", message: "The full message"}] else [] end))}]}'
exit "$f"
STUB
chmod +x "$WORK/audit"
export CALLS="$WORK/calls"; : > "$CALLS"
mkdir -p "$WORK/planbin" "$WORK/planjson"
cp tests/stub-oc-fleet.sh "$WORK/planbin/oc"; chmod +x "$WORK/planbin/oc"
mkplan() { jq -n --arg n "$1" '{metadata:{name:$n},spec:{targetNamespace:"ns",vms:($ARGS.positional|map({name:.}))}}' --args "${@:2}" > "$WORK/planjson/$1.json"; }
plan_run() {   # <script> <args...>
  OUT=$(PATH="$WORK/planbin:$PATH" STUB_PLAN_NAMES="${PLANS:-p}" STUB_PLAN_DIR="$WORK/planjson" STUB_MISSING_VMS="win4" \
    BSOD_CHECK_CMD="$WORK/audit" timeout 20 "$@" 2>/dev/null); RC=$?
}
mkplan p win1 "$long" win3 win4 rhel1
plan_run scripts/cnv-mtv-plan-gate.sh p mtv-ns --json "$WORK/plan.json"
first() { grep -nF -- "$1" <<<"$OUT" | head -1 | cut -d: -f1; }
check "plan: a failing plan exits 1" [ "$RC" -eq 1 ]
check "plan: the result comes before the table and the problems" \
  [ "$(first 'RESULT: BLOCKED')" -lt "$(first 'GATES TO REVIEW')" ]
check "plan: counts only VMs that were checked" has "RESULT: BLOCKED. 2 VMs checked: 1 needs fixes, 1 needs review"
check "plan: the table keeps the VM name whole and lists its gates" grep -qE "^ $long +WARN +0 +1 +1 +6$" <<<"$OUT"
check "plan: every problem is shown, not only the first" has "Gate 6: A shared warning"
check "plan: lists the VMs of a problem" has_flat "VMs: 2 of 2: win1, $long"
check "plan: shows the whole title" has "Gate 1: A short title that says what is wrong and is longer than sixty characters"
check "plan: says how to fix it" has "Fix:    Do this."
check "plan: the cluster problem is shown once" [ "$(grep -c 'A cluster problem' <<<"$OUT")" -eq 1 ]
check "plan: says which OCP and virtio-win versions apply" has "OCP 4.18 (el9_4), virtio-win in the cluster image: 1.9.46"
check "plan: says why an audit did not finish" has "connection lost"
check "plan: a VM that is not imported yet has its own section" has "NOT IMPORTED YET"
check "plan: a Linux VM is listed as not Windows" has "NOT WINDOWS"
check "plan: collects files from the checked VMs of this plan only" has "for vm in win1 $long; do"
check "plan: gives the command to run it again" has "scripts/cnv-mtv-plan-gate.sh p mtv-ns"
check "plan: mentions --verbose" has "add --verbose"
check "plan: passed checks are hidden by default" lacks "a check that passed"
check "plan: the JSON keeps the full message" [ "$(jq -r '.vms[0].detail' "$WORK/plan.json")" = "The full message" ]
check "plan: the JSON lists the findings of each VM" [ "$(jq '.vms[0].findings | length' "$WORK/plan.json")" -eq 3 ]
short=$(jq -Sc . "$WORK/plan.json")
plan_run scripts/cnv-mtv-plan-gate.sh p mtv-ns --verbose --json "$WORK/plan.json"
check "plan --verbose: shows passed checks of each VM" has "a check that passed on win1"
check "plan --verbose: shows passed cluster checks" has "a cluster check that passed"
check "plan --verbose: still shows the summary" has "RESULT: BLOCKED"
check "plan --verbose: the result and exit code are the same" [ "$RC/$(jq -Sc . "$WORK/plan.json")" = "1/$short" ]
check "plan --help: lists --verbose" grep -q -- --verbose <<<"$(scripts/cnv-mtv-plan-gate.sh --help)"

# --- the fleet report ------------------------------------------------------------------
wave=a-migration-wave-with-a-long-name
mkplan "$wave" win2; mkplan empty
PLANS="p $wave empty" plan_run scripts/cnv-mtv-fleet-readiness.sh mtv-ns
check "fleet: a blocked wave exits 1" [ "$RC" -eq 1 ]
check "fleet: the result comes before the table" [ "$(first 'RESULT: BLOCKED')" -lt "$(first 'PLANS')" ]
check "fleet: wave names stay whole" grep -qE "^ $wave +$wave +1 +0 +1 +0 +0 +0 +REVIEW$" <<<"$OUT"
check "fleet: says what blocks a wave" has_flat "Gate 1: A short title that says what is wrong and is longer than sixty characters (1 VM)"
check "fleet: says when an audit did not finish" has "The audit did not finish (1 VM)"
check "fleet: says why a plan could not be checked" has "Plan lists no VMs"
check "fleet: gives the command for the details" has "scripts/cnv-mtv-plan-gate.sh $wave mtv-ns"
check "fleet: the full plan reports are hidden by default" lacks "MTV plan check"
PLANS="p $wave" plan_run scripts/cnv-mtv-fleet-readiness.sh mtv-ns --verbose
check "fleet --verbose: adds the report of each plan" [ "$(grep -c 'MTV plan check' <<<"$OUT")" -eq 2 ]
check "fleet --verbose: the exit code is the same" [ "$RC" -eq 1 ]

# --- the collector and the exporter installer ------------------------------------------
# win-a runs, win-b has no agent, win-c is stopped, win-d blocks commands.
cat > "$WORK/planbin/oc" <<'STUB'
#!/bin/bash
echo "$*" >> "$CALLS"
case "$*" in
  "get vm -n ns -o json") echo '{"items":[{"metadata":{"name":"win-a"}},{"metadata":{"name":"win-b"}},{"metadata":{"name":"win-c"}},{"metadata":{"name":"win-d"}}]}' ;;
  "get vm win-c "*runStrategy*) echo Halted ;;
  "get pods "*win-c*) ;;
  "get pods "*) sed 's/.*=\(win-[a-z]\).*/pod-\1/' <<<"$*" ;;
  *"virsh list"*) echo dom ;;
  *pod-win-a*guest-info*) echo '{"return":{"version":"9"}}' ;;
  *pod-win-d*guest-info*) echo '{"return":{"version":"9","supported_commands":[{"name":"guest-exec","enabled":false}]}}' ;;
  "get clusterversion "*jsonpath*) echo 4.18.1 ;;
esac
STUB
for script in cnv-qga-fleet-collect.sh cnv-windows-exporter-fleet-install.sh; do
  : > "$CALLS"
  extra=(); [ "$script" = cnv-qga-fleet-collect.sh ] && extra=(--output "$WORK/dry" --start-halted --confirm-start-halted)
  plan_run "scripts/$script" --namespace ns --all-windows --dry-run "${extra[@]}"
  check "$script --dry-run: exits 0" [ "$RC" -eq 0 ]
  check "$script --dry-run: says nothing was done" has "DRY RUN: nothing was"
  check "$script --dry-run: does not claim success" lacks "Success"
  check "$script --dry-run: names the VM it would use" grep -qE "Would (collect from|install on) 1 VM: win-a$" <<<"$OUT"
  check "$script --dry-run: names a VM without guest agent" has "win-b (guest agent not responding)"
  check "$script --dry-run: names a VM whose agent blocks it" grep -q "win-d (blocked by guest-agent policy" <<<"$OUT"
  check "$script --dry-run: gives the real command" grep -qE "$script --namespace ns --all-windows" <<<"$OUT"
  check "$script --dry-run: changes nothing" lacks_call "patch|guest-exec|guest-file"
done
plan_run scripts/cnv-windows-exporter-fleet-install.sh --namespace ns --vm win-c --dry-run
check "installer --dry-run: names a stopped VM" has "win-c (not running)"
plan_run scripts/cnv-qga-fleet-collect.sh --namespace ns --vm win-c --dry-run --output "$WORK/dry"
check "collector --dry-run: names a stopped VM" has "win-c (not running)"
check "collector --dry-run: writes no files" [ ! -e "$WORK/dry" ]
plan_run scripts/cnv-qga-fleet-collect.sh --namespace ns --all-windows --output "$WORK/real"
check "collector: a run with skipped VMs exits 1" [ "$RC" -eq 1 ]
check "collector: says how many VMs worked" has "RESULT: collected from 0 of 4 VMs"
check "collector: gives the reason for each VM" has "win-c (not running)"
check "collector: leads back to the audit" has "cnv-win-bsod-audit.sh ns"
check "collector: does not send customers to analyze.py" lacks "analyze.py"

# VMs where the scripts work. The guest-agent library is replaced by stand-ins that
# say which files the collector wrote and which of them can be read. $INTERRUPT_AT
# interrupts at that point, with TERM: background jobs ignore INT.
cat > "$WORK/stand-ins" <<'STUB'
interrupt() { [ "${INTERRUPT_AT:-}" = "$1" ] && kill -TERM "$$"; return 0; }
qga_powershell() {
  echo "powershell $4" >> "$CALLS"
  case "$4" in
    *Get-ChildItem*) printf '%b' "$GUEST_FILES" ;;
    *Get-NetConnectionProfile*) echo "$FIREWALL" ;;
    *) echo REMOVED ;;
  esac
}
qga_create_run_dir() { QGA_RUN_ID=0123456789abcdef0123456789abcdef; interrupt create; QGA_RUN_DIR="C:\\Program Files\\bsod-run-$QGA_RUN_ID"; }
qga_stage_files() { :; }
qga_exec() { interrupt "exec"; echo 0; }
qga_file_read() {
  echo "read $4" >> "$CALLS"
  case "$4" in *virtio_disk.txt) CURRENT_QGA_HANDLE=77; interrupt read; CURRENT_QGA_HANDLE="" ;; esac
  case "$4" in *virtio_version.txt|*PhantomDevices.csv) log "  WARN: cannot open $4"; return 1 ;; esac
  case "$GUEST_FILES" in *"${4##*\\}"*) echo data > "$5" ;; *) log "  WARN: cannot open $4"; return 1 ;; esac
}
STUB
with_stand_ins() {   # <script> <copy>
  sed -e 's/^qga_\(file_read\|powershell\|create_run_dir\|stage_files\|exec\)() {$/_unused_\1() {/' \
    -e "/^# <<< END EMBEDDED/r $WORK/stand-ins" -e "s#^SCRIPT_DIR=.*#SCRIPT_DIR='$PWD/scripts'#" "$1" > "$2"
}
with_stand_ins scripts/cnv-qga-fleet-collect.sh "$WORK/collect.sh"
with_stand_ins scripts/cnv-windows-exporter-fleet-install.sh "$WORK/install.sh"
export GUEST_FILES="" FIREWALL="" INTERRUPT_AT=""
always='drv_list.csv\r\nvmware_drv_list.csv\r\nvirtio_disk.txt\r\nCrashDumpConfig.json\r\nInstalledKBs.json\r\nGuestFeatures.json\r\nBcdHypervisorLaunchType.txt\r\nDeviceGuardStatus.json\r\nWindowsBuild.txt\r\nio-limits.json'
collect() { : > "$CALLS"; GUEST_FILES="$1" plan_run bash "$WORK/collect.sh" --namespace ns --vm win-a --output "$WORK/ok"; }
collect "$always\r\nvirtio_version.txt"
check "collector: a VM that works is reported" has "Collected from 1 VM: win-a"
check "collector: a file that exists but cannot be read is a warning" has "WARN: cannot open C:\Program Files\bsod-run-0123456789abcdef0123456789abcdef\out\virtio_version.txt"
check "collector: files that often do not exist are not a warning" [ "$(grep -c 'cannot open' <<<"$OUT")" -eq 1 ]
check "collector: ... and are named once" has_flat "Not present, which is normal: PhantomDevices.csv, PhantomNICConfig.csv, firstboot.log"
check "collector: ... and are not requested" lacks_call "remediation.log"
collect "$always"
check "collector: a missing file that matters is a warning" has "[WARN] The collector did not write virtio_version.txt"
collect ""
check "collector: without a file list, it still tries every file" grep -q "read .*remediation.log" "$CALLS"


# --- interrupted runs --------------------------------------------------------------------
removes='powershell .*bsod-run-0123456789abcdef0123456789abcdef.*Remove-Item'
for at in create read; do
  INTERRUPT_AT="$at" collect "$always"
  check "collector, Ctrl-C at $at: exits 130" [ "$RC" -eq 130 ]
  check "collector, Ctrl-C at $at: removes its folder from the VM" grep -qE "$removes" "$CALLS"
done
check "collector, Ctrl-C at read: closes the open guest file" grep -q 'guest-file-close.*77' <<<"$(tr -d ' \n' < "$CALLS")"
: > "$CALLS"
GUEST_FILES="$always" INTERRUPT_AT=read plan_run bash "$WORK/collect.sh" --namespace ns --vm win-a --output "$WORK/ok" --remediate --confirm-remediate
check "collector, Ctrl-C after --remediate: keeps the backups" lacks_call "Remove-Item"
check "collector, Ctrl-C after --remediate: says where they are" has 'bsod-run-0123456789abcdef0123456789abcdef'
install() { : > "$CALLS"; plan_run bash "$WORK/install.sh" --namespace ns --vm win-a; }
INTERRUPT_AT=create install
check "installer, Ctrl-C before it runs: removes its folder from the VM" grep -qE "$removes" "$CALLS"
check "installer, Ctrl-C before it runs: exits 130" [ "$RC" -eq 130 ]

# A real Ctrl-C reaches every process of the terminal. Send one while the guest
# agent is opening a file: the script must still learn the handle and close it.
cat > "$WORK/open-test" <<'STUB'
log() { :; }
oc() { case "$*" in *guest-file-open*) touch "$WORK/opening"; sleep 1; echo '{"return":77}' ;; *guest-file-close*) echo "close $*" >> "$CALLS" ;; esac; }
timeout() { shift; "$@"; }
source scripts/lib/qga-guest.sh
trap 'qga_clean_up_interrupted ns pod dom; exit 130' INT
qga_file_read ns pod dom 'C:\x' "$WORK/x"
STUB
: > "$CALLS"; rm -f "$WORK/opening"
export WORK; python3 - "$WORK/open-test" "$WORK/opening" <<'PY'
import os, signal, subprocess, sys, time
p = subprocess.Popen(["bash", sys.argv[1]], start_new_session=True,
                     preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
for _ in range(100):
    if os.path.exists(sys.argv[2]): break
    time.sleep(0.05)
os.killpg(p.pid, signal.SIGINT)
p.wait(timeout=20)
PY
check "Ctrl-C while the guest opens a file: the file is closed again" grep -q 'close .*77' <<<"$(tr '\n' ' ' < "$CALLS")"

# --- can Prometheus reach the exporter? ------------------------------------------------
# C sorts leading spaces first, which used to print a wrapped line upside down.
export LC_ALL=C; FIREWALL="blocked:Public" install; unset LC_ALL
check "installer: a blocked port is not a failed install" [ "$RC" -eq 0 ]
check "installer: says that the firewall blocks Prometheus" has_flat "the Windows firewall blocks Prometheus on 1 VM: win-a (network profile Public)"
check "installer: gives the command that opens the port" has "install.sh --namespace ns --vm win-a --widen-firewall --confirm-widen-firewall"
FIREWALL="open" install
check "installer: no firewall warning when the port is open" lacks "blocks Prometheus"
FIREWALL="" install
check "installer: says so when the firewall could not be checked" has "Could not check the Windows firewall"

echo "test_audit_output.sh: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
