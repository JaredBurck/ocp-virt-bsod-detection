#!/usr/bin/env bash
#
# test_mtv_hook.sh -- the MTV hook and the source VM check (C3), against sample
# workload.yml files for each MTV version. No cluster needed.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
REPO="$PWD"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PASSED=0 FAILED=0
check() {  # check <description> <command...>
  local desc="$1"; shift
  if "$@"; then echo "PASS: $desc"; PASSED=$((PASSED + 1))
  else echo "FAIL: $desc"; tail -12 <<<"${OUT:-}"; FAILED=$((FAILED + 1)); fi
}
has() { grep -qF -- "$1" <<<"$OUT"; }
lacks() { ! has "$1"; }
rc_is() { [ "$RC" -eq "$1" ]; }

mkdir -p "$WORK/bin" "$WORK/hook" "$WORK/amd" "$WORK/intel"
# The MTV provider lookup and the PostHook's label lookup, then the shared mock.
cat > "$WORK/bin/oc" <<STUB
#!/usr/bin/env bash
case "\$*" in
  *provider.forklift*) [ -n "\${PROVIDER_DENIED:-}" ] && { echo Forbidden >&2; exit 1; }; printf '%s' "\${PROVIDER_URL:-}"; exit 0 ;;
  *vmID=*) echo "\$*" > "$WORK/lookup"; printf 'app01-new'; exit 0 ;;
esac
exec bash "$REPO/tests/mock-oc.sh" "\$@"
STUB
chmod +x "$WORK/bin/oc"
cp tests/fixtures/gates/amd-milan/* "$WORK/amd/"; cp tests/fixtures/gates/good/* "$WORK/intel/"
echo 4.18.62 | tee "$WORK/amd/clusterversion.txt" > "$WORK/intel/clusterversion.txt"
echo '{"items":[{"spec":{"configuration":{"vmRolloutStrategy":"LiveUpdate"}},"status":{"operatorVersion":"v1.8.4"}}]}' |
  tee "$WORK/amd/kubevirt.json" > "$WORK/intel/kubevirt.json"

# hook <workload> <plan> <settings> -- run the hook the way MTV does. Sets OUT, RC.
hook() {
  cp "$1" "$WORK/hook/workload.yml"; cp "$2" "$WORK/hook/plan.yml"
  printf '%s' "$3" > "$WORK/hook/playbook.yml"
  OUT=$(PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/${CLUSTER:-amd}" MOCK_OC_FAIL_PATTERN="${DENY:-}" BSOD_OC_RETRIES=0 \
    BSOD_SKIP_PROM_QUERY=1 BSOD_SKIP_MICROCODE_PROBE=1 BSOD_HOOK_DIR="$WORK/hook" BSOD_SCRIPTS_DIR="$REPO/scripts" \
    BSOD_HOOK_HOME="$WORK" scripts/cnv-mtv-hook.sh ansible-runner run /tmp/runner -p /tmp/hook/playbook.yml 2>&1)
  RC=$?
}
# edit <workload> <key> <value> -- a copy with one VM setting changed, or removed if "-"
edit() {
  python3 - "$1" "$2" "$3" "$WORK/edited.yml" <<'PY'
import sys, yaml
src, key, value, out = sys.argv[1:]
data = yaml.safe_load(open(src))
target = data["vm"] if "vm" in data else data
if value == "-":
    target.pop(key, None)
else:
    target[key] = yaml.safe_load(value)
yaml.safe_dump(data, open(out, "w"))
PY
}
FX=tests/fixtures/mtv
VMP="$FX/plan-vmware.yml"

# --- VMware, every format MTV uses --------------------------------------------------
# 2.10 writes the same VM fields as 2.9, and 5.0 the same as 2.12.
for v in 2.8 2.9 2.11 2.12; do
  hook "$FX/vmware-$v.yml" "$VMP" ""
  check "VMware $v: Server 2025 to AMD hosts is blocked (0x5D)" rc_is 1
  check "VMware $v: the reason is shown" has "KCS-7125237"
  CLUSTER=intel hook "$FX/vmware-$v.yml" "$VMP" ""
  check "VMware $v: Server 2025 to Intel hosts passes" rc_is 0
  check "VMware $v: no finding on a good VM" has "Result: PASS"
done
hook "$FX/vmware-2.10-captured.yml" "$VMP" ""
check "VMware 2.10, captured from a migration: the guest ID is read as Server 2022, which passes" rc_is 0
check "VMware 2.10, captured: no finding, nothing missing" has "Result: PASS"
check "VMware 2.10, captured: every setting is there" lacks "Not available"
hook "$FX/vmware-2.8.yml" "$VMP" ""
check "VMware 2.8: a setting this version lacks is named" has "Not available in this MTV version: guest OS reported by VMware Tools"
hook "$FX/vmware-2.9.yml" "$VMP" ""
check "each finding has a fix" has "Fix: Install Microsoft update KB5060829"
check "VMware 2.9: nothing is missing" lacks "Not available"
hook "$FX/vmware-2.9.yml" "$VMP" "strict: false"
check "strict: false reports without blocking" rc_is 0

CLUSTER=intel
edit "$FX/vmware-2.12.yml" tpmenabled true; hook "$WORK/edited.yml" "$VMP" ""
check "a TPM is a warning" has "recovery key"
check "a TPM does not block" rc_is 0
for field in tpmenabled secureboot firmware guestid; do
  edit "$FX/vmware-2.12.yml" "$field" -; hook "$WORK/edited.yml" "$VMP" ""
  check "missing $field is reported, not passed over" has "Not available in this MTV version"
done
edit "$FX/vmware-2.12.yml" firmware '""'; hook "$WORK/edited.yml" "$VMP" ""
check "an empty firmware type is reported" has "unexpected firmware type"

# os <guestname> <guestid> [tools-name] -- the sample VM with another guest OS
os() {
  edit "$FX/vmware-2.12.yml" guestname "'$1'"; cp "$WORK/edited.yml" "$WORK/a.yml"
  edit "$WORK/a.yml" guestid "'$2'"; cp "$WORK/edited.yml" "$WORK/a.yml"
  edit "$WORK/a.yml" guestnamefromvmwaretools "'${3:-}'"
}
os "Microsoft Windows Server 2012 (64-bit)" windows8Server64Guest; hook "$WORK/edited.yml" "$VMP" ""
check "Server 2012 is reported as not certified" has "Windows Server 2012 (and R2) is not certified"
check "Server 2012 is reported as out of support" has "Microsoft support ended on 2023-10-10"
os "" windows7Server64Guest; hook "$WORK/edited.yml" "$VMP" ""
check "the guest type is used when there is no name" has "Windows Server 2008 (and R2) is not certified"
os "Red Hat Enterprise Linux 9 (64-bit)" rhel9_64Guest; CLUSTER=amd hook "$WORK/edited.yml" "$VMP" ""
check "a Linux VM is not applicable and passes" has "NOT_APPLICABLE"
check "a Linux VM is not blocked" rc_is 0
os "Other (64-bit)" otherGuest64; CLUSTER=amd hook "$WORK/edited.yml" "$VMP" ""
check "a VM with an unknown guest never blocks" rc_is 0
check "a VM with an unknown guest is not a pass" lacks "Result: PASS"
os "Microsoft Windows Server 2019 (64-bit)" windows2019srv_64Guest "Microsoft Windows Server 2025 (64-bit)"
CLUSTER=amd hook "$WORK/edited.yml" "$VMP" ""
check "VMware Tools outranks the configured guest" rc_is 1
os "Microsoft Windows Server 2016 or later (64-bit)" windows9Server64Guest; CLUSTER=amd hook "$WORK/edited.yml" "$VMP" ""
check "'Server 2016 or later' does not block" rc_is 0
check "'Server 2016 or later' says what is uncertain" has "If the VM runs Windows Server 2025"

# plan <key> <value> -- the VMware plan with one setting changed
plan() { sed "s/^$1: .*/$1: $2/" "${3:-$VMP}" > "$WORK/plan.yml"; }
plan skipguestconversion true; hook "$FX/vmware-2.12.yml" "$WORK/plan.yml" ""
check "copy without conversion: the SATA disks are reported" has "SATA bus"
cp "$WORK/plan.yml" "$WORK/raw.yml"; plan usecompatibilitymode false "$WORK/raw.yml"
hook "$FX/vmware-2.12.yml" "$WORK/plan.yml" ""
check "copy without conversion or drivers is reported (0x7B)" has "INACCESSIBLE_BOOT_DEVICE"

# --- OpenShift ----------------------------------------------------------------------
OP="$FX/plan-openshift.yml"
hook "$FX/openshift-2.8.yml" "$OP" ""
check "OpenShift: the captured VM is checked" has "(openshift, guest: windows2k16)"
check "OpenShift: missing Hyper-V settings are found" has "Hyper-V settings are missing"
check "OpenShift: missing guest evidence only warns" has "Guest drivers not checked"
check "OpenShift: warnings do not block" rc_is 0
hook "$FX/openshift-2.8.yml" "$OP" "require-guest-evidence: true"
check "OpenShift: require-guest-evidence blocks" rc_is 1
sed 's/windows2k16/windows2k25/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"
CLUSTER=amd hook "$WORK/w.yml" "$OP" ""
check "OpenShift: Server 2025 to AMD hosts is blocked" rc_is 1
check "the problem that blocks comes first" test "$(grep -m1 -o '\[[A-Z ]*\]' <<<"$OUT")" = "[FAIL]"
sed 's/windows2k16/windows2k25/; s/^\( *\)features: \[\]/\1features: [{name: arch-capabilities, policy: disable}]/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"
CLUSTER=amd hook "$WORK/w.yml" "$OP" ""
check "OpenShift: the workaround in the source VM is seen" rc_is 0
sed 's/^\( *\)disablehotplug: false/&\n\1panicdevices: [{model: hyperv}]/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"
hook "$WORK/w.yml" "$OP" ""
check "OpenShift: the panic device of the source VM is seen" has "Panic device prevents crash dumps"
check "OpenShift: it does not block" rc_is 0
sed 's/windows2k16/rhel9/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"; CLUSTER=amd hook "$WORK/w.yml" "$OP" ""
check "OpenShift: a Linux VM is not applicable" has "NOT_APPLICABLE"

# defs -- the OpenShift VM with an instance type and preference this cluster lacks
python3 - "$FX/openshift-2.8.yml" "$WORK/defs.yml" <<'PY'
import sys, yaml
data = yaml.safe_load(open(sys.argv[1]))
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("instancetype", "preference"):
                o[k] = {"name": f"source-{k}", "kind": f"VirtualMachineCluster{k.capitalize()}"}
            else:
                walk(v)
    elif isinstance(o, list):
        for x in o:
            walk(x)
walk(data)
yaml.safe_dump(data, open(sys.argv[2], "w"))
PY
CLUSTER=intel hook "$WORK/defs.yml" "$OP" ""
check "an instance type that is only on the source warns" rc_is 0
check "it says the CPU count was not checked" has "Instance type is not on this cluster"
check "it says the preference was not checked" has "Preference is not on this cluster"
CLUSTER=intel DENY="get virtualmachineclusterinstancetype" hook "$WORK/defs.yml" "$OP" ""
check "an unreadable instance type list blocks" rc_is 1

# --- more than one CPU: the driver version decides Gate 10, and a hook cannot read it --
sed 's/^\( *\)sockets: [0-9]*/\1sockets: 4/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"
CLUSTER=intel hook "$WORK/w.yml" "$OP" ""
check "4 CPUs: the multiqueue check is reported" has "Disk driver may lack the multiqueue fix"
check "4 CPUs: it does not block" rc_is 0
check "the advice names the source cluster" has "on the source cluster"
check "no command for a VM that is not here" lacks "oc patch"

# --- boot disk without a boot order, as on many imported VMs --------------------------
jq '(if .items then .items[0] else . end) | .spec.template.spec.domain.devices.disks |= [{name: "driver-cd", cdrom: {bus: "sata"}}, {name: "vol-0", disk: {bus: "virtio"}}]
  | .spec.template.spec.volumes = [{name: "vol-0", dataVolume: {name: "x"}}]' tests/fixtures/gates/good/vm.json > "$WORK/noorder.json"
n=$(jq -r .metadata.name "$WORK/noorder.json")
OUT=$(PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/intel" scripts/cnv-win-bsod-audit.sh --per-vm-only --verbose --only-gate 1,21 \
  --vm-file "$WORK/noorder.json" ns "$n" 2>&1)
check "the first disk is the boot disk when there is no boot order" has "boot disk vol-0=virtio uses virtio"
check "Gate 21 then checks for its driver" has "boot disk bus 'virtio' requires a virtio-family driver"

# --- largest CPU and memory size (KCS-7150614, KCS-7150086) ----------------------------
edit "$FX/vmware-2.12.yml" cpucount 64; CLUSTER=intel hook "$WORK/edited.yml" "$VMP" ""
check "VMware: 64 vCPUs are reported" has "more than 255 possible vCPUs"
check "VMware: 64 vCPUs block" rc_is 1
CLUSTER=intel hook "$WORK/edited.yml" "$VMP" "strict: false"
check "VMware: 64 vCPUs do not block with strict: false" rc_is 0
edit "$FX/vmware-2.12.yml" cpucount 62; CLUSTER=intel hook "$WORK/edited.yml" "$VMP" ""
check "VMware: 62 vCPUs pass" rc_is 0
os "Microsoft Windows 11 (64-bit)" windows11_64Guest; cp "$WORK/edited.yml" "$WORK/a.yml"
edit "$WORK/a.yml" memorymb 393216; CLUSTER=amd hook "$WORK/edited.yml" "$VMP" ""
check "VMware: Windows 11 with 384 GiB warns on AMD" has "can grow to 1536 GiB"
sed 's/windows2k16/windows11/' "$FX/openshift-2.8.yml" > "$WORK/w.yml"; hook "$WORK/w.yml" "$OP" ""
check "OpenShift: memory that MTV leaves out is not a pass" has "Memory size is not known"
check "OpenShift: that alone does not block" rc_is 0

# --- a check that cannot run blocks -------------------------------------------------
GOOD="$FX/vmware-2.12.yml"
DENY="get nodes" hook "$GOOD" "$VMP" ""
check "denied: unreadable nodes block" rc_is 1
PROVIDER_DENIED=1; export PROVIDER_DENIED; hook "$GOOD" "$VMP" ""; unset PROVIDER_DENIED
check "denied: an unreadable provider blocks" rc_is 1
echo "{" > "$WORK/broken.yml"; hook "$WORK/broken.yml" "$VMP" ""
check "a broken workload.yml blocks" rc_is 1
check "a broken workload.yml gives a readable error" lacks "Traceback"
: > "$WORK/empty.yml"; hook "$WORK/empty.yml" "$VMP" ""
check "an empty workload.yml blocks" rc_is 1
hook "$GOOD" "$VMP" "stict: false"
check "a mistyped setting blocks" rc_is 1

# --- other target cluster, PostHook, no hook ----------------------------------------
PROVIDER_URL=https://api.other:6443; export PROVIDER_URL; CLUSTER=amd hook "$GOOD" "$VMP" ""; unset PROVIDER_URL
check "other target cluster: this cluster's CPUs are not used" rc_is 0
check "other target cluster: Gate 4 does not run" lacks "Gate 4"
check "other target cluster: it says so" has "CPUs of the target cluster were not checked"
# The plan exists only on the cluster with MTV, so the plan check cannot run on the target cluster.
check "other target cluster: it says how to check them" has "On the target cluster, run"
check "other target cluster: it does not send you to the plan check there" lacks "cnv-mtv-plan-gate.sh"
CLUSTER=amd hook "$GOOD" "$VMP" "step: PostHook"
check "PostHook never fails the migration" rc_is 0
check "PostHook finds the VM by MTV's label" grep -q 'vmID=vm-101' "$WORK/lookup"
check "PostHook checks the imported VM" has "app01-new"
# MTV sets an empty OS annotation and no label. The source's version must still count (Gate 9, seen on MTV 2.10.8).
cp -r "$WORK/amd" "$WORK/unlabelled"
jq '(.metadata, .spec.template.metadata) |= del(.annotations, .labels)
  | .spec.template.metadata.annotations["vm.kubevirt.io/os"] = "" | .metadata.name = "app01-new"' "$WORK/amd/vm.json" > "$WORK/unlabelled/vm.json"
CLUSTER=unlabelled hook "$FX/vmware-2.10-captured.yml" "$VMP" "step: PostHook"
check "PostHook: Server 2022 without a label gets no Server 2025 finding" lacks "Gate 9"
check "PostHook: the VM was really checked" has "1 Windows VM(s) checked"
check "PostHook: says to check again after Windows has started" has "Run cnv-win-bsod-audit.sh again"
CLUSTER=unlabelled hook "$FX/vmware-2.9.yml" "$VMP" "step: PostHook"
check "PostHook: Server 2025 without a label does" has "Gate 9"
sed 's/windows2019srvNext_64Guest/other26xLinux64Guest/' "$FX/vmware-2.10-captured.yml" > "$WORK/linux.yml"
CLUSTER=amd hook "$WORK/linux.yml" "$VMP" "step: PostHook"
check "PostHook: a Linux VM is not applicable" has "NOT_APPLICABLE: guest is not Windows (other26xLinux64Guest)"
check "PostHook: a Linux VM is not checked as possibly Windows" lacks "app01-new"
rm "$WORK/hook/workload.yml"
OUT=$(BSOD_HOOK_DIR="$WORK/hook" BSOD_SCRIPTS_DIR="$REPO/scripts" scripts/cnv-mtv-hook.sh --help 2>&1); RC=$?
check "without a workload.yml the image still runs the audit" has "Usage: cnv-win-bsod-audit.sh"

# --- planning check: VMs that are not imported yet, from the MTV inventory -----------
mkdir "$WORK/pbin"
cat > "$WORK/pbin/oc" <<STUB
#!/usr/bin/env bash
case "\$*" in
  "whoami -t") echo token; exit 0 ;;
  *"get route"*) [ -n "\${INVENTORY_DOWN:-}" ] && exit 1; printf inventory.example.com; exit 0 ;;
  *default-ingress-cert*) echo CA; exit 0 ;;
  *provider.forklift*uid*) printf 'providers/%s/uid-1/vms' "\$SOURCE_KIND"; exit 0 ;;
  *provider.forklift*) printf '%s' "\${PROVIDER_URL:-}"; exit 0 ;;
  "whoami --show-server") echo https://api.here:6443; exit 0 ;;
  *"get vm app01-new"*) [ -n "\${SAME_NAME:-}" ] && echo virtualmachine/app01-new; exit 0 ;;
  *"get configmap forklift-vsphere-osmap"*)
    [ -n "\${OSMAP:-}" ] || { echo Forbidden >&2; exit 1; }; jq -n --arg p "\$OSMAP" '{data: {windows2022srvNext_64Guest: \$p}}'; exit 0 ;;
  "get vm -n "*) echo '{"items": []}'; exit 0 ;;
  *"get vm hook-win2016"*) exit 0 ;;   # not imported
esac
exec bash "$REPO/tests/mock-oc.sh" "\$@"
STUB
cat > "$WORK/pbin/curl" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$@" > "$WORK/curl-args"
case "\$*" in *name=*) jq -c '[.]' "$WORK/inventory.json" ;; *) cat "$WORK/inventory.json" ;; esac
STUB
chmod +x "$WORK/pbin/oc" "$WORK/pbin/curl"

# plan_gate <workload> <plan> <options...> -- the same samples, as the inventory returns them
plan_gate() {
  local workload="$1" plan="$2"; shift 2
  python3 - "$workload" "$plan" "$WORK" <<'PY'
import json, os, sys, yaml
sys.path.insert(0, "scripts/lib")
source = __import__("mtv-source")
workload, plan, work = sys.argv[1:]
json.dump(source.flatten(yaml.safe_load(open(workload))), open(f"{work}/inventory.json", "w"))
spec = yaml.safe_load(open(plan))
names = {"targetname": "targetName", "targetnamespace": "targetNamespace"}
spec = {names.get(k, k): v for k, v in spec.items()}
spec["vms"] = [{**{names.get(k, k): v for k, v in vm.items() if k != "ref"}, **vm["ref"]} for vm in spec["vms"]]
for cluster in ("amd", "intel", "badpref"):
    os.makedirs(f"{work}/{cluster}", exist_ok=True)
    json.dump({"metadata": {"name": "p"}, "spec": spec}, open(f"{work}/{cluster}/plan.json", "w"))
PY
  OUT=$(PATH="$WORK/pbin:$PATH" MOCK_OC_FIXTURE_DIR="$WORK/${CLUSTER:-amd}" BSOD_OC_RETRIES=0 BSOD_SKIP_MICROCODE_PROBE=1 \
    BSOD_SA_DIR="$WORK/none" scripts/cnv-mtv-plan-gate.sh p "$@" --json "$WORK/pg.json" 2>&1)
  RC=$?
  STATUS=$(jq -r '.vms[0].status' "$WORK/pg.json")
}
status_is() { [ "$STATUS" = "$1" ]; }
export SOURCE_KIND=vsphere
CLUSTER=amd plan_gate "$GOOD" "$VMP" --strict
check "plan: Server 2025 to AMD hosts is blocked before the migration" status_is FAIL
check "plan: the VM is read from the inventory" grep -q 'inventory.example.com/providers/vsphere/uid-1/vms/vm-101' "$WORK/curl-args"
check "plan: certificates are verified" grep -q -- '--cacert' "$WORK/curl-args"
plan_gate "$GOOD" "$VMP" --strict
check "plan: a good VM passes" status_is PASS
sed 's/windows2019srvNext_64Guest/other26xLinux64Guest/' "$FX/vmware-2.10-captured.yml" > "$WORK/linux.yml"
plan_gate "$WORK/linux.yml" "$VMP"
check "plan: a Linux VM is not applicable, and its OS is named" has "guest is not Windows (other26xLinux64Guest)"
INVENTORY_DOWN=1; export INVENTORY_DOWN
plan_gate "$GOOD" "$VMP"
check "plan: without the inventory the VM stays PENDING" status_is PENDING
check "plan: it says why" has "forklift-inventory route not found"
plan_gate "$GOOD" "$VMP" --fail-on-unknown
check "plan: without the inventory --fail-on-unknown blocks" rc_is 1
unset INVENTORY_DOWN
export SOURCE_KIND=openshift
plan_gate "$FX/openshift-2.8.yml" "$OP"
check "plan: an OpenShift VM is checked" status_is WARN
check "plan: hooks with an OpenShift source get the MTV 2.8 note" has "MTV 2.8 and 2.9 cannot migrate"
check "plan: it is marked as a source VM" has "(source VM)"
check "plan: the fix is for the source" has "source cluster"
check "plan: no step needs the imported VM" lacks "Start these VMs"

# Gate 19 checks every preference on the cluster. Only one that a VM of the plan can use blocks.
BAD=$(jq -r '.items[0].metadata.name' tests/fixtures/gates/preference-no-hyperv/preferences.json)
cp -r "$WORK/intel/." "$WORK/badpref"; cp tests/fixtures/gates/preference-no-hyperv/preferences.json "$WORK/badpref/"
bad_pref_plan() { CLUSTER=badpref plan_gate "$1" "$2"; }   # <workload> <plan>
cluster_fails() { [ "$(jq -r .totals.cluster_fail "$WORK/pg.json")" = "$1" ]; }
export SOURCE_KIND=vsphere
OSMAP=windows.2k25 bad_pref_plan "$GOOD" "$VMP"
check "plan: a bad preference that no VM uses does not block" cluster_fails 0
check "plan: it is still reported" has "No VM in this plan uses them"
OSMAP="$BAD" bad_pref_plan "$GOOD" "$VMP"
check "plan: a bad preference that MTV can assign blocks" cluster_fails 1
OSMAP="" bad_pref_plan "$GOOD" "$VMP"
check "plan: a bad preference blocks when MTV's list cannot be read" cluster_fails 1
export SOURCE_KIND=openshift
bad_pref_plan "$FX/openshift-2.8.yml" "$OP"
check "plan: an OpenShift VM without a preference is not blocked by one" cluster_fails 0
sed "s/^\( *\)preference: null/\1preference: {name: $BAD, kind: VirtualMachineClusterPreference}/" "$FX/openshift-2.8.yml" > "$WORK/w.yml"
bad_pref_plan "$WORK/w.yml" "$OP"
check "plan: an OpenShift VM that uses the bad preference blocks" cluster_fails 1

# A plan that goes to another cluster: nothing about this cluster may count.
export SOURCE_KIND=vsphere
totals_are() { [ "$(jq -rc '.totals | [.cluster_fail, .cluster_warn, .cluster_unassessed, .check_failed]' "$WORK/pg.json")" = "$1" ]; }
export PROVIDER_URL=https://api.other:6443
OSMAP="$BAD" CLUSTER=badpref plan_gate "$GOOD" "$VMP" --strict --fail-on-unknown
check "remote plan: a bad preference on the MTV cluster does not block" rc_is 0
check "remote plan: the target cluster counts as not checked, never as passed" totals_are "[0,0,1,0]"
check "remote plan: the result is REVIEW, not CLEAR" has "RESULT: REVIEW"
check "remote plan: says how to check the target cluster" has "--cluster-scope-only -A"
check "remote plan: the source VM is checked" has "(source VM)"
SAME_NAME=1 plan_gate "$GOOD" "$VMP" --verbose
check "remote plan: a VM with the same name on the MTV cluster is not used" has "(source VM)"
check "remote plan: --verbose does not show the MTV cluster" lacks "CLUSTER-SCOPE"
PROVIDER_URL=https://api.here:6443 OSMAP="$BAD" CLUSTER=badpref plan_gate "$GOOD" "$VMP"
check "plan to this cluster by its URL: the cluster is checked" cluster_fails 1
unset PROVIDER_URL

echo "test_mtv_hook.sh: $PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
