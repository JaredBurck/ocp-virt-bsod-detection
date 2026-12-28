#!/usr/bin/env bash
# Checks gate results that no other test reaches. Each case changes a working VM
# or cluster (the "good" fixture) in one way and expects one line in the output.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

FIXTURES="$PWD/tests/fixtures/gates"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/out"
export REAL_MOCK_OC="$PWD/tests/mock-oc.sh"

# LATENCY (seconds) comes from the case.
cat > "$WORK/bin/oc" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "whoami -t") echo "sha256~stub-token" ;;
  *"get route"*) echo "thanos.example.test" ;;
  *"get configmap"*) echo "stub CA" ;;
  *) exec bash "$REAL_MOCK_OC" "$@" ;;
esac
STUB
cat > "$WORK/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '{"status":"success","data":{"result":[{"metric":{},"value":[0,"%s"]}]}}' "$LATENCY"
STUB
chmod +x "$WORK/bin/oc" "$WORK/bin/curl"

COUNT=0
# result <label> <gate> <expected text> [option...]
#   vm=<jq>      changes the VM            nodes=<fixture>  uses the nodes of another fixture
#   running=1    adds a running VMI        guest=<version>  adds guest files with this driver version
#   <name>.json=<JSON>, <name>.txt=<text>  any file that tests/mock-oc.sh serves
#   MOCK_OC_FAIL_PATTERN=<regex>           oc commands that fail
#   LATENCY=<s>  the storage latency that Prometheus reports
result() {
  local label="$1" gate="$2" want="$3" dir option
  shift 3
  COUNT=$((COUNT + 1))
  dir="$WORK/$COUNT"; mkdir "$dir"
  cp "$FIXTURES"/good/{vm,nodes}.json "$dir/"
  echo 4.18.62 > "$dir/clusterversion.txt"
  local -a settings=(BSOD_SKIP_PROM_QUERY=1)
  for option in "$@"; do
    local value="${option#*=}"
    case "$option" in
      vm=*) jq "$value" "$dir/vm.json" > "$dir/new" && mv "$dir/new" "$dir/vm.json" ;;
      nodes=*) cp "$FIXTURES/$value/nodes.json" "$dir/" ;;
      running=*) jq '{metadata: (.metadata | {name, namespace}), spec: .spec.template.spec,
          status: {phase: "Running", nodeName: "worker-1"}}' "$dir/vm.json" > "$dir/vmi.json" ;;
      guest=*) mkdir -p "$dir/evidence/bsod-test/win2k22-good/guest"
        echo "$value" > "$dir/evidence/bsod-test/win2k22-good/guest/virtio_version.txt" ;;
      MOCK_OC_FAIL_PATTERN=*) settings+=("$option") ;;
      LATENCY=*) settings+=("$option" BSOD_SKIP_PROM_QUERY=0) ;;
      *) printf '%s\n' "$value" > "$dir/${option%%=*}" ;;
    esac
  done
  printf '%s\n' "$label" > "$WORK/out/$COUNT.label"
  printf '%s\n' "$want" > "$WORK/out/$COUNT.want"
  env "${settings[@]}" PATH="$WORK/bin:$PATH" MOCK_OC_FIXTURE_DIR="$dir" BSOD_OC_RETRIES=0 \
    BSOD_GUEST_EVIDENCE_DIR="$dir/evidence" bash scripts/cnv-win-bsod-audit.sh --verbose \
    --only-gate "$gate" bsod-test win2k22-good > "$WORK/out/$COUNT.txt" 2>&1 &
  [ $((COUNT % 6)) -ne 0 ] || wait
}

SPEC=.spec.template.spec
NO_EVICTION="vm=del($SPEC.evictionStrategy)"

# The nodes come from a shared vector: w1 and w2 are equal, only w3 is a Skylake node.
MIXED=$(jq -c '.vectors[] | select(.name == "mixed nodes, any start node")
  | {items: [.nodes | to_entries[] | {metadata: {name: .key, labels: .value}}]}' tests/fixtures/cpu-migration-vectors.json)
EQUAL=$(jq -c '.items |= .[:2]' <<<"$MIXED")
HOST_MODEL="vm=del($SPEC.domain.cpu.model)"
# runs_on <node> [jq]: a running VM that says it can live-migrate.
runs_on() {
  jq -nc --arg n "$1" "{metadata: {name: \"win2k22-good\", namespace: \"bsod-test\"}, spec: {domain: {cpu: {model: \"host-model\"}}},
    status: {phase: \"Running\", nodeName: \$n, conditions: [{type: \"LiveMigratable\", status: \"True\"}]}} | ${2:-.}"
}
result "host-model passes on equal nodes" 4 "[ OK ] cpu.model is unset or 'host-model', and every node" "$HOST_MODEL" "nodes.json=$EQUAL"
result "host-model passes with one node" 4 "only one node runs VMs" "$HOST_MODEL" "nodes.json=$(jq -c '.items |= .[:1]' <<<"$EQUAL")"
result "host-model warns when a node has no partner" 4 "[WARN] VMs with host-model cannot live-migrate from every node: no other node can take a VM from w3" "$HOST_MODEL" "nodes.json=$MIXED"
result "an empty CPU model counts as unset" 4 "[WARN] VMs with host-model cannot" "vm=$SPEC.domain.cpu.model = \"\"" "nodes.json=$MIXED"
result "host-model warns without node labels" 4 "The node labels do not show" "$HOST_MODEL"
result "the cluster's default CPU model counts" 4 "[ OK ] explicit CPU model 'Haswell-noTSX'" "$HOST_MODEL" "nodes.json=$MIXED" \
  'kubevirt.json={"items":[{"spec":{"configuration":{"cpuModel":"Haswell-noTSX"}}}]}'
result "a CPU model that one node supports warns" 4 "[WARN] only one node supports CPU model" "vm=$SPEC.domain.cpu.model = \"Skylake-Server\"" "nodes.json=$MIXED"
result "a CPU model that no node supports warns" 4 "[WARN] no node supports CPU model" "vm=$SPEC.domain.cpu.model = \"EPYC-Milan\"" "nodes.json=$MIXED"
result "a nodeSelector for equal nodes passes" 4 "[ OK ] cpu.model is unset or 'host-model', and every node" "$HOST_MODEL | $SPEC.nodeSelector = {\"pool\": \"a\"}" \
  "nodes.json=$(jq -c '.items[:2][].metadata.labels.pool = "a"' <<<"$MIXED")"
result "a VM that has no node to move to warns" 6 "[WARN] evictionStrategy=LiveMigrate (explicit) and the VMI reports LiveMigratable=True, but no other node" "nodes.json=$MIXED" "vmi.json=$(runs_on w3)"
result "a VM that can move passes" 6 "[ OK ] LiveMigrate (explicit) and VMI reports LiveMigratable=True" "nodes.json=$MIXED" "vmi.json=$(runs_on w1)"
result "a VM that can move back passes" 6 "[ OK ] LiveMigrate (explicit) and VMI reports LiveMigratable=True" "nodes.json=$MIXED" \
  "vmi.json=$(runs_on w3 '.status.migrationState = {completed: true, sourceNode: "w1"}')"

result "LiveMigrateIfPossible passes" 6 "[ OK ] LiveMigrateIfPossible" "vm=$SPEC.evictionStrategy = \"LiveMigrateIfPossible\""
result "the cluster default LiveMigrateIfPossible passes" 6 "[ OK ] VM inherits cluster default" "$NO_EVICTION" eviction.txt=LiveMigrateIfPossible
result "the cluster default None fails" 6 "[FAIL] VM unset and cluster default is None" "$NO_EVICTION" eviction.txt=None
result "an unknown cluster default warns" 6 "(unexpected value)" "$NO_EVICTION" eviction.txt=Other
result "an unreadable cluster default warns" 6 "unable to determine cluster default" "$NO_EVICTION"

result "WSL without a migration warns" 7 "[WARN] signs of WSL/nested-virt: annotation" 'vm=.spec.template.metadata.annotations["wsl.enabled"] = "true"'
WSL='.spec.template.metadata.annotations["wsl.enabled"] = "true"'
SPR='nodes.json={"items":[{"metadata":{"name":"w1","labels":{"host-model-cpu.node.kubevirt.io/SapphireRapids":"true"}}}]}'
result "WSL on Sapphire Rapids nodes fails" 7 "[FAIL] Windows uses nested virtualization (annotation) with CPU model host-model" "$HOST_MODEL | $WSL" "$SPR"
result "a lower CPU model only warns on Sapphire Rapids" 7 "[WARN] signs of WSL" "vm=$SPEC.domain.cpu.model = \"Cascadelake-Server\" | $WSL" "$SPR"
result "the cluster's default CPU model counts for Sapphire Rapids" 7 "no WSL/nested-virt annotation detected" "$HOST_MODEL" "$SPR" \
  'kubevirt.json={"items":[{"spec":{"configuration":{"cpuModel":"Haswell-noTSX"}}}]}'
result "Sapphire Rapids without guest files is not known" 7 "[UNKN] not known if Windows uses WSL" "$HOST_MODEL" "$SPR"
result "the copy of the VM from oc apply is not a sign of WSL" 7 "[UNKN] not known if Windows uses WSL" \
  "$HOST_MODEL | .metadata.annotations[\"kubectl.kubernetes.io/last-applied-configuration\"] = \"nested\"" "$SPR"

result "AMD microcode is too old" 8 "[FAIL] node worker-amd-fam1a: AMD microcode" nodes=amd-family1a microcode.txt=0x1
result "AMD microcode is new enough" 8 "[ OK ] node worker-amd-fam1a: AMD microcode" nodes=amd-family1a microcode.txt=0xffffffff
result "AMD microcode is not a number" 8 "[UNKN] node worker-amd-fam1a: AMD Family 1Ah -- unparseable microcode" nodes=amd-family1a microcode.txt=zzz
result "AMD microcode could not be read" 8 "[UNKN] node worker-amd-fam1a: AMD Family 1Ah -- could not read microcode" nodes=amd-family1a microcode.txt=UNAVAILABLE

SCSI="vm=$SPEC.domain.devices.disks[0].disk.bus = \"scsi\""
result "an old machine type has one queue" 10 "uses one queue per disk" "vm=$SPEC.domain.machine.type = \"pc-q35-rhel8.2.0\""
result "virtio-scsi with an old driver warns" 10 "[WARN] virtio-scsi multiqueue is on" "$SCSI" guest=1.9.46
result "virtio-scsi with a community driver" 10 "[UNKN] virtio-scsi multiqueue is on (2 vCPUs) and Windows has community" "$SCSI" guest=0.1.285
result "virtio-scsi with only a build number" 10 "[UNKN] virtio-scsi multiqueue is on (2 vCPUs) and Windows has no virtio-win" "$SCSI" guest=100.85.104.20700

LUN="vm=$SPEC.domain.devices.disks[0] = {name: \"rootdisk\", bootOrder: 1, lun: {bus: \"BUS\"}}"
result "a LUN boot disk on virtio passes" 1 "[ OK ] boot disk rootdisk=virtio" "${LUN/BUS/virtio}"
result "a LUN boot disk on SATA warns" 1 "[WARN] boot disk rootdisk=sata" "${LUN/BUS/sata}"
result "a LUN disk counts for virtio-scsi" 10 "[UNKN] virtio-scsi multiqueue is on" "${LUN/BUS/scsi}"

PVC="vm=$SPEC.volumes[0] = {name: \"rootdisk\", persistentVolumeClaim: {claimName: \"x\"}}"
result "severe storage latency fails" 11 "[FAIL] storage latency 2000.0ms" "$PVC" running=1 LATENCY=2
result "high storage latency warns" 11 "[WARN] storage latency" "$PVC" running=1 LATENCY=0.9
result "low storage latency passes" 11 "[ OK ] storage latency 1.0ms" "$PVC" running=1 LATENCY=0.001
result "a VM without a PVC passes" 11 "[ OK ] no PVC-backed disks" "vm=$SPEC.volumes = []" running=1

result "an unreadable CPU count is UNKNOWN" 14 "[UNKN] the CPU and memory limits" "vm=$SPEC.domain.cpu = {sockets: \"x\", cores: 2}"
result "many sockets on an unknown Windows warn" 14 "Windows edition could not be determined" \
  "vm=$SPEC.domain.cpu.sockets = 4 | (.metadata.labels, .metadata.annotations, .spec.template.metadata.annotations)[\"vm.kubevirt.io/os\"] = \"windows\""

result "a version that is not a number warns" 15 "is not a parseable package version" guest=unknown
result "OCP 4.12 with a very old driver warns" 15 "older virtio-win images of stream el8_6" guest=1.9.10 clusterversion.txt=4.12.40

NO_SOURCE="vm=$SPEC.volumes |= map(select(.containerDisk | not))"
MIGRATED='.metadata.annotations["forklift.konveyor.io/source"] = "x"'
result "guest files prove the driver" 15,21 "guest evidence confirms virtio-win 1.9.62" "$NO_SOURCE" guest=1.9.62
result "a migrated VM on SATA is not affected" 23 "is not virtio" "vm=$MIGRATED | $SPEC.domain.devices.disks[0].disk.bus = \"sata\""
result "a migrated VM without a driver source" 23 "see Gate 21" "vm=$MIGRATED | ${NO_SOURCE#vm=}"

panic() { printf 'vm=%s.domain.devices.panicDevices = [{model: "%s"}]' "$SPEC" "$1"; }
kubevirt() { printf 'kubevirt.json={"items":[{"status":{"operatorVersion":"%s"}}]}' "$1"; }
result "no panic device is not a problem" 27 "[ OK ] no panic device" "$(kubevirt v1.8.4)"
result "before KubeVirt 1.9.1, a panic device costs the dump" 27 "[WARN] panic device 'hyperv' costs the crash dump" "$(panic hyperv)" "$(kubevirt v1.9.0)"
result "from KubeVirt 1.9.1 on, it does not" 27 "[ OK ] panic device 'hyperv'" "$(panic hyperv)" "$(kubevirt v1.9.1)"
result "an unknown KubeVirt version is not a pass" 27 "[UNKN] panic device 'hyperv'" "$(panic hyperv)" "$(kubevirt '')"
result "other models stop the VM" 27 "[WARN] panic device model 'isa'" "$(panic isa)" "$(kubevirt v1.9.1)"

# Gate 28. The shared vectors become the volumes of claims c0, c1, ... of the VM.
CLAIM="vm=$SPEC.volumes[0] = {name: \"rootdisk\", dataVolume: {name: \"c0\"}}"
volumes() { # volumes <jq filter that selects vectors>: claim c0 is the first one
  printf 'persistentvolumes.json=%s' "$(jq -c "{items: [.vectors | map(select($1)) | to_entries[] | .value.volume
    * {spec: {storageClassName: \"slow\", claimRef: {namespace: \"bsod-test\", name: \"c\(.key)\"}}}]}" tests/fixtures/rxbounce-vectors.json)"
}
CLASSES='storageclasses.json={"items":[{"metadata":{"name":"slow"},"provisioner":"x.rbd.csi.ceph.com"},{"metadata":{"name":"fast"},"provisioner":"x.rbd.csi.ceph.com","parameters":{"mapOptions":"krbd:rxbounce"}}]}'
result "Ceph RBD without rxbounce warns and names both storage classes" 28 \
  "[WARN] Ceph RBD without krbd:rxbounce: c0 (storage class slow) -- Windows can cause checksum errors, so data is sent again and the storage gets slower. Fix: move the disk to the storage class fast" "$CLAIM" "$(volumes .expect)" "$CLASSES"
result "without a better storage class the fix names the option" 28 "move the disk to a storage class with mapOptions krbd:rxbounce" "$CLAIM" "$(volumes .expect)"
result "volumes with the option pass" 28 "[ OK ] no Ceph RBD block volume without" "$CLAIM" "$(volumes '.expect | not')"
result "volumes of another VM do not count" 28 "[SKIP] Ceph volumes: other has no volume yet" "${CLAIM/c0/other}" "$(volumes .expect)"
result "an unreadable list of volumes is not a pass" 28 "[UNKN] the list of persistent volumes could not be read" "$CLAIM" "MOCK_OC_FAIL_PATTERN=get pv"
_g28=$(bash -c 'source scripts/lib/gates/gate-28.sh
  jq -r "$_G28_JQ .vectors[] | select((.volume | lacks_rxbounce) != .expect) | .name" tests/fixtures/rxbounce-vectors.json' 2>&1)
[ -z "$_g28" ] || { echo "FAIL: Gate 28 and the shared vectors differ: $_g28"; exit 1; }

instancetype() { printf 'instancetypes.json={"items": [{"metadata": {"name": "small"}, "spec": {"cpu": {"guest": 4}}}, {"metadata": {"name": "big"}, "spec": {"cpu": %s}}]}' "$1"; }
NO_HOTPLUG='{"items": [{"spec": {"configuration": {"vmRolloutStrategy": "Stage"}}}]}'
result "a large VM is UNKNOWN when the configuration is unreadable" 14 "[UNKN] the KubeVirt configuration" \
  "vm=$SPEC.domain.cpu = {cores: 64, sockets: 1}" "MOCK_OC_FAIL_PATTERN=get kubevirt"
result "an instance type that can grow past 255 vCPUs warns" 18 "[WARN] 1/2 instancetype(s) can give a VM more than 255 vCPUs including CPU hotplug: big --" "$(instancetype '{"guest": 64}')"
result "an instance type with 63 vCPUs passes" 18 "[ OK ] 2 instancetype(s) checked" "$(instancetype '{"guest": 63}')"
result "an instance type without room to grow passes" 18 "[ OK ] 2 instancetype(s) checked" "$(instancetype '{"guest": 64, "maxSockets": 64}')"
result "64 vCPUs without CPU hotplug pass" 18 "[ OK ] 2 instancetype(s) checked" "$(instancetype '{"guest": 64}')" "kubevirt.json=$NO_HOTPLUG"
result "an unreadable KubeVirt configuration is UNKNOWN" 18 "[UNKN] the KubeVirt configuration" "$(instancetype '{"guest": 64}')" "MOCK_OC_FAIL_PATTERN=get kubevirt"

template() {  # <disk bus>
  jq -nc --arg bus "$1" --argjson domain "$(jq -c "$SPEC.domain" "$FIXTURES/good/vm.json")" '{items: [{metadata: {name: "win",
    labels: {"os.template.kubevirt.io/win2k22": "true"}}, objects: [{kind: "VirtualMachine", spec: {template: {spec:
    {domain: ($domain | .devices.disks[0].disk.bus = $bus)}}}}]}]}'
}
preference() {  # <disk bus>
  jq -nc --arg bus "$1" --argjson h "$(jq -c "$SPEC.domain.features.hyperv" "$FIXTURES/good/vm.json")" '{items: [{metadata: {name: "win",
    labels: {"instancetype.kubevirt.io/os-type": "windows"}}, spec: {devices: {preferredDiskBus: $bus}, features: {preferredHyperv: $h}}}]}'
}
result "a good template passes" 17 "[ OK ] 1 Windows template(s) compliant" "templates.json=$(template virtio)"
result "a template with a SATA disk warns" 17 "[WARN] 1/1 Windows template(s) with non-virtio" "templates.json=$(template sata)"
result "a good preference passes" 19 "[ OK ] 1 Windows preference(s) compliant" "preferences.json=$(preference virtio)"
result "a preference with a SATA disk warns" 19 "[WARN] 1/1 Windows preference(s) without preferredDiskBus" "preferences.json=$(preference sata)"
result "a preference without arch-capabilities warns on AMD" 19 "[WARN] 1/1 Windows preference(s) missing arch-capabilities" \
  "preferences.json=$(preference virtio)" nodes=amd-milan
UNLABELLED='del(.spec.template.metadata.annotations["vm.kubevirt.io/os"])'
AGENT=$(jq -c '{items: [{metadata: (.metadata | {name, namespace}), spec: .spec.template.spec,
  status: {phase: "Running", guestOSInfo: {id: "mswindows"}}}]}' "$FIXTURES/good/vm.json")
result "alerts skip a VM without annotation and guest agent" 20 "[WARN] INVISIBLE to annotation-dependent alerts" "vm=$UNLABELLED"
result "alerts find a VM through its guest agent" 20 "[ OK ] the guest agent reports Windows" "vm=$UNLABELLED" "vmis.json=$AGENT"
result "the cluster-wide count uses the guest agent too" 20 "[ OK ] the alerts can select all 1 Windows VM(s)" "vm=$UNLABELLED" "vmis.json=$AGENT"

wait
FAILED=0
for ((i = 1; i <= COUNT; i++)); do
  if grep -qF -- "$(cat "$WORK/out/$i.want")" "$WORK/out/$i.txt"; then
    echo "PASS: $(cat "$WORK/out/$i.label")"
  else
    echo "FAIL: $(cat "$WORK/out/$i.label") -- expected: $(cat "$WORK/out/$i.want")"
    grep -E '\[(FAIL|WARN|UNKN| OK )\]|rror' "$WORK/out/$i.txt" | head -5
    FAILED=$((FAILED + 1))
  fi
done
echo "test_gate_results.sh: $((COUNT - FAILED)) passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
