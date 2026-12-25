# BSOD Detection Framework -- Administrator Runbook

This runbook is for OpenShift administrators and platform teams who deploy
the **customer-facing** half of the framework: Prometheus alerts and the
bash migration gate. It is written for the public distribution at
[github.com/JaredBurck/ocp-virt-bsod-detection](https://github.com/JaredBurck/ocp-virt-bsod-detection).

This is **not a supported Red Hat product**. It is diagnostic tooling,
provided as-is, under Apache-2.0. It does not replace OpenShift
Virtualization, MTV, or a support case.

Red Hat support engineers have a separate internal runbook (must-gather
image and offline analysis). That path is not in this repository. If the
gate reports FAIL or WARN, open a Red Hat support case and attach the
gate `--json` output plus the git tag you ran.

## What this distribution contains

- Layer 4: `scripts/cnv-win-bsod-audit.sh` (26 gates) and the MTV
  plan/fleet wrappers
- Layer 3: PrometheusRule CRs (14 hypervisor alerts, 11 recording rules,
  10 guest alerts) plus ACM, dashboards, `windows-exporter`, fleet exporter,
  COO, and Tekton wrappers
- Shared threshold JSON under `shared/`

It does **not** ship Windows guest disk images. Point the gate at VirtualMachines
you already run. Live-cluster lab overlays and internal guest-disk registries
are not part of this distribution.

## Prerequisites

- OpenShift Container Platform 4.12+ with OpenShift Virtualization
- `oc` authenticated (`oc whoami`)
- `jq`
- For guest collection: PowerShell 5.1+ inside the Windows VM, or QEMU
  Guest Agent for `cnv-qga-fleet-collect.sh`
- Cluster-admin (or the RBAC in `tekton/rbac.yaml`) to deploy alerts and
  run the gate

This repository does not require Python, pytest, or an insights-rules
checkout to operate.

## Windows VMs (bring your own)

Run the gate against namespaces that already contain your Windows VMs:

```bash
./scripts/cnv-win-bsod-audit.sh <namespace>
./scripts/cnv-win-bsod-audit.sh <namespace> <vm-name>
```

MTV/Forklift-imported VMs are in scope. The gate does not provision guest
disks, DataVolumes, or `win-vms` lab images.

## Installation

### 1. PrometheusRule alerts and recording rules

Deploy recording rules first (storage-latency alerts depend on them):

```bash
oc apply -f alerts/bsod-risk-recording-rules.yaml
oc apply -f alerts/bsod-risk-prometheusrules.yaml
oc apply -f alerts/bsod-risk-guest-alerts.yaml   # needs windows_exporter
```

Full tables, `os` annotation dependency, AMD kube-state-metrics allowlist
(OCP &lt; 4.14), and `promtool` tests: [`alerts/README.md`](../alerts/README.md).

**`BSODRisk_GuestCrash` is a preview placeholder.** The
`kubevirt_vmi_guest_os_panic_total` metric is not in any shipping CNV
release. A quiet alert is not evidence of no crash. Use virt-launcher logs
(`GUEST_PANICKED` / `GUEST_CRASHLOADED`) and attach them to the support case.

### 2. Grafana dashboard (optional)

[`dashboards/README.md`](../dashboards/README.md). Canonical JSON is
`dashboards/bsod-risk-overview.json`.

### 3. Guest metrics with `windows_exporter` (optional)

Without this, the 10 guest-metric alerts show no data. Hypervisor alerts and
the bash gate still work.

[`windows-exporter/README.md`](../windows-exporter/README.md).

### 4. ACM, fleet exporter, COO, Tekton (optional)

- Multi-cluster: [`acm/README.md`](../acm/README.md)
- Evidence-completeness exporter: [`exporter/README.md`](../exporter/README.md)
- Cluster Observability Operator: [`coo/README.md`](../coo/README.md)
- Tekton pipelines and MTV hooks: [`tekton/README.md`](../tekton/README.md)

### Fleet evidence-completeness exporter

The `BSODRisk_FleetEvidenceIncomplete` / `BSODRisk_ExporterCollectionFailing`
alerts point here. Deploy the exporter from [`exporter/README.md`](../exporter/README.md)
and attach gate `--json` output when opening a case.

Build the gate image yourself (do not treat maintainer Quay tags as a
product registry):

```bash
podman build -t <your-registry>/tekton-bsod-gate:local -f Dockerfile.gate .
```

Point `tekton/bsod-gate-task.yaml` at that image. For MTV hooks,
do the same in `tekton/bsod-mtv-hook.yaml`; see [`tekton/README.md`](../tekton/README.md).

## Running the gate

```bash
# Namespace (Windows VMs only, default)
./scripts/cnv-win-bsod-audit.sh <namespace>

# One VM
./scripts/cnv-win-bsod-audit.sh <namespace> <vm-name>

# Promote migration-critical WARNs to FAIL
./scripts/cnv-win-bsod-audit.sh --strict <namespace>

# Machine-readable (attach this to a support case)
./scripts/cnv-win-bsod-audit.sh --json <namespace> > bsod-gate.json

# Unattended: also block when a check could not run
./scripts/cnv-win-bsod-audit.sh --fail-on-unknown <namespace>

# Also block when guest evidence was not collected
./scripts/cnv-win-bsod-audit.sh --fail-on-unknown --require-guest-evidence <namespace>
```

Guest evidence (Gate 15 driver version, Gate 16 VMware residue) needs
`collect-windows-guest-info.ps1` or `cnv-qga-fleet-collect.sh`. Set
`BSOD_GUEST_EVIDENCE_DIR` if the collect output is not `./bsod-qga-collect`.

MTV plan / fleet:

```bash
./scripts/cnv-mtv-plan-gate.sh <plan-name> [plan-namespace]
./scripts/cnv-mtv-fleet-readiness.sh <plan-namespace>
```

Add `--verbose` for every check of each VM (plan), or the full report of each
plan (fleet).

VMs that are not imported yet are checked from the MTV inventory. To check each
VM automatically as it migrates, use the MTV hooks in
[`tekton/README.md`](../tekton/README.md#mtv-hooks).

### Verdicts

| Output | Meaning |
|--------|---------|
| `[FAIL]` | Hard blocker. Process exit 1. |
| `[WARN]` | Advisory. Exit 0 unless `--strict` promotes it. |
| `[UNKN]` | No verdict. See the next table for what blocks. |
| `[ OK ]` | That check passed. Shown only with `--verbose`; otherwise passed checks are only counted. |

`--json` gives the `reason` for each `UNKNOWN`:

| `reason` | Meaning | Blocks with |
|----------|---------|-------------|
| `check-failed` | The check could not run: a read was denied, or the data was unreadable. | `--fail-on-unknown` |
| `guest-evidence` | Nobody collected the evidence from inside the guest. | `--require-guest-evidence` |
| `not-identified` | The VM's guest OS is not identified, so its findings are only possible ones. | Never |
| `advisory` | The answer is not available, and running again will not change that. | Never |

**Exit 0 is not migration-safe.** Review WARN and UNKN counts before a
migration wave. The gate is cluster-visible configuration plus guest files
you collected; it is not a substitute for production soak or a support
investigation.

## Gate checks (26 gates; 7 cluster-scoped + 20 per-VM)

Gates 8, 9, 12, 17, 18, 19, and 20 run once at the cluster level; gates 1-7,
9-11, 13-16, 21, 23, 24, 25, 26, and 27 run per VM. Gate 9 runs at **both**
scopes (cluster-wide AMD node presence, then per-VM `arch-capabilities`),
which is why the two counts sum to 27 rather than 26. Gate 22 is a scoring
sub-verdict of Gate 15, not an operator-selectable gate, and is not counted
here.

| Gate | Check | BSOD Risk (Stop Code) | KCS |
|------|-------|-----------|-----|
| 1 | Boot disk bus (non-virtio) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407) |
| 2 | Machine type (i440FX) | INACCESSIBLE_BOOT_DEVICE (0x7B) on Q35 transition | [7060331](https://access.redhat.com/solutions/7060331), [6999469](https://access.redhat.com/solutions/6999469) |
| 3 | NIC model (legacy e1000) | DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) | -- (GENERAL-KNOWLEDGE) |
| 4 | CPU model (host-passthrough / host-model / unset) | CLOCK_WATCHDOG_TIMEOUT (0x101) / KERNEL_MODE_EXCEPTION_NOT_HANDLED (0x9C) on live migration | -- |
| 5 | Hyper-V enlightenments | Clock/perf bugchecks | -- |
| 6 | Eviction strategy (None) | Dirty shutdown as BSOD (**always FAIL**) | -- |
| 7 | WSL/nested-virt annotation | HYPERVISOR_ERROR (0x20001) | [7132519](https://access.redhat.com/solutions/7132519) |
| 8 | AMD microcode (Family 1Ah only) | PFN_LIST_CORRUPT (0x4E) | [7132511](https://access.redhat.com/solutions/7132511) |
| 9 | arch-capabilities CPU feature (cluster + per-VM) | UNSUPPORTED_PROCESSOR (0x5D) | [7125237](https://access.redhat.com/solutions/7125237) |
| 10 | virtio-blk multiqueue | MEMORY_MANAGEMENT (0x1A) | [7136486](https://access.redhat.com/solutions/7136486) |
| 11 | Storage latency (Prometheus 1h mean; UNKNOWN if unreachable) | MEMORY_MANAGEMENT (0x1A) / KERNEL_DATA_INPAGE_ERROR (0x7A) / PAGE_FAULT_IN_NONPAGED_AREA (0x50) / CRITICAL_PROCESS_DIED (0xEF) | [7132512](https://access.redhat.com/solutions/7132512) |
| 12 | TSC frequency consistency (cluster) | CLOCK_WATCHDOG_TIMEOUT (0x101) | -- |
| 13 | QEMU Guest Agent health | Graceful shutdown failure | -- |
| 14 | CPU and memory size: socket count, and the largest size with hotplug | Windows Desktop socket limit / INACCESSIBLE_BOOT_DEVICE (0x7B) / Windows 11 boot failure on AMD | [7150614](https://access.redhat.com/solutions/7150614), [7150086](https://access.redhat.com/solutions/7150086) |
| 15 | Guest virtio-win version (stream-aware); includes a Server 2008 (NT 6.0) SHA-2/KB4474419 sub-check via a dedicated downlevel probe | Known BSOD triggers when outdated / INACCESSIBLE_BOOT_DEVICE (0x7B) | [7141291](https://access.redhat.com/solutions/7141291), [7149435](https://access.redhat.com/solutions/7149435) |
| 16 | Phantom NIC / VMware driver residue (guest evidence) | DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) / HYPERVISOR_ERROR (0x20001) | -- (GENERAL-KNOWLEDGE) / [7132519](https://access.redhat.com/solutions/7132519) |
| 17 | Legacy template compliance (cluster) | HYPERVISOR_ERROR (0x20001) / 0x7B | [7132519](https://access.redhat.com/solutions/7132519), [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407) |
| 18 | InstanceType topology compliance (cluster) | MEMORY_MANAGEMENT (0x1A) | [7136486](https://access.redhat.com/solutions/7136486) |
| 19 | Preference compliance audit (cluster) | HYPERVISOR_ERROR (0x20001) / 0x7B / 0x5D | [7132519](https://access.redhat.com/solutions/7132519), [7144828](https://access.redhat.com/solutions/7144828), [7025407](https://access.redhat.com/solutions/7025407), [7125237](https://access.redhat.com/solutions/7125237) |
| 20 | Prometheus alert coverage (cluster) | n/a -- reports alert blind spots | n/a |
| 21 | virtio-win driver source attached (containerDisk/CD-ROM); also checks the image against a known-bad-digest list | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7141291](https://access.redhat.com/solutions/7141291) / [7118237](https://access.redhat.com/solutions/7118237) |
| 23 | Migration virtio-boot first-boot evidence (migrated + already virtio + never booted) | INACCESSIBLE_BOOT_DEVICE (0x7B) | [7143678](https://access.redhat.com/solutions/7143678) |
| 24 | AMD hv-tlbflush kernel floor (stream/OCP-aware; runtime domain XML authoritative) | SYSTEM_SERVICE_EXCEPTION (0x3B) / IRQL_NOT_LESS_OR_EQUAL (0xA) / BAD_POOL_HEADER (0x19) / PFN_LIST_CORRUPT (0x4E) | [7147022](https://access.redhat.com/solutions/7147022) |
| 25 | SATA bus emulation latency (all disks, excludes virtio-win driver cdrom) | KERNEL_DATA_INPAGE_ERROR (0x7A) / MEMORY_MANAGEMENT (0x1A) / PAGE_FAULT_IN_NONPAGED_AREA (0x50) / CRITICAL_PROCESS_DIED (0xEF) | [7144736](https://access.redhat.com/solutions/7144736) |
| 26 | Storage fabric stall (node-level I/O flatline, live Prometheus query, UNVALIDATED thresholds) | downstream guest effects: KERNEL_DATA_INPAGE_ERROR (0x7A) / MEMORY_MANAGEMENT (0x1A) / PAGE_FAULT_IN_NONPAGED_AREA (0x50) / CRITICAL_PROCESS_DIED (0xEF) | [7140879](https://access.redhat.com/solutions/7140879) |
| 27 | Panic device coverage (QMP guest-panic detection prerequisite; INFO/PASS below OCP Virt 5.0.0 GA) | n/a -- reports whether a guest-panic event can be observed at all | [7149179](https://access.redhat.com/solutions/7149179) |

## Gate behavior notes

- **Gate 6** (`evictionStrategy=None`) is always a hard **FAIL**.
- **`--strict` mode** promotes migration-critical warnings (gates 7, 9, 10, and the vCPU limit of gate 14)
  to hard failures.
- **Gate 8 (AMD Family 1Ah):** microcode probe uses `oc debug` (a short-lived
  privileged pod). Set `BSOD_SKIP_MICROCODE_PROBE=1` to skip (UNKNOWN, not a
  pass). The fix itself is a **hardware-vendor firmware/BIOS update** --
  [KCS-7132511](https://access.redhat.com/solutions/7132511)'s own Resolution
  text is "check with your hardware vendor to apply the latest firmware."
  Neither Red Hat nor a kernel/OCP update can deliver this microcode version.
- **Gate 10:** confirm guest virtio-win &gt;= 1.9.53 via QGA/collector, not
  the cluster stream floor alone. [KCS-7136486](https://access.redhat.com/solutions/7136486).
  If the running queue count cannot be confirmed, the gate reports UNKNOWN
  (not a pass). Confirm with `oc exec -n <ns> virt-launcher-<pod> -c compute
  -- virsh dumpxml 1 | grep queues=`.
- **Gate 11** queries the in-cluster Thanos/Prometheus for the 1h worst-direction
  disk latency (`bsod:vmi_disk_latency:worst_1h`, falling back to raw KubeVirt
  counters). Absence of data is UNKNOWN, never a pass. Opt out with
  `BSOD_SKIP_PROM_QUERY=1`. Cross-check `BSODRisk_StorageLatency*`.
  [KCS-7132512](https://access.redhat.com/solutions/7132512). **virtio-win
  1.9.49 relabel note:** that package version changes the resulting stop code
  from `0x1A` (MEMORY_MANAGEMENT) to `0xEF` (CRTCL_PROCESS_DIED) -- it does
  NOT fix the underlying storage-latency issue. A guest reporting `0xEF`
  after a driver upgrade still has the same root cause as `0x1A`/`0x7A`/`0x50`
  and still needs the storage-latency investigation this gate flags.
- **Gates 15 and 16** evaluate guest evidence under `BSOD_GUEST_EVIDENCE_DIR`
  (default `./bsod-qga-collect`) via `scripts/lib/driver-verdict.sh` and the
  `PhantomNICConfig.csv` / `PhantomDevices.csv` artifacts
  `collect-windows-guest-info.ps1` writes. An absent CSV with an otherwise
  populated guest directory means "checked, found none," not "not assessed."
  Only a missing guest-evidence *directory* is UNKNOWN (`[UNKN]`). UNKNOWN is
  not a WARN: a WARN asserts a risk was found. Missing guest evidence blocks
  only with `--require-guest-evidence`.
- **Gate 16** FAILs when a VMware driver still runs in Windows
  (`vmware_drv_list.csv`). [KCS-7132519](https://access.redhat.com/solutions/7132519)
  links only an active VMMemCtl driver to a crash; other running VMware drivers are
  general advice. VMware devices that no longer exist, such as "VMware SVGA 3D", and
  old network cards only WARN. Without `vmware_drv_list.csv` the driver check is UNKNOWN.
- **Gates 17-19** are shift-left cluster-scope audits of templates,
  instancetypes, and preferences. Gate 18 skips on OCP &lt; 4.14 (InstanceType
  API not GA). Gate 19 produces a hard FAIL if a Windows preference is
  completely missing `preferredHyperv`.
- **Gate 20** does not assess BSOD risk -- it assesses whether the alerting
  layer can see your VMs. `BSODRisk_MemoryPressure` and
  `BSODRisk_EvictionBlocked` select Windows VMs with
  `kubevirt_vmi_info{os=~"windows|win.*"}`; that `os` label comes from the
  VMI's `vm.kubevirt.io/os` annotation. VMs built from raw manifests,
  Terraform, or some MTV paths carry no `os` label and those two alerts
  **never fire for them**. Gate 20 reports "N of M Windows VMs are invisible"
  as a cluster-scope summary **and** on each affected VM's own verdict line.
  It also flags OCP older than 4.14, where kube-state-metrics does not export
  node labels by default. Pass `--suggest-annotate` to print (not execute) the
  `oc patch vm ... --type=merge` command for the nested annotation. Weighted
  in the lowest risk domain ("coverage") so this finding alone never moves a
  VM's tier.
- **Instancetype/preference resolution** (all OCP versions): VMs referencing
  instancetypes/preferences have sparse `spec.template.spec.domain`; the audit
  resolves the effective config from the running VMI (preferred) or the
  referenced preference (fallback).
- **Gate 21** is distinct from Gate 15 (grades an already-installed driver)
  and Gate 1 (grades the boot disk bus): it checks whether a virtio-win source
  was ever attached for a virtio/scsi-bus boot disk. It PASSes when guest
  evidence already confirms an installed driver, and does not apply to
  `sata`/`usb`-bus boot disks.
- **Gate 14** also checks how large a VM can grow. For hotplug, OpenShift Virtualization
  reserves 4 times the CPUs and memory that you set. Above 255 vCPUs, Windows may not find
  its boot disk ([KCS-7150614](https://access.redhat.com/solutions/7150614)); by default,
  64 vCPUs are enough for that. Windows 11 on AMD can fail to boot from about 1 TiB
  ([KCS-7150086](https://access.redhat.com/solutions/7150086)), so from 256 GiB by default.
  Set `cpu.maxSockets` and `memory.maxGuest` to limit the growth. The check follows the
  cluster's live update settings, and passes a VM whose Windows already runs.
- **Gate 21's known-bad-image check** (KCS-7118237, SOLUTION VERIFIED) is a
  separate, additional check beside the above: whether the attached
  virtio-win containerDisk image is itself a digest Red Hat has confirmed
  broken, independent of its reported version or the guest OS. It warns when
  the guest is Windows Server 2025 (the article's reported symptom) or when
  the guest OS could not be identified at all (a conservative extension, since
  an unidentified guest cannot be ruled out as Server 2025 either); a guest
  positively identified as any other Windows version is not warned. A
  `:latest`-pinned image can never match, since the check only recognizes a
  specific immutable digest.
- **Gate 23** (KCS-7143678) is a THIRD, distinct finding from Gates 1 and 21:
  a recently-migrated VM (forklift/MTV/VMware annotation) whose boot disk is
  ALREADY virtio and already has a virtio-win source attached, but has never
  actually completed a successful boot on that virtio configuration.
  Attaching more virtio-win media does NOT clear it -- unlike Gate 21, which
  PASSes as soon as a source is attached or any driver-version evidence
  exists regardless of age. Evidence of a successful boot requires the VM to
  be CURRENTLY running (QGA reporting guest OS info, or guest evidence
  collected while running); a stopped VM's historical driver-version
  evidence does not clear the finding. Recovery is the staged procedure:
  switch the boot disk back to SATA, confirm a successful boot, then return
  to virtio via KCS-7025407 -- not KCS-7060331's drvload/dism/bcdboot
  sequence, which is for the unrelated i440fx-to-q35 scenario.
- **Gate 24** ([KCS-7147022](https://access.redhat.com/solutions/7147022))
  grades the VM's scheduled node against per-RHEL-stream kernel floors
  (el9_6/el9_8/el10_2), falling back to an OCP z-stream floor when the
  node's kernel stream has no published floor yet, and reports UNKNOWN only
  when neither resolves -- never a silent PASS on an unlisted platform. It
  PASSes as a no-op ("not AMD") on Intel nodes, and stopped VMs defer with a
  PASS (no running VMI/node to check). Stop code 0x4E is ALSO an independent
  [KCS-7132511](https://access.redhat.com/solutions/7132511) (AMD microcode)
  cause -- the two root causes are unrelated, and the WARN message says so.
  Per the "runtime truth over static intent" rule, a running domain's own
  `<hyperv><tlbflush state=.../></hyperv>` XML is authoritative over the VM
  spec: the KCS workaround (`features.hyperv.tlbflush.enabled: false`) only
  takes effect after a full stop/start, so a spec that disables it while the
  live domain still shows `state="on"` still grades against the kernel
  floor. The workaround is a targeted mitigation for actively-crashing VMs
  only -- never apply it fleet-wide (it disables a TLB-shootdown
  optimization).
- **Gate 25** ([KCS-7144736](https://access.redhat.com/solutions/7144736),
  SOLUTION IN PROGRESS -- cited at GENERAL-KNOWLEDGE, not on the KCS trigger
  list) is a THIRD, distinct SATA-bus finding from Gate 1 (0x7B boot-disk
  staging risk) and Gate 23 (migrated-already-virtio-never-booted): it WARNs
  on ANY disk on the emulated SATA bus, not just the boot disk, since a data
  disk left on SATA (e.g. after an MTV Raw Copy Mode migration) shares the
  same emulation-latency exposure even when the boot disk is already virtio.
  It EXCLUDES cdrom-type devices -- KubeVirt tooling and Red Hat templates
  conventionally attach the virtio-win driver ISO as a SATA cdrom (Gate 21
  actively recommends having one attached), which is a one-time install
  mount, not the ongoing I/O-latency risk this article describes. Recovery
  is the SAME staged procedure as Gate 1's (KCS-7025407 Safe Boot Method /
  KCS-7144828 Secondary Disk Method); never switch the bus directly. A SATA
  boot disk legitimately produces both Gate 1's 0x7B finding and this gate's
  latency finding at once.
- **Gate 26** ([KCS-7140879](https://access.redhat.com/solutions/7140879)) is
  a NODE-level signal, graded on behalf of the VM's own scheduled node: it
  queries live Prometheus/Thanos for a FLATLINE of
  `rate(node_disk_io_time_seconds_total[5m])` -- the article's own public
  method for detecting a storage fabric stall, where the kernel is waiting
  indefinitely for an I/O acknowledgment that never arrives. A flatline alone
  is not enough -- a genuinely idle disk also has near-zero variance -- so
  this gate additionally requires the plateau be pegged HIGH (>= 95% busy,
  not just flat) before calling it a stall; that busy-ratio companion test is
  this framework's own addition, not stated by the article. The 15-minute
  window, 95% busy floor, and 1% variance ceiling are explicitly
  [UNVALIDATED] (not yet calibrated against a real cluster), and KCS-7140879
  is deliberately absent from the KCS trigger list for that reason. Like
  Gate 11, it degrades to UNKNOWN whenever a live query cannot be made or a
  VM is stopped (no scheduled node to evaluate) -- never to a silent PASS.
  The article's own "Private Notes" symptom string
  (`SyncVMI: context deadline exceeded`) is deliberately never surfaced in
  this gate's output; it is private operator-notes text, not the article's
  public guidance. Any guest BSOD observed during a firing window is treated
  as a SECONDARY effect of the infrastructure-level hang, not a guest-side
  root cause -- investigate the storage fabric/backend, not the guest.
  Each disk is judged on its own, and the message names the stalled ones. The
  gate reports "no disk data" and "the query failed" as separate UNKNOWNs.
- **Gate 27** ([KCS-7149179](https://access.redhat.com/solutions/7149179),
  panic device / pvpanic, SOLUTION IN PROGRESS) does not grade a BSOD
  trigger -- it grades whether one can even be OBSERVED. Without a
  configured panic device, KubeVirt/QEMU has no QMP channel to report a
  guest kernel panic at all, so this VM's crashes are structurally invisible
  to QMP-log-based crash detection regardless of what its own logs otherwise
  show. Availability has moved through four states on the article's own
  timeline: unavailable (pre-4.20), Alpha (4.20), Beta (4.21-4.22, no
  supported `featureGates` option yet), and GA (5.0.0+, on by default).
  Below GA this gate is ALWAYS `[ OK ]` regardless of panic-device presence
  -- the absence is the platform's current state, not something the
  customer can close themselves. As of this writing no OCP Virt stream has
  reached 5.0.0, so the WARN branch cannot fire on any currently shipping
  release. Once GA, it WARNs on a Windows VM with no panic device, or one
  configured with `isa`/`pvpanic` instead of the recommended `hyperv` (those
  two models need the virtio-win pvpanic driver just to be recognized AND
  stop the VM on panic instead of letting it finish writing its own crash
  dump). This device requires a full `virtctl restart` -- it cannot be
  live-added. Scored in the lowest-weight "coverage" domain, same as
  Gate 20: "this VM cannot be watched for a panic" is not the same claim as
  "this VM is at risk of one".

## Known limitations

These are deliberate, documented gaps -- not bugs. Plan around them.

### 1. Gate 4 WARNs on `host-model` / unset / `host-passthrough` without comparing per-node CPU feature sets

The gate WARNs whenever `cpu.model` is unset, explicitly `host-model`, or
`host-passthrough`. It does not inspect `cpu-feature.node.kubevirt.io/*`
labels across nodes, so it cannot tell a homogeneous cluster (false
positive) from a heterogeneous one (real 0x101 / 0x9C risk).

**Impact:** on a homogeneous cluster, triage the WARN against node labels. On
a heterogeneous cluster, take it at face value.

**Mitigation:** compare worker node CPU feature labels:

```bash
oc get nodes -l node-role.kubernetes.io/worker -o json |
  jq -r '.items[] | .metadata.name as $n | .metadata.labels
    | to_entries[] | select(.key | startswith("cpu-feature.node.kubevirt.io/"))
    | "\($n)\t\(.key)=\(.value)"'
```

If every schedulable virt worker exposes the same feature set, the WARN is
the conservative default. If features differ, pin `spec.template.spec.domain.cpu.model`
to a named model that all targets can provide. Attach gate `--json` to the
support case.

### 2. `BSODRisk_DriverVersionOutdated` fallback is not stream-aware

The alert's primary path uses the stream-aware `bsod_virtio_driver_outdated`
gauge and is correctly stream-aware. The fallback path (legacy textfile
collectors) uses a single universal floor. Details:
[`alerts/README.md`](../alerts/README.md) Limitations.

**Mitigation:** deploy the current `bsod-textfile-collector.ps1`. Confirm the
stream verdict with Gate 15 after guest collection.

### 3. Gate exit 0 does not mean "migration-safe"

`cnv-win-bsod-audit.sh` exits `0` when there are no `[FAIL]` gates. `[WARN]`
and `[UNKN]` are not reflected in the exit code unless you pass `--strict`,
`--fail-on-unknown` or `--require-guest-evidence`.

**Mitigation:** always review the printed WARN and UNKN counts before a
migration wave.

### 4. QGA sensitive-data retrieval is size-guarded

`--include-sensitive-data` produces a timestamped `SystemInfo_*.zip`. The
fleet script auto-retrieves it only when at or under `--max-dump-mb`
(default 200 MB). Larger bundles stay on the guest with a WARN. There is no
`oc cp` path -- the file lives inside the Windows guest disk. Delete the
guest-side copy after manual retrieval.

### 5. `BSODRisk_MemoryPressure` / `BSODRisk_EvictionBlocked` depend on `vm.kubevirt.io/os`

Both alerts filter on `kubevirt_vmi_info{os=~"windows|win.*"}`. That label
comes only from the `vm.kubevirt.io/os` annotation (common-template /
instancetype webhook). It is unrelated to QEMU Guest Agent.

**Pre-flight:**

```bash
oc get vm <vm-name> -n <namespace> \
  -o jsonpath='{.spec.template.metadata.annotations.vm\.kubevirt\.io/os}{"\n"}'
oc get vmi <vm-name> -n <namespace> \
  -o jsonpath='{.metadata.annotations.vm\.kubevirt\.io/os}{"\n"}'
```

Empty or non-matching output means those two alerts cannot fire. Gate 20
reports the same gap. Remediation:

```bash
oc patch vm <vm-name> -n <namespace> --type=merge \
  -p '{"spec":{"template":{"metadata":{"annotations":{"vm.kubevirt.io/os":"win2k22"}}}}}'
```

Restart the VM (stop/start, not live migration) so a fresh VMI picks up the
annotation. Use the guest's real OS id when known (`win10`, `win2k22`,
`win2k25`, ...); `windows` is a last-resort generic.

### 6. `BSODRisk_StorageFabricStall` / Gate 26's offline analysis-engine counterpart needs a collector that does not exist yet

Gate 26 (the cluster-side audit script) always queries live Prometheus/Thanos
directly via `oc` and produces a real WARN/PASS/UNKNOWN verdict on a live
cluster, the same way Gate 11 does. The offline must-gather analysis engine's
equivalent rule only fires once per-disk numbers
(`disk_io_time_15m`: each device's average and standard deviation, the same
quantities Gate 26 checks live) are present in the
collected cluster metrics for that node. No collection script currently
populates them, so an offline analysis run today silently produces NO
finding at all for this check (not even UNKNOWN) -- the same deliberate
scope boundary already documented above for guest CPU/memory saturation,
applied to the storage domain instead of resource. A future collector that
snapshots this same Prometheus query would make the existing rule start
firing with no code changes.

### 7. Gate 27 / panic-device coverage's WARN branch cannot fire on any currently shipping OCP Virt release

Panic-device support (KCS-7149179) does not reach GA (on-by-default) until
OCP Virt 5.0.0. Gate 27 and its offline analysis-engine counterpart are both
written to be correct the day that ships, but as of this writing every OCP
Virt stream is pre-GA (unavailable, Alpha, or Beta), so both always report
`[ OK ]`/PASS regardless of whether a panic device is configured -- the same
situation already documented for `BSODRisk_GuestCrash` and the VirtIO VGA
memory-dump check (KCS-7141988) elsewhere in this framework. Today, Gate 27
provides no actionable signal on any real cluster; it is a forward-looking
placeholder, not a working detection mechanism yet. No mitigation is needed
today -- once a 5.0+ stream is available, re-validate this gate against a
live cluster before relying on its WARN branch for a real migration
decision.

### 8. No gate checks NFS/Trident mount-option tuning (KCS-7144736 / KCS-7144746) -- a deliberate scope decision, not an oversight

Every other performance- or configuration-tuning topic in this framework
that has a clear, structured cluster object to inspect gets a gate (Gate 25
for SATA bus choice, Gate 26 for storage-fabric stall). NFS/Trident
`nconnect` tuning does not, for two compounding reasons rather than one: (1)
the article itself frames every parameter as a baseline recommendation to
validate with NetApp support, not a pass/fail configuration state the way a
disk bus or a kernel floor is; and (2) unlike every resource kind this
framework's parsers already handle (`VirtualMachine`, `VirtualMachineInstance`,
`Node`, templates/instancetypes/preferences), a correct check would need a
NEW parser for `StorageClass`/`TridentBackendConfig` objects, including
correctly distinguishing an NFS-backed backend from an iSCSI-backed one
(Trident supports both through the same CRD shape) before even getting to
whether `nconnect` is set. The NFS Optimization section above documents the
full procedure instead of a gate finding. `NFSERR_DELAY` specifically stays
a documented node-level `mountstats` diagnostic, intentionally not wired
into any gate's evidence collection.

**Mitigation:** apply the NFS Optimization section above directly when
Windows VMs sit on NFS-backed Trident storage; there is no gate finding to
watch for.

## virtio-win version matrix

The required virtio-win version depends on the OCP/RHEL stream. A universal
threshold does **not** work. Canonical numbers:
`shared/virtio-win-thresholds.json`.

| OCP Version | RHEL Stream | Max virtio-win | Key missing fixes |
|-------------|-------------|----------------|-------------------|
| 4.22+ | RHEL 10.1 | **1.9.57** | None (all fixes available) |
| 4.19-4.21 | RHEL 9.6 | **1.9.57** | None (all fixes available) |
| 4.16-4.18 | RHEL 9.4 | **1.9.46** | Multiqueue fix (1.9.53), VGA dump fix (1.9.57) |
| 4.13-4.15 | RHEL 9.2 | **1.9.34** | All major BSOD fixes |
| 4.12 | RHEL 8.6 | **1.9.24** | All major BSOD fixes |

For OCP &lt; 4.19, install virtio-win 1.9.57 or later from Red Hat's virtio-win ISO
([KCS-7142138](https://access.redhat.com/solutions/7142138)), then restart Windows. An OCP upgrade alone does not change the driver inside Windows. Until then, tune IoTimeoutValue and avoid the VGA adapter.
Multiqueue cannot be turned off in the VM settings.

## Guest-side collector

`collect-windows-guest-info.ps1` runs inside Windows (PowerShell 5.1+).
Fleet equivalent: `cnv-qga-fleet-collect.sh` (no RDP).

```powershell
Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope Process -Force
.\scripts\collect-windows-guest-info.ps1 -VirtioDrive D
```

```bash
./scripts/cnv-qga-fleet-collect.sh --namespace <ns> --all-windows --output ./bsod-qga-collect
```

The collector:

1. Grades **VirtIO package version** against stream-aware baselines
   (`shared/virtio-win-thresholds.json`)
2. Detects **WSL / Hyper-V / VirtualMachinePlatform** (0x20001 risk)
3. Notes the **display adapter** (VirtIO GPU dump caveat,
   [KCS-7141988](https://access.redhat.com/solutions/7141988))
4. Enumerates **phantom VMware devices** (VMMemCtl, vmxnet, SVGA residue)
5. Audits **IoTimeoutValue** for viostor/vioscsi
6. Captures an **I/O performance baseline** via performance counters
7. Reads the **MTV firstboot log** for driver injection errors
8. Audits **CrashDump** configuration and pagefile sizing
9. Records **Windows version and KB** patch level
10. Checks **QEMU Guest Agent** service status and start type
11. Optionally invokes Red Hat **CollectSystemInfo.ps1** (`-IncludeSensitiveData`
    includes MEMORY.DMP; default off)
12. Exports QGA-compatible artifacts (`virtio_version.txt`,
    `PhantomDevices.csv`, `vmware_drv_list.csv`, `InstalledKBs.json`, …)
    for Gates 15/16
13. Optional **`-Remediate`**: IoTimeoutValue, CrashDumpEnabled, QGA
    service, phantom VMware device removal, with registry backup and
    `remediation.log`. `-Remediate -Export <reg|ansible|both>` writes a
    reviewable artifact instead of mutating the guest.

**Exit codes:** `0` = success, no findings; `10` = audit findings (no
remediation); `11` = partial remediation; `12` = remediation failures.

Sensitive dump collection is **opt-in**. Default collection does not pull
MEMORY.DMP or minidumps.

### Exit-code conventions (this distribution)

| Tool | Exit 0 | Other codes |
|------|--------|-------------|
| `collect-windows-guest-info.ps1` | Success, no findings | `10` findings / `11` partial remediation / `12` remediation failure(s) |
| `scripts/cnv-win-bsod-audit.sh` | No `[FAIL]` gates. **WARN and UNKN may still be present. Exit 0 is not migration-safe.** | `1` = one or more `[FAIL]`, a check that could not run (`--fail-on-unknown`), or missing guest evidence (`--require-guest-evidence`) |

### How the Collector Gets Into the Guest

Versions before v0.31.0 ran these scripts from folders standard users can write
to; see [BSOD-SA-2026-001](security/advisories/BSOD-SA-2026-001-guest-script-privilege-escalation.md).

`cnv-qga-fleet-collect.sh` runs the collector through the guest agent as
**LocalSystem**, so it only runs a script it can prove is its own. It reads the
agent's list of allowed commands and picks one of three modes:

| Guest agent allows | What happens |
|---|---|
| Uploads, reads and commands | A fresh copy is uploaded, checked and run. This is the default; `--stage` is still accepted and does nothing extra. |
| Reads and commands, not uploads | A copy you placed in `C:\Program Files\bsod-detection\` is used, if its SHA-256 matches this version. |
| No commands or no reads | Nothing is run. The VM is reported as "blocked by guest-agent policy" and manual steps are printed. |

Blocking guest-agent file transfer is a common and reasonable security setting.
The script never works around it, and the manual route is a supported method.

Uploaded and pre-placed copies go through the same checks:

1. A new folder, `C:\Program Files\bsod-run-<random>`, is created with an ACL
   that allows only `SYSTEM` and `Administrators`. Standard users cannot create
   folders there, so nobody can prepare it in advance.
2. The owner and ACL are read back. Any other account stops the run for that VM.
   The check uses SIDs, so the Windows display language does not matter.
3. Every file in the folder must match the SHA-256 of the local copy, with none
   missing and none extra.
4. The collector runs, its results are fetched, and the folder is deleted.

The folder is kept, and its path printed, when it holds something you may still
need: remediation backups, a diagnostic bundle that was not retrieved, or a run
that timed out. Delete it when you are done.

#### Manual collection

Use this when the guest agent blocks uploads or commands. With your own tools
(SCCM, Group Policy, Ansible), copy these files to
`C:\Program Files\bsod-detection\`, keeping the layout:

```text
collect-windows-guest-info.ps1
virtio-win-thresholds.json              (from shared/)
lib\Get-StreamDriverVerdict.ps1
lib\Export-RemediationArtifact.ps1
```

If commands are allowed, run `cnv-qga-fleet-collect.sh` as usual; it finds this
copy. Otherwise run it in the guest from an elevated PowerShell window. Set
`-OCPVersion` to your OpenShift version (for example `4.18`); without it the
collector cannot apply your cluster's driver thresholds. Then copy the contents
of `out` to `<output>/pre-flight/vms/<namespace>/<vm>/guest/`:

```powershell
cd 'C:\Program Files\bsod-detection'
.\collect-windows-guest-info.ps1 -OutDir 'C:\Program Files\bsod-detection\out' -OCPVersion <x.y>
```

> **Copies in `C:\DebugInfo` are no longer used.** Standard users can create and
> fill that folder. Delete any collector there and use the folder above.

## Storage latency calibration

`BSODRisk_StorageLatencyElevated` / `High` / `Burst` / `Trending` use
thresholds from `shared/storage-latency-thresholds.json` (0.5s sustained
warning / 1.0s sustained critical / 5s burst). Calibration is **PARTIAL**.
See `_calibration_status` in that JSON for what the 2026-07-29 workshop
measurement did and did not establish.

Before fleet rollout, run `scripts/cnv-storage-latency-calibrate.sh` against
a cluster with real production Windows I/O and confirm healthy VMs sit well
below `sustained_warn_seconds`. Exit codes: `0` = within thresholds, `1` =
exceeds WARN/CRITICAL, `2` = calibration could not complete (re-run; do not
record). Adjust thresholds only in the JSON (never hardcode in alert YAML).

## NFS Optimization (NetApp Trident, KCS-7144736 / KCS-7144746)

[KCS-7144736](https://access.redhat.com/solutions/7144736)'s own "NFS
Optimization" section notes that RHEL/RHCOS NFS client defaults are
conservative for broad compatibility, and that NetApp Trident NFS-backed
storage classes benefit from tuning both the NFS client parameters and the
NetApp ONTAP backend settings together to reduce latency spikes and improve
concurrent I/O handling under Windows' latency-sensitive paging workload.
This is wave-e-nfs, a separate discussion from Gate 25's SATA-bus finding
above (a different disk-bus emulation mechanism, not NFS-specific) --
`7144736` is cited here at `[GENERAL-KNOWLEDGE]`, same as the Gate 25 bullet,
and is not on the KCS trigger list.

For the full, verbatim step-by-step procedure (Trident backend mount
options, a MachineConfig-based NFSv4.1 client slot-table tuning unit, and an
incremental ONTAP server-side session-slot rollout plan), see
[KCS-7144746: incremental NFS/ONTAP tuning](#kcs-7144746-incremental-nfsontap-tuning)
below.

### KCS-7144746: incremental NFS/ONTAP tuning

[KCS-7144746](https://access.redhat.com/solutions/7144746) ("Suggested NFS
mount optimizations with NetApp Trident storage on OpenShift", SOLUTION
VERIFIED) is cited here at `[GENERAL-KNOWLEDGE]` -- same tier as KCS-7144736
above -- and is **deliberately not added** to `kcs_trigger_articles`: like
7144736, it describes a performance-tuning procedure, not a confirmed BSOD
trigger mechanism of its own. The article's own caveat applies verbatim:
these are baseline recommendations, not definitive configurations for every
environment -- work with NetApp support to confirm the right values for a
specific deployment.

Apply Steps 1 and 2 first as a baseline and re-evaluate performance. Only
move to Step 3 if VMs are still underperforming.

**Step 1 -- Trident backend mount options.** Set `nconnect=8` on either the
`TridentBackendConfig` or the `StorageClass`:

```yaml
kind: TridentBackendConfig
spec:
  nfsMountOptions: sec=sys,nconnect=8
```

A `StorageClass` edit instead needs `mountOptions: [sec=sys, nconnect=8]`,
and because `mountOptions` is immutable, the `StorageClass` must be deleted
and recreated under the **same name** for PVC continuity. Either way, nodes
need a reboot to flush existing mounts, and already-running VMs need a live
migration or a start/stop cycle afterward so their PVs remount under the new
option -- no PV or VM spec change is required beyond that.

**Step 2 -- NFSv4.1 client slot-table tuning (MachineConfig, worker then
master).** A `nfs-slot-tuning.service` oneshot systemd unit loads the
`sunrpc`/`nfs` kernel modules (so their `/sys/module/.../parameters/` paths
exist even on a node that isn't currently using NFS) and writes two LIVE
kernel parameter values:

| Parameter | Value | Layer | Note |
|-----------|-------|-------|------|
| `/sys/module/nfs/parameters/max_session_slots` | `1024` | NFSv4.1 session fore-channel slots | `1024` is the kernel's hard ceiling (`NFS4_MAX_SLOT_TABLE`) -- the client requests this, the server negotiates down (ONTAP commonly grants ~180). Only applies to NFSv4.1+ sessions; has no effect if a mount negotiates down to v4.0/v3. |
| `/sys/module/sunrpc/parameters/tcp_max_slot_table_entries` | `128` | RPC transport slots, per TCP connection | **This is a LOWER CAP, not an increase.** The modern kernel default ceiling is `65536` with dynamic growth; setting `128` sets an explicit lower limit. `128` RPCs/transport far exceeds real need, so this is harmless -- do not describe it as "raising" the slot table. |

Apply as two parallel `MachineConfig` objects (worker pool first, confirm
`UPDATED=True`/`DEGRADED=False` before applying master), per KCS-7144746's
own `mc-nfs-tuning-worker.yaml` / `mc-nfs-tuning-master.yaml` manifests.
Reverting is a `oc delete machineconfig` of both, one pool at a time
(`worker` first) -- each apply/revert triggers a full serial rolling
reboot of that pool, so budget a maintenance window and confirm
`PodDisruptionBudget`s won't block the drain.

**Step 3 -- ONTAP-side incremental session-slot rollout (server only).**
The ONTAP SVM option `-v4.x-session-num-slots` controls the NFSv4.1/4.2
session slot table size (default `180`, range `1`-`2000`, advanced
privilege, per-SVM). Both sides advertise a maximum during `CREATE_SESSION`
and the session negotiates down to `min(client-offer, server-offer)` --
effective concurrency is bounded by whichever side is lower.

KCS-7144746's own guidance is a deliberately asymmetric rollout: the
**client-side** `max_session_slots` from Step 2 is raised to `1024` in ONE
step (it's just a client ceiling/request, not itself disruptive), while the
**ONTAP server-side** value is walked up incrementally -- default 180 is
kept and monitored first, then raised in `+256` steps (`256` -> `512` ->
`768` -> `1024`), validating at each step before proceeding, since slot
tables consume ONTAP server memory per session and a server-side change is
the more disruptive side to get wrong:

| Rollout step | Value | ONTAP command |
|--------------|-------|----------------|
| Step 0 | 180 (default) | *(keep default; enable monitoring)* |
| Step 1 | 256 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 256` |
| Step 2 | 512 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 512` |
| Step 3 | 768 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 768` |
| Step 4 | 1024 | `vserver nfs modify -vserver <svm> -v4.x-session-num-slots 1024` |

The change only affects NEW sessions -- an already-established NFSv4.x
session keeps its negotiated slot count until torn down (client remount or
session expiry). To revert, set `-v4.x-session-num-slots 180` and remount
affected clients to force renegotiation.

**NFS delays (`NFSERR_DELAY`) -- documented here, not a gate.** KCS-7144736
separately documents `mountstats -n | grep NFSERR_DELAY` as a node-level
diagnostic for in-flight server-side I/O delays. This framework deliberately
does not implement a second detection mechanism for it inside Gate 25 or any
other gate -- it is an operator-run, node-level counter check, not a
per-VM/per-cluster signal this framework's architecture collects. Optionally
enable the `node-exporter` `mountstats` collector (disabled by default; see
KCS-7144746's own `cluster-monitoring-config` snippet) to get
`node_mountstats_nfs_*` Prometheus metrics instead of running the command
manually on each node.

## Vendor routing (KCS-7129390)

Always open **both** a Red Hat case and a Microsoft case.

| Scenario | Contact first |
|----------|----------------|
| After VMware migration | Red Hat |
| After virtio-win driver update | Red Hat |
| After OCP/CNV platform upgrade | Red Hat |
| After Windows Update | Microsoft |
| Random one-off, no recent change | Microsoft |
| After Windows configuration change | Microsoft |

[KCS-7129390](https://access.redhat.com/solutions/7129390).

## Opening a support case

1. Note the git tag of this snapshot (GitHub release tag).
2. Attach `cnv-win-bsod-audit.sh --json` output.
3. If guest collection ran, attach the relevant CSVs (`vmware_drv_list.csv`,
   `PhantomDevices.csv`, `virtio_version.txt`) without MEMORY.DMP unless
   you opted into sensitive data collection.
4. Do not clone an internal GitLab URL. This GitHub repository is the
   customer distribution.
