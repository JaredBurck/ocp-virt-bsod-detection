# Checking a migration

Most Windows crashes after a migration have causes that you can find before you start: old drivers, CPUs that
Windows does not support, or leftovers from VMware. This page shows how to find them in time. There are three
kinds of migration, and you can have one, two or all of them:

| Migration | How | Start here |
|-----------|-----|------------|
| From VMware to OpenShift | A plan in the Migration Toolkit for Virtualization (MTV) | [Step by step](#migrate-from-vmware-step-by-step) |
| From one OpenShift cluster to another | A plan in MTV | [From another OpenShift cluster](#from-another-openshift-cluster) |
| Between the nodes of one cluster | Live migration, for example during an OpenShift update. No plan | [Live migration within a cluster](#live-migration-within-a-cluster) |

The scripts run the same gates as [the audit](running-the-audit.md), also for VMs that are still on VMware. They
change nothing on your VMs.

**Exit code 0 does not mean that a migration is safe.** It means that no check failed. Always read the warnings
and the checks that had no result.

## Which check, and when

For a migration with a plan:

| When | What to do |
|------|------------|
| You have no migration plan yet | [Check the target cluster](#1-check-the-target-cluster) |
| Your plans exist, but have not started | [Check the plans](#2-check-the-plans) and [fix the VMs on VMware](#3-fix-the-vms-on-vmware) |
| The migration runs | [Let MTV check each VM](#4-migrate) |
| The VMs run on OpenShift | [Check them again](#5-check-again-after-the-migration), with files from inside Windows |
| Later, without any migration | [Check regularly](#check-regularly) |

No single check is enough, because each moment shows something else:

| Risk | Before the migration | After the migration |
|------|----------------------|---------------------|
| Cluster: AMD microcode, templates, instance types, preferences | Yes | Yes |
| Windows version, against the CPUs of the nodes and Red Hat's list of certified guests | Yes | Yes |
| CPU and memory size | Yes | Yes |
| TPM, firmware, and plan settings that leave out drivers | Yes | No, too late |
| Version of the virtio drivers | No: MTV installs them during the migration | Yes, with guest files |
| Drivers and devices left from VMware | No | Yes, with guest files |
| Live migration, storage latency | No | Yes, while the VM runs |

## Migrate from VMware, step by step

Start with a small wave of VMs that are not critical. Fix what you find there before you migrate the next one.

### 1. Check the target cluster

You need no plan and no VM for this. Log in to the cluster that will run the VMs:

```bash
./scripts/cnv-win-bsod-audit.sh --cluster-scope-only -A
```

Fix every `[FAIL]` now, because it can affect many VMs. Also useful before the first wave:

- [Install the alerts](install.md), so that you see problems from the first day.
- [Compare your storage with the limits](storage.md#check-the-limits-with-your-storage). Slow storage is a common
  cause of crashes under load.

### 2. Check the plans

Create your plans in MTV, but do not start them. Then check one plan:

```bash
./scripts/cnv-mtv-plan-gate.sh <plan-name> [plan-namespace] --strict --fail-on-unknown
```

VMs that are not migrated yet are checked with the data that MTV has about them. The namespace is
`openshift-mtv` unless you name another one.

Or check all plans of a namespace, to decide which wave goes next:

```bash
./scripts/cnv-mtv-fleet-readiness.sh [plan-namespace] --strict --fail-on-unknown --csv readiness.csv
```

| Result | What to do |
|--------|------------|
| `BLOCKED` | Do not migrate. Fix the problems under `ACTION REQUIRED`, then check again |
| `REVIEW` | Nothing blocks the plan. Read each warning and decide: fix it now, or accept it |
| `CLEAR` | Every check passed. Continue, and check again after the migration |

Before the migration, `REVIEW` is normal: some checks need Windows to run on OpenShift.

| Option | One plan | All plans |
|--------|----------|-----------|
| `--strict`: [warnings that matter most](running-the-audit.md#exit-codes) also block | Yes | Yes |
| `--fail-on-unknown`: a check that could not run also blocks | Yes | Yes |
| `--require-guest-evidence`: missing files from inside Windows also block. For VMs from VMware, use it after the migration | Yes | Yes |
| `--csv <file>`: one row per VM | Yes | Yes |
| `--json <file>` | Yes | No |
| `--verbose` | Every check of each VM | The full report of each plan |

A plan is its own wave. To combine plans into waves, give them the same label, for example `wave=1`, and set
`WAVE_KEY=wave`.

The scripts need read access to the plans and providers, see [Permissions](install.md#permissions).

### 3. Fix the VMs on VMware

Some problems are easy to fix while the VM still runs on VMware, and hard when it does not boot any more:

| Problem | Fix before the migration |
|---------|--------------------------|
| Windows Server 2025 or Windows 11 goes to AMD nodes | Install Microsoft update KB5060829 or a later cumulative update ([Gate 9](gate-reference.md#gate-9-arch-capabilities-on-amd)). The check cannot see updates and still reports the VM |
| The VM has 64 or more vCPUs | Give it fewer in vSphere, or set `maxSockets` after the migration ([Gate 14](gate-reference.md#gate-14-cpu-and-memory-size)) |
| The VM has a TPM | MTV does not copy its contents. Suspend BitLocker and have the recovery key ready |
| The plan copies the disks without converting Windows (`skipGuestConversion`) | Install the virtio drivers in Windows first, or set `useCompatibilityMode: true` in the plan |
| Windows Server 2008 | Install KB4474419 first ([Windows Server 2008](virtio-win.md#windows-server-2008)) |
| The Windows version is not certified | No setting fixes this. Update Windows, or accept the risk ([certified versions](https://access.redhat.com/articles/4234591)) |

If you accept a warning that `--strict` blocks, run the plan check without `--strict`.

### 4. Migrate

MTV can run the checks by itself: just before it migrates a VM, and after it has created the VM. The first check
stops a VM that fails. Use this for many VMs, so that nobody can forget the check. See
[MTV hooks](../tekton/README.md#mtv-hooks) for the setup and the supported MTV versions.

**Warm migration:** check the plan again just before the cutover. MTV checks only before the first copy, and days
can pass until the cutover.

### 5. Check again after the migration

Only now can the checks see the drivers in Windows, and what VMware left behind.

1. Wait about 10 minutes, because MTV restarts Windows several times. It is done when the service `firstboot` no
   longer exists in Windows.
2. Collect files from inside Windows. This needs the
   [guest agent](guest-collection.md#install-the-guest-agent):

   ```bash
   ./scripts/cnv-qga-fleet-collect.sh --namespace <target-namespace> --all-windows
   ```

3. Check the plan again. The migrated VMs are now checked on OpenShift:

   ```bash
   ./scripts/cnv-mtv-plan-gate.sh <plan-name> [plan-namespace] --strict --fail-on-unknown --require-guest-evidence
   ```

4. Look at these results first:

   - [Gate 23](gate-reference.md#gate-23-first-boot-after-a-migration): did Windows boot from its new disk?
   - [Gates 10](gate-reference.md#gate-10-multiqueue-and-the-disk-driver) and
     [15](gate-reference.md#gate-15-driver-version): are the drivers new enough? If not,
     [install a newer version](virtio-win.md#install-a-newer-driver).
   - [Gate 16](gate-reference.md#gate-16-leftovers-from-vmware): does a VMware driver still run?

5. Start the next wave when no `[FAIL]` is left and you have read the warnings.

If a VM crashes, go to [After a crash](after-a-crash.md).

## Plans for another cluster

MTV can run on one cluster and migrate to another one. The plan exists only on the cluster with MTV, so the plan
check runs there and **cannot see the target cluster**. It checks only the source VMs, also after the migration, and
the result is at best `REVIEW`. Checks that depend on the release use the release of the cluster with MTV.

- **Before the migration:** also do [step 1](#1-check-the-target-cluster) on the target cluster. If its nodes have
  AMD CPUs, read [Gate 9](gate-reference.md#gate-9-arch-capabilities-on-amd):

  ```bash
  oc get nodes -L cpu-vendor.node.kubevirt.io/AMD
  ```

- **After the migration:** on the target cluster, collect the guest files and run
  `./scripts/cnv-win-bsod-audit.sh <target-namespace>` instead of the plan check.

## From another OpenShift cluster

The steps are the same, but more gates run before the migration, because the source VM already has OpenShift
settings and virtio drivers. Collect the guest files on the source cluster first, and set
`BSOD_GUEST_EVIDENCE_DIR` to that folder for the plan check. For the hooks you need
[MTV 2.10 or later](../tekton/README.md#mtv-hooks).

## Live migration within a cluster

OpenShift moves VMs to other nodes when it drains a node, for example during an update. Windows keeps running, and
its drivers do not change. The risk is in the differences between the nodes: another CPU, or no node that can take
the VM.

Check this before an OpenShift update, before you drain nodes, and after you add nodes with another CPU:

```bash
./scripts/cnv-win-bsod-audit.sh -A --only-gate 4,6,8,9,12,24
```

| Gate | Question |
|------|----------|
| [6](gate-reference.md#gate-6-behavior-during-a-node-drain) | Does the VM move during a drain, is it shut down, or does it block the drain? |
| [4](gate-reference.md#gate-4-cpu-model) | Can another node take the VM with its CPU model? |
| [12](gate-reference.md#gate-12-tsc-frequency-of-the-nodes) | Do the nodes have the same TSC frequency? A difference can crash Windows |
| [8](gate-reference.md#gate-8-amd-microcode), [9](gate-reference.md#gate-9-arch-capabilities-on-amd), [24](gate-reference.md#gate-24-kernel-fix-on-amd-nodes) | Only for AMD nodes: are they safe for Windows? |

Start with Gate 6: a VM with `[FAIL]` there is shut down during the drain. Gate 24 looks only at the node where the
VM runs now, so run the audit again after VMs have moved to AMD nodes.

The alerts [`BSODRisk_EvictionBlocked` and `BSODRisk_HeterogeneousCPUMigration`](alert-response.md#alerts-from-the-cluster)
warn about the same problems all the time.

## Check regularly

Risks also appear without a migration, for example with a new node type, an OpenShift update or a Windows update.
An OpenShift update also does not update the drivers inside Windows.

- **Before and after such a change:** collect the guest files and run the audit for all VMs:

  ```bash
  ./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows
  ./scripts/cnv-win-bsod-audit.sh -A
  ```

- **All the time:** [alerts and the fleet exporter](install.md) watch the VMs between two audits.
- **Many clusters:** distribute the alerts with [RHACM](../acm/README.md).
