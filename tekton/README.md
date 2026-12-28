# Tekton / Pipeline-as-Code Gate Integration

Run the BSOD risk gate as part of an automated migration pipeline using
Tekton Tasks or MTV hooks.

## Prerequisites

1. OpenShift cluster with Tekton Pipelines installed (OpenShift Pipelines Operator)
2. `oc` CLI access to apply manifests
3. Gate container image built and pushed (see `Dockerfile.gate` in project root)

## Quick Start

```bash
# 1. Apply RBAC
oc apply -f tekton/rbac.yaml

# 2. Apply Tekton Task
oc apply -f tekton/bsod-gate-task.yaml

# 3. Run a TaskRun against an MTV Plan
cat <<EOF | oc create -f -
apiVersion: tekton.dev/v1
kind: TaskRun
metadata:
  generateName: bsod-gate-
  namespace: openshift-cnv
spec:
  taskRef:
    name: bsod-audit-gate
  params:
    - name: plan-name
      value: "my-migration-plan"
    - name: plan-namespace
      value: "openshift-mtv"
  serviceAccountName: bsod-gate-sa
EOF
```

## Components

| File | Description |
|------|-------------|
| `rbac.yaml` | ServiceAccount, ClusterRole, and ClusterRoleBinding |
| `bsod-gate-task.yaml` | Tekton Task (v1 API) with Results |
| `bsod-gate-pipeline.yaml` | Example Pipeline with `when` guard |
| `bsod-mtv-hook.yaml` | MTV PreHook and PostHook, with their service account and roles |

## RBAC

The `bsod-audit-gate` ClusterRole grants read-only access to all resources
queried by the gate scripts:

- `virtualmachines`, `virtualmachineinstances`, `kubevirts` (kubevirt.io)
- `nodes`, `persistentvolumes` (core)
- `storageclasses` (storage.k8s.io)
- `hyperconvergeds` (hco.kubevirt.io)
- `templates` (template.openshift.io)
- `virtualmachineclusterinstancetypes`, `virtualmachineclusterpreferences`,
  `virtualmachineinstancetypes`, `virtualmachinepreferences` (instancetype.kubevirt.io)
- `plans`, `providers` (forklift.konveyor.io)
- `clusterversions` (config.openshift.io)

It also has OpenShift's `cluster-monitoring-view` role, which is read-only.
Gates 11 and 26 use it to measure storage latency and find stalled disks.

All verbs are `get` and `list` only. No write operations.

## Tekton Task Results

The `bsod-audit-gate` Task exposes these Results for downstream pipeline logic:

| Result | Description |
|--------|-------------|
| `verdict` | `PASS`, `WARN` or `FAIL` |
| `fail-count` | Number of VMs with FAIL status |
| `warn-count` | Number of VMs with WARN status |
| `unassessed-count` | Number of VMs whose checks could not be evaluated |

The full report is not a Result. Tekton limits all of a step's Results together
to about 4 KB, and a larger one fails the whole Task.

## Full report

The Task writes its full JSON report to an optional workspace named `report`, as
`bsod-gate-report.json`. Without the workspace, or if the file cannot be saved,
the report is printed to the task log between `BEGIN BSOD GATE REPORT` and
`END BSOD GATE REPORT`. Saving the report never changes the verdict.

**1. Create storage for the reports**

```bash
cat <<EOF | oc apply -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: bsod-gate-reports
  namespace: openshift-cnv
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
EOF
```

**2. Run the gate with the workspace**

Each run overwrites `bsod-gate-report.json`. Give each plan its own `subPath` to
keep the reports apart.

With a TaskRun:

```bash
cat <<EOF | oc create -f -
apiVersion: tekton.dev/v1
kind: TaskRun
metadata:
  generateName: bsod-gate-
  namespace: openshift-cnv
spec:
  serviceAccountName: bsod-gate-sa
  taskRef:
    name: bsod-audit-gate
  params:
    - name: plan-name
      value: "my-migration-plan"
  workspaces:
    - name: report
      subPath: my-migration-plan
      persistentVolumeClaim:
        claimName: bsod-gate-reports
EOF
```

With `tkn`:

```bash
tkn task start bsod-audit-gate -n openshift-cnv \
  --param plan-name=my-migration-plan \
  --workspace name=report,claimName=bsod-gate-reports,subPath=my-migration-plan \
  --serviceaccount bsod-gate-sa --use-param-defaults --showlog
```

With the example Pipeline (`bsod-gate-pipeline.yaml`), which passes its own
optional `report` workspace to the gate:

```bash
cat <<EOF | oc create -f -
apiVersion: tekton.dev/v1
kind: PipelineRun
metadata:
  generateName: bsod-gated-migration-
  namespace: openshift-cnv
spec:
  pipelineRef:
    name: bsod-gated-migration
  taskRunTemplate:
    serviceAccountName: bsod-gate-sa
  params:
    - name: plan-name
      value: "my-migration-plan"
  workspaces:
    - name: report
      subPath: my-migration-plan
      persistentVolumeClaim:
        claimName: bsod-gate-reports
EOF
```

**3. Read the report in a later task**

The gate's Task fails when the verdict is `FAIL`, and that stops the Pipeline.
Put the task that reads the report under `finally`, so it always runs:

```yaml
finally:
  - name: list-failed-vms
    workspaces:
      - name: report
        workspace: report
    taskSpec:
      workspaces:
        - name: report
      steps:
        - name: list
          image: quay.io/jburck/tekton-bsod-gate:v0.40.0
          env:
            - name: REPORT_DIR
              value: "$(workspaces.report.path)"
          script: |
            #!/usr/bin/env bash
            jq -r '.vms[] | select(.status == "FAIL") | "\(.vm): \(.detail)"' \
              "$REPORT_DIR/bsod-gate-report.json"
```

This task needs the workspace, so the Pipeline must require it too: remove
`optional: true` from the Pipeline's `report` workspace. Otherwise Tekton rejects
the run with `RequiredWorkspaceMarkedOptional`.

**Moving from the `report-json` Result**

`report-json` was removed. A Pipeline that still uses
`$(tasks.bsod-gate.results.report-json)` is rejected. Attach the `report`
workspace and read `bsod-gate-report.json` instead; the JSON is the same.

## What blocks

The verdict is `FAIL` when a VM has a failing check, or when a check could not
run, for example because a permission is missing. The report's `check_failed`
count shows the second case.

Missing guest evidence, such as the virtio-win driver version, gives `WARN`
and is listed under `COULD NOT BE CHECKED`. To include it:

1. Run `cnv-qga-fleet-collect.sh` and copy its output folder to a volume.
2. Attach that volume to the Task's optional `guest-evidence` workspace.
3. To also block VMs without evidence, set the `require-guest-evidence`
   parameter to `"true"`.

## Pipeline Integration

Use the `when` clause on subsequent tasks to block migration on FAIL:

```yaml
tasks:
  - name: bsod-gate
    taskRef:
      name: bsod-audit-gate
    params:
      - name: plan-name
        value: "$(params.plan-name)"
  - name: start-migration
    runAfter: [bsod-gate]
    when:
      - input: "$(tasks.bsod-gate.results.verdict)"
        operator: in
        values: ["PASS", "WARN"]
    taskRef:
      name: your-migration-task
```

Keep `strict` on (the default): warnings that matter for migration then count as `FAIL`. With only
`PASS`, the migration would hardly ever start, because Red Hat's own templates already cause warnings.
Read the warnings in the report before you migrate.

## MTV hooks

`bsod-mtv-hook.yaml` adds the checks to MTV itself. The PreHook runs just before
each VM is migrated, and stops that VM if a check fails. The PostHook checks the
imported VM and only reports.

| Source | MTV version | Use |
|--------|-------------|-----|
| VMware | 2.8 to 2.12, 5.0 | Planning check and hooks |
| OpenShift | 2.10 to 2.12, 5.0 | Planning check and hooks |
| OpenShift | 2.8, 2.9 | Planning check only |

On MTV 2.8 and 2.9, any hook makes a migration from OpenShift fail, whatever the
hook does (`invalid resource name ... may not contain '/'`).

1. Apply the hooks. The file uses the `openshift-mtv` namespace. Change it if
   your Plans are in a different one, because hooks run in the Plan's namespace.

   ```bash
   oc apply -f tekton/bsod-mtv-hook.yaml
   ```

2. Add them to each VM in the Plan:

   ```yaml
   spec:
     vms:
       - id: vm-101
         hooks:
           - {step: PreHook, hook: {name: bsod-prehook, namespace: openshift-mtv}}
           - {step: PostHook, hook: {name: bsod-posthook, namespace: openshift-mtv}}
   ```

3. If a VM fails at the PreHook, read the reason in the hook's pod:

   ```bash
   oc get pods -n openshift-mtv | grep hook
   oc logs -n openshift-mtv <pod>
   ```

**PostHook:** up to MTV 2.11, it runs seconds after MTV creates the VM, while Windows is
still starting. From MTV 2.12, MTV starts a Windows VM from VMware and waits up to 30
minutes for its restarts before the PostHook runs. The PostHook has no guest files, so
collect them and run the audit again. Wait a few minutes first: Windows can still restart
after MTV has finished (seen twice in the first 3 minutes on MTV 2.12.12).

**Free memory on MTV 2.12:** the imported VM must be able to start. If no node has enough
free memory, the migration waits there. A failed wait does not fail the migration.

**Upgrade from MTV 2.11 to 2.12:** if creating a StorageMap fails with `failed calling webhook
"storagemaps.forklift.konveyor"`, contact Red Hat Support. The upgrade from 2.11.9 to 2.12.11
left a webhook behind that 2.12 does not use. The upgrade from 2.12.12 to 5.0.1 did the same with
three webhooks. No migration could be created then (`migrations-mutate.forklift.konveyor`).

**MTV 5.0 without a VDDK image:** MTV 5.0.1 then reads the VMware disks with its own NFC client. If
vCenter does not support that, `ImageConversion` fails after the PreHook has passed. The log of the
conversion pod shows `nfc ticket: NfcGetVmFiles`. This comes from MTV, not from the hooks.

**Warm migrations:** the PreHook runs before the first copy, and MTV has no hook
just before the cutover. Run the planning check again before you start it.

### Settings

MTV passes only the `playbook` field on to a hook. This image does not run
Ansible. It reads its settings from that field, base64-encoded:

| Setting | Default | Meaning |
|---------|---------|---------|
| `step` | `PreHook` | `PreHook` or `PostHook` |
| `strict` | `true` | Block on confirmed risks that are normally warnings |
| `require-guest-evidence` | `false` | Also block when guest evidence is missing. Hooks have no access to collected evidence, so this blocks every Windows VM from OpenShift. |

```bash
printf 'step: PreHook\nstrict: false\n' | base64 -w0
```

A setting the hook does not know stops the migration.

With `strict: true`, a VMware VM with 64 or more vCPUs is blocked: with CPU hotplug it
can grow above 255 vCPUs, and Windows may not boot
([KCS-7150614](https://access.redhat.com/solutions/7150614)). MTV cannot set
`maxSockets`. Give the VM fewer vCPUs in vSphere first, or use `strict: false` and set
`maxSockets` after the migration.

### What is checked before a migration

| Source | Checks |
|--------|--------|
| VMware | Windows version against the target's CPUs (0x5D), Windows versions that are not certified or out of support, firmware, TPM, disk bus, number of sockets, largest CPU and memory size with hotplug, and Plan settings that leave out drivers (0x7B) |
| OpenShift | Gates 2, 3, 4, 5, 9, 10, 14, 15, 25 and 27 on the source VM's settings |

The report names each setting that your MTV version does not provide. A missing
setting is never a pass.

## Planning check

Run this when you plan a wave, and again before a warm cutover:

```bash
./scripts/cnv-mtv-plan-gate.sh <plan-name> <plan-namespace> --strict --fail-on-unknown
```

VMs that are not imported yet are checked with the same rules as the PreHook,
from the MTV inventory. This needs `python3` and read access to the Plan's
providers. If the inventory cannot be read, those VMs stay `PENDING` and the
output says why. Set `MTV_NAMESPACE` if MTV is not in `openshift-mtv`.

## Expected Runtime

- ~5-15 seconds per VM (dominated by `oc get` API calls)
- A 50-VM plan completes in ~5-10 minutes
- Task timeout is set to 30 minutes as safety margin

## Troubleshooting

- **RBAC errors:** Verify the ServiceAccount binding: `oc auth can-i get virtualmachines --as=system:serviceaccount:openshift-cnv:bsod-gate-sa`
- **Image pull errors:** Ensure the gate image is accessible from the cluster
- **Timeout:** Increase the step `timeout` in the Task if your plan has many VMs
- **Empty JSON output:** Check that `jq` is available in the image (it should be)
