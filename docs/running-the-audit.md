# Running the audit

`scripts/cnv-win-bsod-audit.sh` checks Windows VMs for settings that can crash them. It changes nothing on
your VMs. The [Gate reference](gate-reference.md) explains each check.

**Exit code 0 does not mean that a migration is safe.** It means that no check failed. Always read the warnings
and the checks that had no result.

## First run

```bash
./scripts/cnv-win-bsod-audit.sh <namespace>             # all Windows VMs in a namespace
./scripts/cnv-win-bsod-audit.sh <namespace> <vm-name>   # one VM
```

Some checks need files from inside Windows, such as the driver version. Collect them, then run the audit again:

```bash
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows
./scripts/cnv-win-bsod-audit.sh <namespace>
```

The audit finds the files in `./bsod-qga-collect`. For another folder, set `BSOD_GUEST_EVIDENCE_DIR`. If your
guest agent blocks this, see [Manual collection](guest-collection.md#manual-collection).

## Results

| Output | Meaning |
|--------|---------|
| `[FAIL]` | A known crash risk or blocker. Fix it first. Exit code 1 |
| `[WARN]` | A risk to review. Exit code 0, unless `--strict` counts it as a failure |
| `[UNKN]` | No result. The next table shows which ones can block |
| `[ OK ]` | Passed. Shown only with `--verbose`; otherwise only counted |

The JSON report gives the `reason` for each `UNKNOWN`:

| `reason` | Meaning | Blocks with |
|----------|---------|-------------|
| `check-failed` | The check could not run, for example because a read was denied | `--fail-on-unknown` |
| `guest-evidence` | Nobody collected the files from inside Windows | `--require-guest-evidence` |
| `not-identified` | It is not known whether the VM runs Windows, so its findings are only possible ones | Never |
| `advisory` | The answer is not available, and running again does not change that | Never |

### Exit codes

| Code | `cnv-win-bsod-audit.sh` |
|------|--------|
| 0 | No `[FAIL]`. Warnings and unknown results can be there |
| 1 | At least one `[FAIL]`, or an `UNKNOWN` that you chose to block |

The other tools have their own codes:

| Tool | 0 | 1 | 2 |
|------|---|---|---|
| The analyzer of our must-gather image, run by hand | No failures found | It did not finish | It finished and found failures |
| Our must-gather image | Data collected, also when it found risks | The collection failed | Not used. Up to v0.38.0: failures found |

In scripts, do not use the exit code alone: read the output of `--json` for the audit, and `bsod/status.json` for
must-gather.

`--strict` counts these warnings as failures, because they matter most for a migration:

- **Gate 6:** no other node can take the VM
- **Gate 7:** WSL or nested virtualization
- **Gate 9:** `arch-capabilities` on AMD nodes
- **Gate 10:** virtio driver without the multiqueue fix
- **Gate 14:** more than 255 possible vCPUs

### Risk level

Each VM gets a risk level from its findings. The weights are in `shared/risk-scoring.json`. To use your own,
copy the file, change it and set `BSOD_RISK_WEIGHTS_OVERRIDE=/path/to/weights.json`. If that file does not
exist, the script warns you and uses the original.

## Choose the VMs

| Option | Effect |
|--------|--------|
| `<namespace> [vm-name]` | One namespace, or one VM |
| `-n`, `--namespace <ns>` | A namespace. Repeat it for more |
| `-A`, `--all-namespaces` | All namespaces that contain VMs. Needs cluster-wide [permissions](install.md#permissions) |
| `-l`, `--selector <label>` | VMs with this label, for example `app=migration-wave-1` |
| `--all-vms` | Also VMs without any OS information |
| `--vm-file <file>` | A VM from a JSON file that is not on the cluster yet. Also needs a namespace and a VM name |

By default the audit checks only Windows VMs. It uses the guest agent's report first, then the label or
annotation `vm.kubevirt.io/os` and similar metadata, and last the VM name. VMs that are known to run another OS
are skipped. VMs without any information are listed, with the command that labels them. With `--all-vms`, or
when you name such a VM, they are checked too, but their findings count only as `UNKNOWN`.

## Choose the checks

| Option | Effect |
|--------|--------|
| `--stop-code <codes>` | Only gates that belong to these Windows stop codes, for example `0x1A,0x7B` |
| `--only-gate <numbers>` | Exactly these gates, for example `1,2,21` |
| `--per-vm-only` | No checks of the whole cluster |
| `--cluster-scope-only` | Only checks of the whole cluster |

One stop code can belong to many gates: `0x7B` runs gates 1, 2, 14, 15, 17, 18, 19, 21 and 23. Gate 20 always
runs with `--stop-code`, because it checks the alerts. `--only-gate` leaves it out unless you name it. With both
options, a gate must match both.

```bash
# After a crash with MEMORY_MANAGEMENT, in all namespaces
./scripts/cnv-win-bsod-audit.sh --stop-code 0x1A -A

# Only the machine type, with an explanation why other gates were skipped
./scripts/cnv-win-bsod-audit.sh --only-gate 2 --verbose <namespace> <vm-name>
```

## Choose what blocks

| Option | Exit code 1 also for |
|--------|----------------------|
| `--strict` | The warnings listed under [Exit codes](#exit-codes) |
| `--fail-on-unknown` | A check that could not run. Use it when nobody reads the report |
| `--require-guest-evidence` | Missing files from inside Windows |

## Choose the output

| Option | Effect |
|--------|--------|
| `--verbose` | Every check with its full message and ready-made commands. Attach this to a support case |
| `--summary-only` | Only the summary and the table of VMs |
| `--json` | One JSON document |
| `--json=ndjson` | One JSON object per finding |
| `--output-dir <path>` | Also a report file per namespace and VM |
| `--no-color` | No colors. The variable `NO_COLOR` does the same |
| `--suggest-annotate` | Prints the commands that make VMs visible to all alerts. It does not run them |

```bash
./scripts/cnv-win-bsod-audit.sh --json <namespace> | jq '.vms[].findings[]'
./scripts/cnv-win-bsod-audit.sh -A --json=ndjson | jq 'select(.severity == "FAIL")'
./scripts/cnv-win-bsod-audit.sh -A --json=ndjson | jq 'select(.stop_code == "0x4E")'
```

Counts in the JSON document:

- `cluster_scope.fail_count`, `warn_count`, `unknown_count`: findings about the whole cluster only.
- `summary.fail`, `warn`, `unknown`: all findings, of the cluster and of every VM.
- `summary.pass`: the number of **VMs** without any finding. Do not compare it with the other counts.
- `assessed_count` of a VM: the checks that had a result. Without `warn_count` and `fail_count`, the rest
  passed.

## Checking a migration

### VMs in an MTV plan

```bash
./scripts/cnv-mtv-plan-gate.sh <plan-name> [plan-namespace]
```

It checks all VMs of the plan. VMs that are not migrated yet are checked with the data that MTV has about them.
The namespace is `openshift-mtv` unless you name another one. If the plan goes to another cluster, log in there
and run the script again, because the CPUs of the nodes matter.

### All plans

```bash
./scripts/cnv-mtv-fleet-readiness.sh [plan-namespace] --csv readiness.csv
```

It gives a result for each plan, so that you can decide which wave goes next.

| Option | Plan | All plans |
|--------|------|-----------|
| `--csv <file>`: one row per VM | Yes | Yes |
| `--json <file>` | Yes | No |
| `--strict`, `--fail-on-unknown`, `--require-guest-evidence` | Yes | Yes |
| `--verbose` | Every check of each VM | The full report of each plan |

### Automatic checks

MTV can check each VM before it migrates it and after it has started. See
[MTV hooks](../tekton/README.md#mtv-hooks). `cnv-mtv-source-check.sh` does the check of the source VM; MTV
passes its files to it.

### Which script for what

| Goal | Command |
|------|---------|
| One MTV plan before its migration | `cnv-mtv-plan-gate.sh <plan>` |
| All Windows VMs of the cluster | `cnv-win-bsod-audit.sh -A` |
| One stop code, after a crash | `cnv-win-bsod-audit.sh --stop-code 0x4E -A` |
| One single check | `cnv-win-bsod-audit.sh --only-gate 2 -A` |
| Results for another system | `cnv-win-bsod-audit.sh -A --json` |

After a migration, wait about 10 minutes before you collect guest files. MTV restarts Windows several times
at first. It is done when the service `firstboot` no longer exists in Windows.

## What the audit does on the cluster

It only reads, with one exception. If the cluster has AMD EPYC 9005 nodes (family 1Ah), Gate 8 runs
`oc debug node/<name>` to read their microcode version. That starts a privileged pod on the node for a few
seconds, and needs `cluster-admin`. `BSOD_SKIP_MICROCODE_PROBE=1` turns it off.

Gates 11 and 26 read metrics from the cluster's own Prometheus, with your login. `BSOD_SKIP_PROM_QUERY=1` turns
that off.

## Settings

| Variable | Default | Meaning |
|----------|---------|---------|
| `BSOD_GUEST_EVIDENCE_DIR` | `./bsod-qga-collect` | Folder with the files from inside Windows |
| `BSOD_SKIP_MICROCODE_PROBE` | `0` | `1` skips the microcode check of Gate 8. The result is `UNKNOWN` and never blocks |
| `BSOD_SKIP_PROM_QUERY` | `0` | `1` skips the metrics queries of Gates 11 and 26 |
| `BSOD_PROM_TIMEOUT` | `20` | Seconds to wait for each metrics query |
| `BSOD_RISK_WEIGHTS_OVERRIDE` | | Your own file with risk weights |
| `BSOD_CLUSTER_CACHE_DIR` | | Folder that keeps cluster data between runs, see below |
| `BSOD_CLUSTER_CACHE_TTL` | `900` | Seconds until that data is read again |

### Many separate runs

If you start the audit for many VMs in your own loop, each run reads the same nodes, templates, instance types
and preferences. Set `BSOD_CLUSTER_CACHE_DIR` to a folder to read them only once. `cnv-mtv-plan-gate.sh` does
this by itself.

- Data of single VMs is never kept, because it can change between two runs.
- Old data, and data of another cluster, is read again. Your own files in the folder stay untouched.

## Problems

| Problem | What to do |
|---------|------------|
| A VM is missing in the report | The audit does not know that it runs Windows. Use the command that the report prints to label it, or `--all-vms` |
| "Cluster data could not be read" | Check `oc whoami` and your [permissions](install.md#permissions) |
| Gates 11 and 26 have no result | The VM is stopped, or you lack `cluster-monitoring-view` |
| Gates 15 and 16 have no result | Collect the guest files, see [Guest collection](guest-collection.md) |
| Gate 8 has no result | You are not cluster administrator, or the check is turned off |
| Exit code 0, but the report shows warnings | This is intended. See [Exit codes](#exit-codes) |

## Audit and Technical Supportability Review

The Technical Supportability Review (TSR) of Red Hat checks a whole OpenShift cluster: nodes, storage, network,
operators, and also some settings of Windows VMs. It has its own must-gather image. This audit checks only the risk
of Windows crashes, but in more detail: each VM, what it really uses while it runs, and the files from inside Windows.

- **Use the TSR** for the general state of a cluster, for example before an update.
- **Use this audit** for Windows VMs, before a migration and after a crash. The TSR does not replace it.
- **Do both name the same VM with different results?** For a single Windows VM, use the result of this audit: it tells
  which value it found and where. If you think it is wrong, tell us.

Both collections can run in one command: [Collect everything with must-gather](after-a-crash.md#collect-everything-with-must-gather).
