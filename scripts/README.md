# Scripts

Gate pipeline, guest collection, and CI tooling for the BSOD Detection Framework.

## Operational Scripts

| Script | Language | Purpose | Requirements |
|--------|----------|---------|--------------|
| `cnv-win-bsod-audit.sh` | Bash | Per-VM BSOD risk audit (27 gates: 7 cluster-scoped + 22 per-VM; gates 9 and 20 run at both scopes) against cluster-side configuration | `oc` (logged in), `jq` |
| `cnv-mtv-plan-gate.sh` | Bash | Run the audit across every VM in an MTV (Forklift) Plan with per-VM verdict | `oc`, `jq`, `cnv-win-bsod-audit.sh` |
| `cnv-mtv-source-check.sh` | Bash | Check one VM that has not been migrated yet, from what MTV knows about it | `oc`, `jq`, `python3`, `cnv-win-bsod-audit.sh` |
| `cnv-mtv-hook.sh` | Bash | Entry point of the gate image; runs as an MTV PreHook or PostHook | `cnv-mtv-source-check.sh`, `python3` with PyYAML |
| `cnv-mtv-fleet-readiness.sh` | Bash | Fleet-wide readiness report across all MTV Plans in a namespace | `oc`, `jq`, `cnv-mtv-plan-gate.sh` |
| `cnv-qga-fleet-collect.sh` | Bash | Zero-touch guest data collection via QEMU Guest Agent (no RDP required) | `oc`, `jq`, QGA running in guest |
| `cnv-windows-exporter-fleet-install.sh` | Bash | Install `windows_exporter` in Windows VMs through the guest agent. See [`windows-exporter/README.md`](../windows-exporter/README.md) | `oc`, `jq`, guest agent running in the VM |
| `cnv-bsod-fleet-exporter.sh` | Bash | Runs the audit again and again and offers the results as metrics. Runs in a pod; see [`exporter/README.md`](../exporter/README.md) | `oc`, `jq`, `python3` |
| `cnv-storage-latency-calibrate.sh` | Bash | Compare your cluster's storage latency with the alert limits | `oc`, `jq`, `curl` |
| `collect-win2k8-kb-probe.cmd` | cmd | Checks one update on Windows Server 2008, where the PowerShell collector cannot run (KCS-7149435) | Run inside Windows Server 2008 |
| `collect-windows-guest-info.ps1` | PowerShell | Guest-side driver version check, evidence collection, and optional remediation | PowerShell 5.1+, run inside Windows VM |
| `must-gather-cmd.sh` | Bash | Prints one `oc adm must-gather` command with all images that fit the cluster; `--yes` also runs it. The old name `pg-must-gather-cmd.sh` still works. **Not in the public GitHub snapshot.** | `oc`, `jq` |
| `generate-dashboard-artifacts.sh` | Bash | Creates the ConfigMaps, the GrafanaDashboard CR, the Perses dashboards and the RHACM policy from the dashboard JSON | `python3`, `yq` or `python3-yaml` |

## Shared Libraries (`lib/`)

| File | Language | Purpose | Consumers |
|------|----------|---------|-----------|
| `lib/driver-verdict.sh` | Bash | Stream-aware virtio-win driver version verdict logic | `cnv-win-bsod-audit.sh`, `tests/test_bash_verdict.sh` |
| `lib/Get-StreamDriverVerdict.ps1` | PowerShell | Stream-aware driver verdict logic (PowerShell equivalent) | `collect-windows-guest-info.ps1`, `tests/test_ps_verdict.ps1` |
| `lib/gates/gate-*.sh` | Bash | One file per gate | `cnv-win-bsod-audit.sh` |
| `lib/finding-text.sh`, `lib/audit-report.sh` | Bash | Title, reason and fix of each message, and the summary | The audit, the plan gate and the fleet report |
| `lib/risk-scoring.sh` | Bash | Risk score and tier, the same as in the analyzer | `cnv-win-bsod-audit.sh` |
| `lib/prom-query.sh` | Bash | Metrics queries, for example of Gates 11 and 26 | `cnv-win-bsod-audit.sh`, `cnv-mtv-plan-gate.sh`, must-gather |
| `lib/windows-vm-selector.sh` | Bash | Which VMs run Windows, from `shared/windows-vm-selector.json` | All scripts that select Windows VMs |
| `lib/qga-guest.sh` | Bash | Guest agent calls and the protected folder in Windows. Embedded in the two fleet scripts | `cnv-qga-fleet-collect.sh`, `cnv-windows-exporter-fleet-install.sh` |
| `lib/mtv-source.py` | Python | Turns MTV's data about a source VM into a VM that the gates can check | `cnv-mtv-source-check.sh`, `cnv-mtv-hook.sh` |
| `lib/serve-metrics.py` | Python | Web server of the fleet exporter | `cnv-bsod-fleet-exporter.sh` |
| `lib/Export-RemediationArtifact.ps1`, `lib/Protect-GuestStagingDir.ps1` | PowerShell | Export of guest changes; folder permissions | `collect-windows-guest-info.ps1`, `install-windows-exporter.ps1` |
| `lib/console_dashboard.py`, `lib/perses_dashboard.py` | Python | Create the console and Perses dashboards from the Grafana JSON | `generate-dashboard-artifacts.sh` |

The two driver verdict libraries load thresholds from `shared/virtio-win-thresholds.json` and produce identical PASS/WARN/FAIL verdicts for the same version+stream input. Cross-layer consistency is validated by `tests/test_bash_verdict.sh` and `tests/test_ps_verdict.ps1`.

## CI Scripts (`ci/`)

`validate-*.py` files check one rule each and exit with 1 if it is broken. `test_*.py` files are their tests.
The first lines of each file say what it checks, and `.gitlab-ci.yml` says in which job it runs. To run all of
them:

```bash
for v in scripts/ci/validate-*.py; do python3 "$v" || echo "FAILED: $v"; done
python3 -m pytest -q scripts/ci
```

Three files change or create something:

| File | Purpose |
|------|---------|
| `ci/validate-acm-policy.py --update` | Write the RHACM policy from the alert files and the dashboard |
| `ci/validate-embedded-libs.py --write` | Copy `lib/qga-guest.sh` into the two fleet scripts |
| `ci/generate-rules-only.py` | Create `alerts/_rules_only.yaml` for `promtool test rules` |

## Gate Pipeline Hierarchy

```
cnv-mtv-fleet-readiness.sh          (fleet: all Plans in a namespace)
  └─ cnv-mtv-plan-gate.sh           (plan: all VMs in one MTV Plan)
       └─ cnv-win-bsod-audit.sh     (VM: 27 gates per VirtualMachine)
            └─ lib/driver-verdict.sh (shared verdict logic)
```

Each layer delegates downward and aggregates results. All gate logic lives in `cnv-win-bsod-audit.sh`.

## Usage

| Task | Guide |
|------|-------|
| Audit VMs, choose gates, JSON output, exit codes | [Running the audit](../docs/running-the-audit.md) |
| Check MTV plans and fleets | [Checking a migration](../docs/checking-a-migration.md) |
| Collect files from Windows, change settings | [Guest collection](../docs/guest-collection.md) |
| Compare your storage with the alert limits | [Storage](../docs/storage.md#check-the-limits-with-your-storage) |

The audit, plan, fleet, guest and calibration scripts also explain their options with `--help`.

### Regenerate Artifacts After Dashboard Changes

```bash
./scripts/generate-dashboard-artifacts.sh
```

### Regenerate ACM Policy After Alert Changes

```bash
python3 scripts/ci/validate-acm-policy.py --update
```

## Output Conventions

- Per-check status: `[FAIL]`, `[WARN]`, `[UNKN]`, or `[ OK ]` (the audit prints `[ OK ]` lines and full messages only with `--verbose`)
- ANSI colors: red = FAIL, amber = WARN, green = OK
- Exit codes: [Running the audit](../docs/running-the-audit.md#exit-codes)
- Gate scripts use `set -uo pipefail` but **not** `-e` (individual gates can fail without aborting)

## Related

- [`docs/README.md`](../docs/README.md) -- all pages: installation, the 27 gates, limitations, guest collection
- [`shared/virtio-win-thresholds.json`](../shared/virtio-win-thresholds.json) -- single source of truth for driver version thresholds
