# BSOD risk detection for OpenShift Virtualization

Find the settings, drivers and storage problems that crash Windows VMs (blue screen, BSOD) on OpenShift
Virtualization, before they do.

> **Not a supported Red Hat product.** Diagnostic tooling from Red Hat SBR-Virt, provided as-is under the
> [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

## Quick start

You need `oc`, logged in to your cluster, and `jq`. The audit changes nothing on your VMs.

```bash
# Check all Windows VMs in a namespace
./scripts/cnv-win-bsod-audit.sh <namespace>

# Collect files from inside Windows, then check again for more complete results
./scripts/cnv-qga-fleet-collect.sh --namespace <namespace> --all-windows
./scripts/cnv-win-bsod-audit.sh <namespace>

# Check the VMs of an MTV migration plan
./scripts/cnv-mtv-plan-gate.sh <plan-name>
```

> **Exit code 0 does not mean that a migration is safe.** It means that no check failed. Always read the
> warnings and the checks without a result.

## Documentation

| I want to... | Read |
|--------------|------|
| Migrate Windows VMs: from VMware, between clusters, or between nodes | [Checking a migration](docs/checking-a-migration.md) |
| Run the audit and understand its results | [Running the audit](docs/running-the-audit.md) |
| Fix a finding | [Gate reference](docs/gate-reference.md) |
| Install alerts and dashboards | [Installation](docs/install.md) |
| React to an alert | [Alert response](docs/alert-response.md) |
| Handle a crash | [After a crash](docs/after-a-crash.md) |
| Know which OpenShift releases were tested | [Versions and limitations](docs/versions-and-limitations.md) |
| See everything | [All pages](docs/README.md) |

## What is in this repository

| Path | Contents |
|------|----------|
| `scripts/` | The audit with 27 gates, migration checks, guest collection |
| `alerts/` | Alerts and recording rules for Prometheus |
| `dashboards/` | Dashboards for Grafana and the OpenShift console |
| `windows-exporter/` | Metrics from inside Windows |
| `deploy/` | Alerts, exporter and permissions in one step: `oc apply -k deploy` |
| `exporter/` | Audit results as metrics |
| `tekton/` | Tekton pipeline and MTV hooks |
| `acm/` | RHACM policy for many clusters |
| `coo/` | Dashboards and views with the Cluster Observability Operator |
| `shared/` | Limits and rules that all parts use |

It contains no Windows disk images. The images under `quay.io/jburck` are builds of the maintainer and not an
official Red Hat registry. You can [build the gate image yourself](docs/install.md#tekton-pipelines-and-mtv-hooks).

## Security advisories

- [BSOD-SA-2026-001](docs/security/advisories/BSOD-SA-2026-001-guest-script-privilege-escalation.md): a local
  Windows user could run code as SYSTEM through the guest scripts. Fixed in v0.31.0.

## Feedback

Open a [GitHub issue](https://github.com/JaredBurck/ocp-virt-bsod-detection/issues). Development happens
internally, and each release is copied here, so pull requests are not merged. See
[CONTRIBUTING.md](CONTRIBUTING.md).
