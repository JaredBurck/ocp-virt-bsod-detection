#!/usr/bin/env python3
"""Write acm/bsod-risk-policy.yaml from the alert files and the dashboard, or check that it is current.

    python3 scripts/ci/validate-acm-policy.py            fails if the file is not what --update would write
    python3 scripts/ci/validate-acm-policy.py --update   writes the file

The file is written new each time, so nothing in it can be edited by hand. The parts that belong to
RHACM are in this script: the header, TEMPLATES and _configuration_policy().
"""
from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY = "acm/bsod-risk-policy.yaml"

HEADER = """\
# GENERATED, do not edit. Change the source files, then run:
#   python3 scripts/ci/validate-acm-policy.py --update
# Sources:
#   alerts/bsod-risk-prometheusrules.yaml
#   alerts/bsod-risk-recording-rules.yaml
#   alerts/bsod-risk-guest-alerts.yaml
#   dashboards/bsod-risk-dashboard-configmap.yaml
apiVersion: policy.open-cluster-management.io/v1
kind: Policy
metadata:
  name: bsod-risk-detection
  namespace: open-cluster-management-policies
  annotations:
    policy.open-cluster-management.io/categories: "CM Configuration Management"
    policy.open-cluster-management.io/controls: "CM-2 Baseline Configuration"
    policy.open-cluster-management.io/standards: "NIST SP 800-53"
spec:
  disabled: false
  # `inform` only reports differences. `enforce` would bring the alerts to every matched cluster at once,
  # and the storage latency limits are not calibrated for each storage yet.
  # Recommended: apply it as `inform`, read the compliance report, enforce on ONE cluster, check how many
  # alerts fire, and only then widen. To enforce, set this field and the four below to `enforce`, or
  # override it for each cluster with a PolicySet or placement.
  remediationAction: inform
  policy-templates:
"""

# (name of the ConfigurationPolicy, source file, severity)
TEMPLATES = (
    ("bsod-risk-prometheusrule", "alerts/bsod-risk-prometheusrules.yaml", "high"),
    ("bsod-risk-recording-rules", "alerts/bsod-risk-recording-rules.yaml", "high"),
    ("bsod-risk-grafana-dashboard", "dashboards/bsod-risk-dashboard-configmap.yaml", "low"),
    ("bsod-risk-guest-alerts", "alerts/bsod-risk-guest-alerts.yaml", "medium"),
)


def _indent(text: str, spaces: int) -> str:
    return "".join(" " * spaces + line if line.strip() else "\n" for line in text.splitlines(keepends=True))


def _readable_configmap(resource: dict) -> str:
    """The dashboard file has its JSON in one quoted string. A block keeps the policy readable."""
    head = {key: value for key, value in resource.items() if key != "data"}
    text = yaml.safe_dump(head, sort_keys=True) + "data:\n"
    for key, value in resource["data"].items():
        text += f"  {key}: |-\n" + _indent(value + "\n", 4)
    return text


def _configuration_policy(name: str, source: Path, severity: str) -> str:
    text = source.read_text(encoding="utf-8")
    resource = yaml.safe_load(text)  # stops if the file has more than one document
    if resource["kind"] == "PrometheusRule":
        # With `musthave`, RHACM adds a changed rule to the list and keeps the old one: both versions of
        # the alert fire after an update (seen on RHACM 2.17). Other labels on the object are fine.
        comparison = "complianceType: mustonlyhave\n              metadataComplianceType: musthave"
    else:
        comparison = "complianceType: musthave"
        text = _readable_configmap(resource)
    # The annotations stop RHACM from reading {{ $labels.name }} in the alerts as its own template.
    return f"""\
    - objectDefinition:
        apiVersion: policy.open-cluster-management.io/v1
        kind: ConfigurationPolicy
        metadata:
          name: {name}
          annotations:
            policy.open-cluster-management.io/hub-templates: "raw"
            policy.open-cluster-management.io/disable-templates: "true"
        spec:
          remediationAction: inform
          severity: {severity}
          namespaceSelector:
            include:
              - {resource["metadata"]["namespace"]}
          object-templates:
            - {comparison}
              objectDefinition:
""" + _indent(text.rstrip("\n") + "\n", 16)


def generate(root: Path = REPO_ROOT) -> str:
    text = HEADER + "".join(_configuration_policy(name, root / source, severity) for name, source, severity in TEMPLATES)
    # Proof that the indentation changed nothing.
    for template, (_, source, _) in zip(yaml.safe_load(text)["spec"]["policy-templates"], TEMPLATES, strict=True):
        [entry] = template["objectDefinition"]["spec"]["object-templates"]
        if entry["objectDefinition"] != yaml.safe_load((root / source).read_text(encoding="utf-8")):
            raise ValueError(f"{source} cannot be copied into the policy without a change")
    return text


def main(argv: list[str] | None = None, root: Path = REPO_ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update", action="store_true", help="write the file")
    args = parser.parse_args(argv)

    want, path = generate(root), root / POLICY
    if args.update:
        path.write_text(want, encoding="utf-8")
        print(f"Wrote {POLICY}")
        return 0
    have = path.read_text(encoding="utf-8")
    if have == want:
        print(f"OK: {POLICY} matches the alert files and the dashboard")
        return 0
    print(f"FAIL: {POLICY} is not current. Do not edit it: change the source files, then run\n"
          f"  python3 scripts/ci/validate-acm-policy.py --update\n")
    diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), POLICY, "generated", lineterm="", n=1))
    print("\n".join(diff[:40]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
