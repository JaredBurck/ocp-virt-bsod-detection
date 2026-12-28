"""Tests for scripts/ci/validate-acm-policy.py. They work on a copy of the repository files."""
import importlib.util
import shutil
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("validate_acm_policy", REPO_ROOT / "scripts/ci/validate-acm-policy.py")
vap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vap)

ALERTS = "alerts/bsod-risk-prometheusrules.yaml"


@pytest.fixture
def repo(tmp_path):
    for name in [vap.POLICY, *(source for _, source, _ in vap.TEMPLATES)]:
        (tmp_path / name).parent.mkdir(exist_ok=True)
        shutil.copy(REPO_ROOT / name, tmp_path / name)
    return tmp_path


def _policies(text):
    return {t["objectDefinition"]["metadata"]["name"]: t["objectDefinition"]
            for t in yaml.safe_load(text)["spec"]["policy-templates"]}


def test_the_committed_file_is_current(repo):
    assert vap.main([], repo) == 0


def test_every_object_is_the_one_from_its_source_file():
    policies = _policies(vap.generate())
    assert list(policies) == [name for name, _, _ in vap.TEMPLATES]
    for name, source, _ in vap.TEMPLATES:
        [entry] = policies[name]["spec"]["object-templates"]
        assert entry["objectDefinition"] == yaml.safe_load((REPO_ROOT / source).read_text())


def test_alert_templates_are_not_read_by_rhacm():
    for policy in _policies(vap.generate()).values():
        assert policy["metadata"]["annotations"] == {
            "policy.open-cluster-management.io/hub-templates": "raw",
            "policy.open-cluster-management.io/disable-templates": "true"}


def test_an_update_leaves_no_old_rules_behind():
    """With `musthave`, both versions of a changed alert fire (seen on RHACM 2.17)."""
    rules = [entry for policy in _policies(vap.generate()).values() for entry in policy["spec"]["object-templates"]
             if entry["objectDefinition"]["kind"] == "PrometheusRule"]
    assert len(rules) == 3
    for entry in rules:
        assert (entry["complianceType"], entry["metadataComplianceType"]) == ("mustonlyhave", "musthave")


def test_nothing_is_enforced_by_default():
    text = vap.generate()
    actions = [yaml.safe_load(text)["spec"]["remediationAction"],
               *(p["spec"]["remediationAction"] for p in _policies(text).values())]
    assert actions == ["inform"] * 5


@pytest.mark.parametrize("file,old,new", [
    (ALERTS, "alert: BSODRisk_MemoryPressure", "alert: BSODRisk_Renamed"),
    (ALERTS, "    role: alert-rules", "    role: other"),
    (vap.POLICY, "alert: BSODRisk_MemoryPressure", "alert: BSODRisk_Renamed"),
    (vap.POLICY, "severity: medium", "severity: low"),
    (vap.POLICY, "  disabled: false", "  disabled: true"),
    ("dashboards/bsod-risk-dashboard-configmap.yaml", "bsod-risk-overview.json:", "renamed.json:"),
])
def test_a_change_on_either_side_fails_until_the_update(repo, capsys, file, old, new):
    path = repo / file
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))
    assert vap.main([], repo) == 1
    assert "--update" in capsys.readouterr().out
    assert vap.main(["--update"], repo) == 0
    assert vap.main([], repo) == 0


def test_a_source_file_with_two_documents_stops(repo):
    with open(repo / ALERTS, "a") as f:
        f.write("---\nkind: PrometheusRule\n")
    with pytest.raises(yaml.YAMLError):
        vap.generate(repo)
