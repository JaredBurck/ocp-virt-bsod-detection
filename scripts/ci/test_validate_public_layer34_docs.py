"""Regression tests for scripts/ci/validate-public-layer34-docs.py."""
import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "scripts" / "ci" / "validate-public-layer34-docs.py"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "validate_public_layer34_docs", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vpl = _load_module()


@pytest.fixture
def public_tree(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "scripts").mkdir()
    runbook = tmp_path / "docs" / "admin-runbook.md"
    runbook.write_text(
        "\n".join([
            "## Gate checks",
            "",
            "## Gate behavior notes",
            "",
            "## Known limitations",
            "",
            "## virtio-win version matrix",
            "",
            "## Guest-side collector",
            "",
        ])
        + "\n"
    )
    (tmp_path / "docs" / "gate-reference.md").write_text(
        "\n".join([
            "| Gate | Check |",
            "|------|-------|",
            *[f"| {n} | check {n} |" for n in range(1, 22)],
            *[f"## Gate {n}: check" for n in range(1, 22)],
        ])
        + "\n"
    )
    (tmp_path / "docs" / "README.md").write_text("# Documentation\n")
    (tmp_path / "README.md").write_text(
        "See [all pages](docs/README.md).\n"
    )
    (tmp_path / "scripts" / "cnv-win-bsod-audit.sh").write_text(
        "echo hello\n"
    )
    return tmp_path


class TestAdminRunbook:
    def test_missing_heading_fails(self, public_tree):
        runbook = public_tree / "docs" / "admin-runbook.md"
        runbook.write_text(runbook.read_text().replace("## Known limitations", ""))
        errors = vpl.check_admin_runbook(public_tree)
        assert any("Known limitations" in e or "known limitations" in e.lower()
                   for e in errors)

    def test_complete_runbook_passes(self, public_tree):
        errors = vpl.check_admin_runbook(public_tree)
        assert errors == []


class TestGateReference:
    GATES = set(range(1, 22))

    def test_complete_page_passes(self, public_tree):
        assert vpl.check_gate_reference(public_tree, self.GATES) == []

    @pytest.mark.parametrize("line", ["| 11 | check 11 |\n", "## Gate 11: check\n"])
    def test_missing_gate_fails(self, public_tree, line):
        page = public_tree / "docs" / "gate-reference.md"
        page.write_text(page.read_text().replace(line, ""))
        errors = vpl.check_gate_reference(public_tree, self.GATES)
        assert len(errors) == 1 and "[11]" in errors[0]

    def test_unknown_gate_fails(self, public_tree):
        errors = vpl.check_gate_reference(public_tree, self.GATES - {21})
        assert len(errors) == 2 and all("unknown" in e for e in errors)


class TestAlertsAndOptions:
    def _alert(self, tree, anchor):
        (tree / "alerts").mkdir()
        (tree / "alerts" / "bsod-risk-x.yaml").write_text(
            "  - alert: BSODRisk_X\n"
            f'    runbook_url: "https://github.com/a/b/blob/main/docs/admin-runbook.md#{anchor}"\n')

    def test_undescribed_alert_fails(self, public_tree):
        self._alert(public_tree, "gate-checks")
        assert ["BSODRisk_X" in e for e in vpl.check_alerts(public_tree)] == [True]

    def test_described_alert_passes(self, public_tree):
        self._alert(public_tree, "gate-checks")
        (public_tree / "docs" / "alert-response.md").write_text("`BSODRisk_X`: do this\n")
        assert vpl.check_alerts(public_tree) == []

    def test_dead_runbook_url_fails(self, public_tree):
        self._alert(public_tree, "gone")
        (public_tree / "docs" / "alert-response.md").write_text("`BSODRisk_X`: do this\n")
        assert ["#gone" in e for e in vpl.check_alerts(public_tree)] == [True]

    def test_undescribed_option_fails(self, public_tree):
        (public_tree / "scripts" / "cnv-mtv-plan-gate.sh").write_text(
            'case "$1" in\n    -n|--name) x ;;\n    --json=*) y ;;\n    --help) z ;;\nesac\n')
        (public_tree / "docs" / "README.md").write_text("Use `--json`.\n")
        errors = vpl.check_script_options(public_tree)
        assert len(errors) == 1 and "--name" in errors[0]


class TestForbiddenAndStale:
    def test_operator_runbook_link_fails(self, public_tree):
        (public_tree / "docs" / "admin-runbook.md").write_text(
            (public_tree / "docs" / "admin-runbook.md").read_text()
            + "\nSee docs/operator-runbook.md\n"
        )
        errors = vpl.check_forbidden_paths(public_tree)
        assert any("operator-runbook" in e for e in errors)

    def test_stale_gate11_fails(self, public_tree):
        (public_tree / "README.md").write_text(
            "Gate 11 does not measure I/O latency\n"
            "See docs/admin-runbook.md\n"
        )
        errors = vpl.check_forbidden_paths(public_tree)
        assert any("stale Gate 11" in e for e in errors)

    def test_yaml_comment_is_ok(self, public_tree):
        alerts = public_tree / "alerts"
        alerts.mkdir()
        (alerts / "bsod-risk-prometheusrules.yaml").write_text(
            "# see docs/operator-runbook.md internally\n"
            "alert: Foo\n"
        )
        errors = vpl.check_forbidden_paths(public_tree)
        assert errors == []

    def test_analyze_py_in_alert_yaml_fails(self, public_tree):
        alerts = public_tree / "alerts"
        alerts.mkdir()
        (alerts / "bsod-risk-prometheusrules.yaml").write_text(
            "python3 insights-rules/analyze.py --input foo\n"
        )
        errors = vpl.check_forbidden_paths(public_tree)
        assert any("insights-rules" in e for e in errors)


class TestMarkdownLinks:
    def test_404_relative_link_fails(self, public_tree):
        (public_tree / "README.md").write_text(
            "See [missing](docs/nope.md) and "
            "[docs/admin-runbook.md](docs/admin-runbook.md).\n"
        )
        errors = vpl.check_markdown_links(public_tree)
        assert any("404" in e and "nope.md" in e for e in errors)

    def test_http_and_anchor_ok(self, public_tree):
        (public_tree / "README.md").write_text(
            "# Start\n"
            "[kcs](https://access.redhat.com/solutions/7129390) "
            "[here](#start) "
            "[runbook](docs/admin-runbook.md)\n"
        )
        errors = vpl.check_markdown_links(public_tree)
        assert errors == []


    def test_missing_section_fails(self, public_tree):
        (public_tree / "README.md").write_text(
            "[a](docs/admin-runbook.md#gate-checks) [b](docs/admin-runbook.md#gone)\n")
        errors = vpl.check_markdown_links(public_tree)
        assert len(errors) == 1 and "#gone" in errors[0]


class TestGateScriptCustomerStrings:
    def test_next_steps_analyze_py_fails(self, public_tree):
        (public_tree / "scripts" / "cnv-win-bsod-audit.sh").write_text(
            'echo " Python analyzer (insights-rules/analyze.py) for coverage"\n'
        )
        errors = vpl.check_gate_script_customer_strings(public_tree)
        assert errors
        assert all(not e.startswith("#") for e in errors)

    def test_comment_only_is_ok(self, public_tree):
        (public_tree / "scripts" / "cnv-win-bsod-audit.sh").write_text(
            "# see insights-rules/analyze.py for the Python counterpart\n"
            "echo ok\n"
        )
        errors = vpl.check_gate_script_customer_strings(public_tree)
        assert errors == []
