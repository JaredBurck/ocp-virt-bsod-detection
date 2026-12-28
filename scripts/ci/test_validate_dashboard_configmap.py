"""Regression tests for scripts/ci/validate-dashboard-configmap.py.

Peer-review v0.7.0 item 24: the "VirtIO Driver Versions by VM" panel queried
bsod_virtio_driver_version (a windows_exporter metric whose VM identity is
added via ServiceMonitor relabeling as vm_name/vm_namespace -- see
windows-exporter/servicemonitor-windows-vms.yaml) but its Grafana table
"organize" transformation indexed/renamed columns by "name"/"namespace"
instead, which don't exist on that series -- the VM/Namespace columns
rendered blank. check_windows_exporter_panels_use_vm_name_label() guards
against this class of bug recurring on this or any future windows_exporter
table panel.
"""
import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO_ROOT / "scripts" / "ci" / "validate-dashboard-configmap.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("validate_dashboard_configmap", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vdc = _load_module()


def _panel_with_organize_transform(expr, index_by_name, rename_by_name):
    return {
        "title": "Test Panel",
        "targets": [{"expr": expr}],
        "transformations": [
            {
                "id": "organize",
                "options": {
                    "indexByName": index_by_name,
                    "renameByName": rename_by_name,
                },
            }
        ],
    }


class TestCheckWindowsExporterPanelsUseVmNameLabel:
    def test_correct_vm_name_columns_pass(self):
        dashboard = {"panels": [_panel_with_organize_transform(
            "bsod_virtio_driver_version == 1",
            {"vm_name": 0, "vm_namespace": 1, "version": 2},
            {"vm_name": "VM", "vm_namespace": "Namespace", "version": "VirtIO Driver Version"},
        )]}
        assert vdc.check_windows_exporter_panels_use_vm_name_label(dashboard) == 0

    def test_bare_name_namespace_columns_fail(self):
        """Reproduces the exact pre-fix bug."""
        dashboard = {"panels": [_panel_with_organize_transform(
            "bsod_virtio_driver_version == 1",
            {"name": 0, "namespace": 1, "version": 2},
            {"name": "VM", "namespace": "Namespace", "version": "VirtIO Driver Version"},
        )]}
        assert vdc.check_windows_exporter_panels_use_vm_name_label(dashboard) == 1

    def test_name_namespace_ok_for_non_windows_exporter_panel(self):
        """kubevirt_vmi_info / ALERTS-sourced panels legitimately use
        name/namespace (the native KubeVirt VM identity labels) -- only
        windows_exporter (bsod_*/windows_*) series lack them."""
        dashboard = {"panels": [_panel_with_organize_transform(
            "count by (name, namespace) (ALERTS{alertname=~\"BSODRisk_.*\"})",
            {"name": 0, "namespace": 1},
            {"name": "VM", "namespace": "Namespace"},
        )]}
        assert vdc.check_windows_exporter_panels_use_vm_name_label(dashboard) == 0

    def test_panel_with_no_organize_transform_is_ignored(self):
        dashboard = {"panels": [{
            "title": "Graph Panel",
            "targets": [{"expr": "bsod_virtio_package_version"}],
            "transformations": [],
        }]}
        assert vdc.check_windows_exporter_panels_use_vm_name_label(dashboard) == 0

    def test_real_dashboard_json_passes(self):
        """Guards against the committed dashboard regressing."""
        standalone = vdc._load_standalone()
        assert vdc.check_windows_exporter_panels_use_vm_name_label(standalone) == 0


def _stat_panel(panel_id, title, expr="up", ds_uid="${datasource}", targets=None):
    panel = {
        "id": panel_id,
        "title": title,
        "type": "stat",
        "datasource": {"type": "prometheus", "uid": ds_uid},
    }
    panel["targets"] = [{"expr": expr, "refId": "A"}] if targets is None else targets
    return panel


def _row_panel(panel_id, title):
    """`row` panels are structural dividers -- Grafana gives them no
    datasource/targets of their own."""
    return {"id": panel_id, "title": title, "type": "row"}


class TestCheckPanelStructure:
    def test_clean_dashboard_passes(self):
        dashboard = {"panels": [
            _row_panel(100, "Section"),
            _stat_panel(1, "Panel A", expr="up"),
            _stat_panel(2, "Panel B", expr="down"),
        ]}
        assert vdc.check_panel_structure("test", dashboard) == 0

    def test_duplicate_title_fails(self):
        dashboard = {"panels": [
            _stat_panel(1, "Same Title"),
            _stat_panel(2, "Same Title"),
        ]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_row_panel_title_collision_with_real_panel_fails(self):
        """Title uniqueness applies across row dividers too -- a row titled
        the same as a real panel is confusing either way, even though rows
        are exempt from the datasource/targets checks below."""
        dashboard = {"panels": [
            _row_panel(100, "Same Title"),
            _stat_panel(1, "Same Title"),
        ]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_empty_targets_list_fails(self):
        dashboard = {"panels": [_stat_panel(1, "Panel A", targets=[])]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_empty_expr_fails(self):
        dashboard = {"panels": [_stat_panel(1, "Panel A", expr="")]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_whitespace_only_expr_fails(self):
        dashboard = {"panels": [_stat_panel(1, "Panel A", expr="   ")]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_missing_expr_key_fails(self):
        dashboard = {"panels": [_stat_panel(1, "Panel A", targets=[{"refId": "A"}])]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_mismatched_datasource_fails(self):
        """A hardcoded uid left over from a panel-picker export, instead of
        the ${datasource} template variable every other panel uses."""
        dashboard = {"panels": [
            _stat_panel(1, "Panel A", ds_uid="${datasource}"),
            _stat_panel(2, "Panel B", ds_uid="hardcoded-uid-abc123"),
        ]}
        assert vdc.check_panel_structure("test", dashboard) == 1

    def test_row_panels_exempt_from_datasource_check(self):
        """A row panel's missing datasource must not be counted as a second
        distinct datasource -- it legitimately has none."""
        dashboard = {"panels": [
            _row_panel(100, "Section"),
            _stat_panel(1, "Panel A"),
            _stat_panel(2, "Panel B"),
        ]}
        assert vdc.check_panel_structure("test", dashboard) == 0

    def test_real_dashboard_json_passes(self):
        """Guards against the committed dashboards regressing."""
        standalone = vdc._load_standalone()
        assert vdc.check_panel_structure(vdc.STANDALONE_PATH, standalone) == 0

    def test_real_fleet_dashboard_json_passes(self):
        import json
        fleet = json.load(open(vdc.FLEET_STANDALONE_PATH))
        assert vdc.check_panel_structure(vdc.FLEET_STANDALONE_PATH, fleet) == 0

    def test_problem_texts_must_be_the_same_in_both_dashboards(self):
        def dashboard(text):
            return {"panels": [{"title": vdc.PROBLEM_TABLE, "fieldConfig": {"overrides": [
                {"matcher": {"options": "Problem"}, "properties": [{"id": "mappings", "value": text}]}]}}]}
        assert vdc.check_same_problem_texts(dashboard("a"), dashboard("a")) == 0
        assert vdc.check_same_problem_texts(dashboard("a"), dashboard("b")) == 1
        assert vdc.check_same_problem_texts(dashboard("a"), {"panels": []}) == 1

    def test_tiles_show_only_current_values(self):
        """A range query with lastNotNull shows a value that ended hours ago as current."""
        import json
        for path in (vdc.STANDALONE_PATH, vdc.FLEET_STANDALONE_PATH):
            panels = [q for p in json.load(open(path))["panels"] for q in [p, *(p.get("panels") or [])]]
            old = [p["title"] for p in panels if p["type"] in ("stat", "gauge", "bargauge", "piechart")
                   and not all(t.get("instant") for t in p["targets"])]
            assert old == [], path


class TestEveryAlertIsExplained:
    @staticmethod
    def _dashboard(problem, action):
        def column(name, alerts):
            return {"matcher": {"options": name}, "properties": [
                {"id": "mappings", "value": [{"type": "value", "options": {a: {"text": "x"} for a in alerts}}]}]}
        table = {"title": vdc.PROBLEM_TABLE, "fieldConfig": {
            "overrides": [column("Problem", problem), column("What to Do", action)]}}
        return {"panels": [table]}

    def test_all_explained(self):
        assert vdc.check_every_alert_is_explained(self._dashboard(["A", "B"], ["A", "B"]), {"A", "B"}) == 0

    def test_new_alert_without_text_fails(self, capsys):
        assert vdc.check_every_alert_is_explained(self._dashboard(["A", "B"], ["A"]), {"A", "B"}) == 1
        assert "column 'What to Do': B has no text" in capsys.readouterr().out

    def test_text_for_a_removed_alert_fails(self):
        assert vdc.check_every_alert_is_explained(self._dashboard(["A"], ["A"]), set()) == 1

    def test_missing_table_fails(self):
        assert vdc.check_every_alert_is_explained({"panels": []}, {"A"}) == 1

    def test_panels_in_collapsed_rows_are_checked(self):
        row = {"type": "row", "title": "Row", "panels": [_stat_panel(1, "Panel A", expr="")]}
        assert vdc.check_panel_structure("test", vdc._flat({"panels": [row]})) == 1


def _panel(kind, title="P", unit=None, legend="", exprs=("up",), **extra):
    return {"id": 7, "type": kind, "title": title, "gridPos": {"w": 12},
            "fieldConfig": {"defaults": {"unit": unit}, "overrides": extra.pop("overrides", [])},
            "targets": [{"expr": e, "refId": "ABC"[n], "legendFormat": legend} for n, e in enumerate(exprs)],
            **extra}


def _console(*panels):
    return vdc.convert({"title": "T", "templating": {"list": []}, "panels": list(panels)})["panels"][0]["panels"]


class TestConsoleVersion:
    """The OpenShift console draws only a few panel types, and nothing for the others."""

    CONSOLE_TYPES = {"graph", "singlestat", "table"}

    def test_real_dashboard_has_only_panels_that_the_console_draws(self):
        with open(vdc.STANDALONE_PATH) as f:
            rows = vdc.convert(json.load(f))["panels"]
        panels = [p for row in rows for p in row["panels"]]
        assert {p["type"] for p in panels} == self.CONSOLE_TYPES
        assert all(p["styles"] for p in panels if p["type"] == "table")
        assert len({p["id"] for p in panels}) == len(panels)

    @pytest.mark.parametrize("panel, message", [
        (_panel("heatmap"), "panel type 'heatmap'"),
        (_panel("stat", unit="celsius"), "unit 'celsius'"),
        (_panel("stat", exprs=['up{a=~"${b:regex}"}']), "syntax"),
        (_panel("table"), "indexByName"),
        (_panel("table", transformations=[{"id": "joinByField"}]), "transformation 'joinByField'"),
    ])
    def test_panel_without_a_rule_is_an_error(self, panel, message):
        with pytest.raises(vdc.ConversionError, match="panel 'P'") as error:
            _console(panel)
        assert message in str(error.value)

    def test_every_query_of_a_stat_gets_its_own_tile(self):
        panel = _panel("stat", exprs=("a", "b"))
        panel["targets"][1]["legendFormat"] = "second"
        assert [(p["type"], p["targets"][0]["expr"]) for p in _console(panel)] == [
            ("singlestat", "a"), ("singlestat", "b")]

    def test_stat_with_one_tile_per_label_becomes_a_table(self):
        (panel,) = _console(_panel("stat", legend="{{ vm }}"))
        assert panel["type"] == "table"
        assert [s["pattern"] for s in panel["styles"]] == ["vm", "Value"]

    def test_threshold_colors_from_the_value_on(self):
        panel = _panel("stat")
        panel["fieldConfig"]["defaults"]["thresholds"] = {
            "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}
        steps = _console(panel)[0]["options"]["fieldOptions"]["thresholds"]
        assert steps[0]["value"] < 0 < steps[1]["value"] < 1

    def test_percent_and_relative_time_are_calculated_in_the_query(self):
        (panel,) = _console(_panel("timeseries", unit="percent"))
        assert (panel["targets"][0]["expr"], panel["yaxes"][0]["format"]) == ("(up) / 100", "percentunit")
        organize = {"id": "organize", "options": {"indexByName": {"vm": 0, "Value #A": 1}}}
        override = {"matcher": {"options": "Value #A"}, "properties": [{"id": "unit", "value": "dateTimeFromNow"}]}
        (panel,) = _console(_panel("table", transformations=[organize], overrides=[override]))
        assert panel["targets"][0]["expr"] == "time() - (up) / 1000"

    def test_codes_are_explained_in_the_column_header(self):
        organize = {"id": "organize", "options": {"indexByName": {"Value": 0}, "renameByName": {"Value": "Dump"}}}
        override = {"matcher": {"options": "Dump"}, "properties": [
            {"id": "mappings", "value": [{"type": "value", "options": {"0": {"text": "Off"}}}]}]}
        (panel,) = _console(_panel("table", transformations=[organize], overrides=[override]))
        assert panel["styles"][0]["alias"] == "Dump (0 = Off)"

    def test_hand_edited_console_version_fails(self):
        assert vdc.check_configmap(vdc._canon({"panels": []})) == 1
