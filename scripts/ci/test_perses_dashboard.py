"""Tests for scripts/lib/perses_dashboard.py."""
import json
import os
import sys

import pytest
import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import perses_dashboard as pd  # noqa: E402


def _dashboard(panel):
    base = {"id": 1, "title": "T", "gridPos": {"x": 0, "y": 3, "w": 12, "h": 4}, "options": {},
            "fieldConfig": {"defaults": {}, "overrides": []}}
    return {"title": "D", "uid": "d", "time": {"from": "now-6h"}, "templating": {"list": []},
            "panels": [{**base, **panel}]}


def _panels(panel):
    return pd.convert(_dashboard(panel), "ds")["spec"]["config"]["panels"]


def _table(override, targets=("up",), **defaults):
    refs = "ABC"[:len(targets)]
    value = "Value" if len(targets) == 1 else "Value #B"
    return _panels({
        "type": "table", "targets": [{"refId": r, "expr": e} for r, e in zip(refs, targets, strict=True)],
        "fieldConfig": {"defaults": defaults, "overrides": [
            {"matcher": {"options": "N"}, "properties": [{"id": k, "value": v} for k, v in override.items()]}]},
        "transformations": [{"id": "organize", "options": {
            "indexByName": {"vm": 0, value: 1}, "renameByName": {value: "N"}}}]})["p1"]["spec"]


def _exprs(panel):
    return [q["spec"]["plugin"]["spec"]["query"] for q in panel["queries"]]


class TestTiles:
    def test_shows_only_current_values(self):
        panel = _panels({"type": "stat", "targets": [{"expr": "up"}]})["p1"]["spec"]
        assert _exprs(panel) == ["last_over_time((up)[1m:1m] @ end())"]

    def test_a_query_with_own_colors_gets_its_own_tile(self):
        limits = {"steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}
        panels = _panels({"type": "stat", "targets": [{"expr": "a", "legendFormat": "A"},
                                                      {"expr": "b", "legendFormat": "B"}],
                          "fieldConfig": {"defaults": {}, "overrides": [
                              {"matcher": {"options": "B"}, "properties": [{"id": "thresholds", "value": limits}]}]}})
        assert [p["spec"]["display"]["name"] for p in panels.values()] == ["T: A", "T: B"]
        assert panels["p1_2"]["spec"]["plugin"]["spec"]["thresholds"]["steps"] == [{"value": 1, "color": "#f2495c"}]


class TestTables:
    def test_rounds_a_colored_number_in_the_query(self):
        limits = {"steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}
        panel = _table({"unit": "s", "decimals": 3, "thresholds": limits})
        assert _exprs(panel) == ["round((up), 0.001)"]
        cells = panel["plugin"]["spec"]["columnSettings"][1]["cellSettings"]
        assert [(c["condition"]["spec"]["min"], c["suffix"], c["textColor"]) for c in cells] == [
            (1, " s", "#f2495c"), (-1e9, " s", "#73bf69")]

    def test_joined_table_names_the_value_and_fills_gaps(self):
        spec = _table({}, ("a", "b"), noValue="-")["plugin"]["spec"]
        assert spec["transforms"] == [{"kind": "MergeSeries", "spec": {}}]
        assert spec["columnSettings"][1]["name"] == "value #2"
        assert spec["columnSettings"][1]["cellSettings"] == [
            {"condition": {"kind": "Misc", "spec": {"value": "null"}}, "text": "-"}]

    def test_link_keeps_the_slash(self):
        spec = _table({"links": [{"title": "Open", "url": "https://x/${__value.raw}"}]})["plugin"]["spec"]
        assert spec["columnSettings"][1]["dataLink"]["url"] == 'https://x/${__data.fields["value"]:raw}'


@pytest.mark.parametrize("panel", [
    {"type": "heatmap", "targets": []},
    {"type": "stat", "targets": [{"expr": "up"}], "fieldConfig": {"defaults": {"unit": "furlong"}}},
    {"type": "stat", "targets": [{"expr": 'up{a="${x:csv}"}'}]},
    {"type": "table", "targets": [{"refId": "A", "expr": "up"}], "transformations": []},
])
def test_unknown_things_are_an_error(panel):
    with pytest.raises(pd.ConversionError, match=r"panel 'T' \(id 1\)"):
        _panels(panel)


@pytest.mark.parametrize("source", pd.DASHBOARDS)
def test_real_dashboards(source):
    dashboard = json.load(open(os.path.join(ROOT, source)))
    config = pd.convert(dashboard, "ds")["spec"]["config"]
    names = {p["title"] for row in dashboard["panels"] for p in [row, *(row.get("panels") or [])]
             if p["type"] != "row"}
    got = {p["spec"]["display"]["name"] for p in config["panels"].values()}
    assert all(any(g == n or g.startswith(n + ": ") for g in got) for n in names)
    assert "${cluster" not in json.dumps(config)
    placed = [i["content"]["$ref"].rpartition("/")[2] for row in config["layouts"] for i in row["spec"]["items"]]
    assert sorted(placed) == sorted(config["panels"])


@pytest.mark.parametrize("name", ["perses-thanos-global-datasource", "perses-rhacm-datasource"])
def test_data_source_uses_the_secret_that_coo_creates(name):
    """COO names it <data source>-secret. With another name every panel fails."""
    source = yaml.safe_load(open(os.path.join(ROOT, "coo", f"{name}.yaml")))
    proxy = source["spec"]["config"]["plugin"]["spec"]["proxy"]["spec"]
    assert proxy["secret"] == source["metadata"]["name"] + "-secret"
    assert source["metadata"]["name"] in {used for _, used in pd.DASHBOARDS.values()}
