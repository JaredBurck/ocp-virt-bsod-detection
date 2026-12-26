"""Convert a Grafana dashboard into one that the OpenShift console can draw.

The console (Observe > Dashboards) is not Grafana. It draws only the panel types
graph, singlestat, table, gauge and piechart of old Grafana versions, and shows
nothing for any other type. Its code: github.com/openshift/monitoring-plugin,
web/src/components/dashboards/legacy.

Used by generate-dashboard-artifacts.sh and, to compare, by
validate-dashboard-configmap.py. A panel without a rule here raises
ConversionError: it must not end up empty in the console.
"""
import re

LABEL = re.compile(r"{{\s*(\w+)\s*}}")
# These columns repeat the alert name, and only Grafana replaces it with a text.
TEXT_ONLY_COLUMNS = {"problem", "action"}
UNITS = {None: "short", "none": "short", "short": "short", "s": "s", "ms": "ms",
         "bytes": "bytes", "percentunit": "percentunit"}
TRANSFORMATIONS = {"filterFieldsByName", "merge", "organize"}


class ConversionError(Exception):
    pass


def _convert_unit(expr, unit):
    """The console has fewer units: change the query where one is missing."""
    if unit == "percent":
        return f"({expr}) / 100", "percentunit"
    if unit == "dateTimeFromNow":
        return f"time() - ({expr}) / 1000", "s"
    if unit not in UNITS:
        raise ConversionError(f"unit '{unit}' has no conversion")
    return expr, UNITS[unit]


def _target(expr, ref="A", **extra):
    if "${" in expr:
        raise ConversionError("the console does not know the ${variable} syntax, use $variable")
    return {"expr": expr, "refId": ref, "format": "table", "instant": True, **extra}


def _span(panel, parts=1):
    return max(3, panel["gridPos"]["w"] // 2 // parts)


def _value_maps(defaults):
    maps = []
    for mapping in defaults.get("mappings") or []:
        options = mapping["options"]
        if mapping["type"] == "value":
            maps += [{"op": "=", "value": v, "text": o["text"]} for v, o in options.items()]
        elif mapping["type"] == "range":  # the console compares for equality only
            last = min(options["to"], options["from"] + 20)
            maps += [{"op": "=", "value": str(v), "text": options["result"]["text"]}
                     for v in range(options["from"], last + 1)]
        else:
            raise ConversionError(f"mapping type '{mapping['type']}' has no conversion")
    maps.append({"op": "=", "value": "null", "text": defaults.get("noValue", "No data")})
    return maps


def _explain(mappings):
    """Tables in the console show only the number, so the header explains it."""
    texts = [f"{value} = {o['text']}" for m in mappings or [] for value, o in m["options"].items()]
    return f" ({', '.join(texts)})" if texts else ""


def _thresholds(defaults):
    # Grafana colors from the value on, the console only above it.
    steps = (defaults.get("thresholds") or {}).get("steps") or []
    return [{"color": s["color"], "value": -1e9 if s["value"] is None else s["value"] - 1e-6}
            for s in steps]


def _stat(panel):
    targets, defaults = panel["targets"], panel["fieldConfig"]["defaults"]
    labels = LABEL.findall(targets[0].get("legendFormat", ""))
    if labels:  # one tile per series: the console shows only the first, so use a table
        if len(targets) > 1:
            raise ConversionError("several queries with labels in the legend")
        expr, unit = _convert_unit(targets[0]["expr"], defaults.get("unit"))
        styles = [{"pattern": name, "alias": name.capitalize() if len(name) > 2 else name.upper(),
                   "type": "string"} for name in labels]
        styles.append({"pattern": "Value", "type": "number", "unit": unit, "decimals": 0,
                       "alias": "Number" + _explain(defaults.get("mappings"))})
        return [{"id": panel["id"], "title": panel["title"], "type": "table", "span": _span(panel),
                 "targets": [_target(expr)], "styles": styles}]
    out = []
    for n, target in enumerate(targets):
        expr, unit = _convert_unit(target["expr"], defaults.get("unit"))
        title = panel["title"]
        if len(targets) > 1:
            title += f": {target['legendFormat']}"
        out.append({"id": panel["id"] * 100 + n if len(targets) > 1 else panel["id"],
                    "title": title, "type": "singlestat", "span": _span(panel, len(targets)),
                    "format": unit, "decimals": defaults.get("decimals") or 0,
                    "targets": [_target(expr)], "valueMaps": _value_maps(defaults),
                    "options": {"fieldOptions": {"thresholds": _thresholds(defaults)}}})
    return out


def _graph(panel):
    targets = []
    for n, target in enumerate(panel["targets"]):
        expr, unit = _convert_unit(target["expr"], panel["fieldConfig"]["defaults"].get("unit"))
        targets.append({**_target(expr, "ABCDEFGH"[n]), "format": "time_series", "instant": False,
                        "legendFormat": target.get("legendFormat", "")})
    return [{"id": panel["id"], "title": panel["title"], "type": "graph", "span": _span(panel),
             "legend": {"show": True}, "stack": False, "yaxes": [{"format": unit}], "targets": targets}]


def _table(panel):
    organize = {}
    for transformation in panel.get("transformations") or []:
        if transformation["id"] not in TRANSFORMATIONS:
            raise ConversionError(f"transformation '{transformation['id']}' has no conversion")
        if transformation["id"] == "organize":
            organize = transformation["options"]
    order = organize.get("indexByName")
    if not order:
        raise ConversionError("the table needs 'indexByName': it is the list of the columns")
    names = organize.get("renameByName") or {}
    overrides = {o["matcher"]["options"]: {p["id"]: p["value"] for p in o["properties"]}
                 for o in panel["fieldConfig"]["overrides"]}
    targets = {t["refId"]: _target(t["expr"], t["refId"]) for t in panel["targets"]}
    styles = []
    for column in sorted(order, key=order.get):
        if column in TEXT_ONLY_COLUMNS or (organize.get("excludeByName") or {}).get(column):
            continue
        alias = names.get(column, column)
        style = {"pattern": column, "alias": alias, "type": "string"}
        if column.startswith("Value"):
            override = overrides.get(alias, {})
            target = targets[column.partition("#")[2] or next(iter(targets))]
            target["expr"], unit = _convert_unit(target["expr"], override.get("unit"))
            style["alias"] += _explain(override.get("mappings"))
            style.update(type="number", unit=unit, decimals=0)
        styles.append(style)
    return [{"id": panel["id"], "title": panel["title"], "type": "table", "span": _span(panel),
             "transform": "table", "targets": list(targets.values()), "styles": styles}]


RULES = {"stat": _stat, "gauge": _stat, "bargauge": _stat, "timeseries": _graph, "table": _table}


def _convert_panel(panel):
    try:
        if panel["type"] not in RULES:
            raise ConversionError(f"panel type '{panel['type']}' has no conversion")
        return RULES[panel["type"]](panel)
    except ConversionError as error:
        raise ConversionError(f"panel '{panel.get('title')}' (id {panel.get('id')}): {error}") from None


def convert(dashboard):
    rows = []
    for panel in dashboard["panels"]:
        if panel["type"] == "row":
            rows.append({"id": panel["id"], "type": "row", "title": panel["title"], "showTitle": True,
                         "collapse": bool(panel.get("collapsed")), "panels": []})
            children = panel.get("panels") or []
        else:
            children = [panel]
            if not rows:
                rows.append({"id": 0, "type": "row", "title": "", "showTitle": False,
                             "collapse": False, "panels": []})
        for child in children:
            rows[-1]["panels"] += _convert_panel(child)
    variables = [{"name": v["name"], "type": "query", "query": v["query"], "hide": 0,
                  "includeAll": v.get("includeAll", False), "options": []}
                 for v in dashboard["templating"]["list"] if v["type"] == "query"]
    return {**{key: dashboard[key] for key in ("title", "uid", "tags") if key in dashboard},
            "templating": {"list": variables}, "panels": rows}
