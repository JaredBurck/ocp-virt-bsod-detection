"""Convert a Grafana dashboard into a PersesDashboard for the Cluster Observability Operator.

The converter that is built into Perses turns metrics queries into log queries and
drops the texts and colors of table cells. This one knows what our dashboards use.
Its rules follow the plugin schemas in COO 1.5.8 (/etc/perses/plugins in the pod perses-0).

Used by generate-dashboard-artifacts.sh and, to compare, by
validate-dashboard-configmap.py. A panel without a rule here raises
ConversionError: it must not end up wrong or empty in Perses.
"""
import re

NAMESPACE = "openshift-cluster-observability-operator"
# Grafana source -> (Perses file, name of its data source)
DASHBOARDS = {
    "dashboards/bsod-risk-overview.json":
        ("coo/perses-bsod-risk-overview.yaml", "bsod-thanos-querier-datasource"),
    "dashboards/bsod-risk-fleet-overview.json":
        ("coo/perses-bsod-risk-fleet-overview.yaml", "bsod-rhacm-datasource"),
}
COLORS = {"green": "#73bf69", "yellow": "#fade2a", "orange": "#ff9830", "red": "#f2495c",
          "dark-red": "#c4162a", "blue": "#5794f2", "text": None, "transparent": None}
NEUTRAL = "#8a8d90"  # tiles need a color, and "text" is not one in Perses
UNITS = {None: "decimal", "none": "decimal", "short": "decimal", "s": "seconds", "ms": "milliseconds",
         "bytes": "bytes", "percent": "percent", "percentunit": "percent-decimal"}
COLOR_MODES = {"background": "background_solid", "value": "value", "none": "none"}
TRANSFORMATIONS = {"filterFieldsByName", "merge", "organize"}
LABEL_VALUES = re.compile(r"label_values\((.+),\s*(\w+)\)")


class ConversionError(Exception):
    pass


def _color(name):
    if name in COLORS:
        return COLORS[name]
    if re.fullmatch(r"#(?:[0-9a-fA-F]{3}){1,2}", name or ""):
        return name
    raise ConversionError(f"color '{name}' has no conversion")


def _expr(expr):
    expr = re.sub(r"\$\{(\w+):regex\}", r"$\1", expr)  # Perses would also escape the ".*" of All
    if "${" in expr:
        raise ConversionError("unknown ${variable} format in a query")
    return expr


def _current(expr):
    """Tiles in Perses always read a time range: without this they show ended values as current."""
    return f"last_over_time(({expr})[1m:1m] @ end())"


def _format(defaults):
    unit = defaults.get("unit")
    if unit not in UNITS:
        raise ConversionError(f"unit '{unit}' has no conversion")
    decimals = defaults.get("decimals")
    return {"unit": UNITS[unit], **({} if decimals is None else {"decimalPlaces": decimals})}


def _steps(settings):
    return [(s["value"], s["color"]) for s in (settings.get("thresholds") or {}).get("steps") or []]


def _thresholds(defaults):
    steps = _steps(defaults)
    base = next((color for value, color in steps if value is None), "text")
    return {"defaultColor": _color(base) or NEUTRAL,
            "steps": [{"value": v, "color": _color(c) or NEUTRAL} for v, c in steps if v is not None]}


def _tile_mappings(defaults):
    out = []
    for mapping in defaults.get("mappings") or []:
        if mapping["type"] == "value":
            pairs = [("Value", {"value": v}, o) for v, o in mapping["options"].items()]
        elif mapping["type"] == "range":
            pairs = [("Range", {k: mapping["options"][k] for k in ("from", "to")},
                      mapping["options"]["result"])]
        else:
            raise ConversionError(f"mapping type '{mapping['type']}' has no conversion")
        for kind, spec, result in pairs:
            color = _color(result["color"]) if "color" in result else None
            out.append({"kind": kind, "spec": {
                **spec, "result": {"value": result["text"], **({"color": color} if color else {})}}})
    return out


def _panel(panel, plugin, queries, title=None):
    display = {"name": title or panel["title"]}
    if panel.get("description"):
        display["description"] = panel["description"]
    return {"kind": "Panel", "spec": {"display": display, "plugin": plugin, "queries": queries}}


def _query(target, datasource, expr=None):
    spec = {"datasource": {"kind": "PrometheusDatasource", "name": datasource},
            "query": expr or _expr(target["expr"])}
    if target.get("legendFormat") not in (None, "", "__auto"):
        spec["seriesNameFormat"] = target["legendFormat"]
    return {"kind": "TimeSeriesQuery",
            "spec": {"plugin": {"kind": "PrometheusTimeSeriesQuery", "spec": spec}}}


def _tile_spec(panel, defaults):
    if panel["type"] == "gauge":
        return {"kind": "GaugeChart", "spec": {
            "calculation": "last-number", "format": _format(defaults), "max": defaults.get("max", 100),
            "legend": {"show": False}, "thresholds": _thresholds(defaults)}}
    mode = panel["options"].get("colorMode", "value")
    if mode not in COLOR_MODES:
        raise ConversionError(f"color mode '{mode}' has no conversion")
    many = len(panel["targets"]) > 1 or "{{" in panel["targets"][0].get("legendFormat", "")
    spec = {"calculation": "last-number", "format": _format(defaults), "colorMode": COLOR_MODES[mode],
            "legendMode": "on" if many else "off", "thresholds": _thresholds(defaults)}
    mappings = _tile_mappings(defaults)
    return {"kind": "StatChart", "spec": {**spec, **({"mappings": mappings} if mappings else {})}}


def _tile(panel, datasource):
    """Perses has one set of colors per tile: a query with its own colors gets its own tile."""
    defaults, targets = panel["fieldConfig"]["defaults"], panel["targets"]
    queries = [_query(t, datasource, _current(_expr(t["expr"]))) for t in targets]
    own = {o["matcher"]["options"]: {p["id"]: p["value"] for p in o["properties"]}
           for o in panel["fieldConfig"].get("overrides") or []}
    if not any(t.get("legendFormat") in own for t in targets):
        return [_panel(panel, _tile_spec(panel, defaults), queries)]
    out = []
    for target, query in zip(targets, queries, strict=True):
        name = target["legendFormat"]
        one = {**panel, "targets": [{**target, "legendFormat": ""}]}
        out.append(_panel(panel, _tile_spec(one, {**defaults, **own.get(name, {})}), [query],
                          f"{panel['title']}: {name}"))
    return out


def _timeseries(panel, datasource):
    defaults = panel["fieldConfig"]["defaults"]
    axis = {"format": _format(defaults), **{k: defaults[k] for k in ("min", "max") if defaults.get(k) is not None}}
    spec = {"legend": {"mode": "table", "position": "bottom", "values": ["last-number", "max"]},
            "yAxis": axis, "visual": {"lineWidth": 2, "areaOpacity": 0.1, "connectNulls": False}}
    limits = [{"value": v, "color": _color(c)} for v, c in _steps(defaults) if v is not None and _color(c)]
    if limits:
        spec["thresholds"] = {"steps": limits}
    return [_panel(panel, {"kind": "TimeSeriesChart", "spec": spec},
                   [_query(t, datasource) for t in panel["targets"]])]


def _paint(color, override):
    color = _color(color) if color else None
    background = (override.get("custom.cellOptions") or {}).get("type") == "color-background"
    return {"backgroundColor" if background else "textColor": color} if color else {}


def _cells(override, suffix):
    """Texts and colors of the cells. The first match wins, so the special cases come first."""
    cells = []
    for mapping in override.get("mappings") or []:
        options = mapping["options"]
        if mapping["type"] == "value":
            cells += [{"condition": {"kind": "Value", "spec": {"value": value}},
                       "text": result["text"] or "\u00a0",  # an empty text would show the value
                       **_paint(result.get("color"), override)} for value, result in options.items()]
        elif mapping["type"] == "regex":
            cell = {"condition": {"kind": "Regex", "spec": {"expr": options["pattern"]}},
                    **_paint(options["result"].get("color"), override)}
            text = options["result"]["text"]
            if "$" not in text:
                cell["text"] = text
            elif "links" in override:  # Perses cannot use a part of the value as text
                cell["text"] = "Open"
            elif not (text == "$1" and re.fullmatch(r"\^\([^()]*\)\$", options["pattern"])):
                raise ConversionError(f"text '{text}' of a regex mapping has no conversion")
            cells.append(cell)
        else:
            raise ConversionError(f"mapping type '{mapping['type']}' has no conversion in a table")
    for value, color in sorted(_steps(override), key=lambda s: -1e9 if s[0] is None else s[0], reverse=True):
        cells.append({"condition": {"kind": "Range", "spec": {"min": -1e9 if value is None else value}},
                      **({"suffix": suffix} if suffix else {}), **_paint(color, override)})
    return cells


def _number(expr, override):
    """A cell with a color ignores the number format, so its query rounds and the suffix has the unit."""
    unit, decimals = override.get("unit"), override.get("decimals") or 0
    if unit == "dateTimeFromNow":
        return f"time() - ({expr}) / 1000", {"unit": "seconds", "decimalPlaces": 0}, ""
    if not (override.get("mappings") or override.get("thresholds")):
        return expr, _format(override), ""
    if unit in ("percentunit", "s"):
        factor, suffix = ("100 * ", " %") if unit == "percentunit" else ("", " s")
        return f"round({factor}({expr}), {10 ** -decimals:g})", None, suffix
    if unit not in (None, "none", "short"):
        raise ConversionError(f"unit '{unit}' has no conversion in a table cell with colors")
    return (f"round({expr}, {10 ** -decimals:g})" if decimals else expr), None, ""


def _table(panel, datasource):
    organize = {}
    for transformation in panel.get("transformations") or []:
        if transformation["id"] not in TRANSFORMATIONS:
            raise ConversionError(f"transformation '{transformation['id']}' has no conversion")
        if transformation["id"] == "organize":
            organize = transformation["options"]
    order = organize.get("indexByName")
    if not order:
        raise ConversionError("the table needs 'indexByName': it is the list of the columns")
    names, hidden = organize.get("renameByName") or {}, organize.get("excludeByName") or {}
    overrides = {o["matcher"]["options"]: {p["id"]: p["value"] for p in o["properties"]}
                 for o in panel["fieldConfig"].get("overrides") or []}
    sort = {s["displayName"]: "desc" if s.get("desc") else "asc" for s in panel["options"].get("sortBy") or []}
    refs = [t["refId"] for t in panel["targets"]]
    exprs = {t["refId"]: _expr(t["expr"]) for t in panel["targets"]}
    none = panel["fieldConfig"]["defaults"].get("noValue") if len(refs) > 1 else None
    columns, wrap = [], False
    for source in sorted(order, key=order.get):
        if hidden.get(source):
            continue
        header = names.get(source, source)
        override = overrides.get(header, {})
        column, suffix = {"name": source, "header": header, "enableSorting": True}, ""
        if source.startswith("Value"):
            ref = source.partition("#")[2] or refs[0]
            column["name"] = "value" if len(refs) == 1 else f"value #{refs.index(ref) + 1}"
            exprs[ref], number, suffix = _number(exprs[ref], override)
            if number:
                column["format"] = number
        cells = _cells(override, suffix)
        if none:
            cells.append({"condition": {"kind": "Misc", "spec": {"value": "null"}}, "text": none})
        if cells:
            column["cellSettings"] = cells
        if "custom.width" in override:
            column["width"] = override["custom.width"]
        if header in sort:
            column["sort"] = sort[header]
        link = (override.get("links") or [{"url": "/"}])[0]
        if not link["url"].startswith("/"):  # a link to another Grafana page has no meaning here
            column["dataLink"] = {"title": link["title"], "openNewTab": True, "url": link["url"].replace(
                "${__value.raw}", '${__data.fields["%s"]:raw}' % column["name"])}
        wrap = wrap or bool((override.get("custom.cellOptions") or {}).get("wrapText"))
        columns.append(column)
    unknown = set(sort) - {c["header"] for c in columns}
    if unknown:
        raise ConversionError(f"sorted by {sorted(unknown)}, which is no column")
    spec = {"density": "compact", "pagination": True, "defaultColumnHidden": True, "columnSettings": columns}
    if wrap:
        spec["defaultColumnHeight"] = "auto"
    if len(refs) > 1:
        spec["transforms"] = [{"kind": "MergeSeries", "spec": {}}]
    queries = [_query({}, datasource, exprs[ref]) for ref in refs]
    return [_panel(panel, {"kind": "Table", "spec": spec}, queries)]


RULES = {"stat": _tile, "gauge": _tile, "timeseries": _timeseries, "table": _table}


def _convert_panel(panel, datasource):
    try:
        if panel["type"] not in RULES:
            raise ConversionError(f"panel type '{panel['type']}' has no conversion")
        return RULES[panel["type"]](panel, datasource)
    except ConversionError as error:
        raise ConversionError(f"panel '{panel.get('title')}' (id {panel.get('id')}): {error}") from None


def _variable(variable, datasource):
    match = LABEL_VALUES.fullmatch(variable["query"])
    if not match:
        raise ConversionError(f"variable '{variable['name']}': only label_values(metric, label) has a conversion")
    everything = variable.get("includeAll", False)
    return {"kind": "ListVariable", "spec": {
        "name": variable["name"], "display": {"name": variable.get("label") or variable["name"]},
        "allowAllValue": everything, "allowMultiple": variable.get("multi", False),
        **({"defaultValue": "$__all", "customAllValue": ".*"} if everything else {}),
        "sort": "alphabetical-asc",
        "plugin": {"kind": "PrometheusLabelValuesVariable", "spec": {
            "datasource": {"kind": "PrometheusDatasource", "name": datasource},
            "labelName": match[2], "matchers": [_expr(match[1])]}}}}


def convert(dashboard, datasource):
    """The PersesDashboard resource. datasource: name of the Prometheus data source in Perses."""
    rows, panels = [], {}
    for panel in dashboard["panels"]:
        if panel["type"] == "row":
            rows.append((panel["title"], not panel.get("collapsed"), list(panel.get("panels") or [])))
        else:
            if not rows:
                rows.append((None, True, []))
            rows[-1][2].append(panel)
    layouts = []
    for title, is_open, children in rows:
        items, top = [], min((p["gridPos"]["y"] for p in children), default=0)
        for child in children:
            grid, parts = child["gridPos"], _convert_panel(child, datasource)
            width = grid["w"] // len(parts)
            for n, part in enumerate(parts):
                key = f"p{child['id']}" + (f"_{n + 1}" if len(parts) > 1 else "")
                panels[key] = part
                items.append({"x": grid["x"] + n * width, "y": grid["y"] - top, "width": width,
                              "height": grid["h"], "content": {"$ref": f"#/spec/panels/{key}"}})
        display = {"display": {"title": title, "collapse": {"open": is_open}}} if title else {}
        layouts.append({"kind": "Grid", "spec": {**display, "items": items}})
    config = {
        "display": {"name": dashboard["title"], "description": dashboard.get("description", "")},
        "duration": dashboard["time"]["from"].removeprefix("now-"),
        **({"refreshInterval": dashboard["refresh"]} if dashboard.get("refresh") else {}),
        "variables": [_variable(v, datasource) for v in dashboard["templating"]["list"] if v["type"] == "query"],
        "links": [{"name": link["title"], "url": link["url"], "targetBlank": True}
                  for link in dashboard.get("links") or []],
        "layouts": layouts, "panels": panels}
    return {"apiVersion": "perses.dev/v1alpha2", "kind": "PersesDashboard",
            "metadata": {"name": dashboard["uid"], "namespace": NAMESPACE}, "spec": {"config": config}}
