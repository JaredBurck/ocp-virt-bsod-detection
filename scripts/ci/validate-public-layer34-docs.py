#!/usr/bin/env python3
"""Fail closed if customer-facing Layer 3/4 docs drift from the public tree.

The GitLab README.md is replaced by docs/public/README.md on export, and the
pages in docs/ are exported. This checks, on the exported tree:

- every gate has a row and a section in docs/gate-reference.md
- every alert is described in docs/alert-response.md
- every option of the public scripts is described in a public page
- docs/admin-runbook.md keeps the headings that alerts and bookmarks link to
- nothing points at files that only exist on GitLab

Links and their "#section" parts are checked in the exported tree and in the
GitLab repository.

Usage:
    python3 scripts/ci/validate-public-layer34-docs.py
Exit: 0 clean, 1 findings.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_SCRIPT = REPO_ROOT / "scripts" / "cnv-win-bsod-audit.sh"
ADMIN_RUNBOOK_REL = "docs/admin-runbook.md"
GATE_REFERENCE_REL = "docs/gate-reference.md"
ALERT_RESPONSE_REL = "docs/alert-response.md"

_VCE_PATH = Path(__file__).resolve().parent / "validate-customer-export.py"
_SPEC = importlib.util.spec_from_file_location("validate_customer_export", _VCE_PATH)
vce = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(vce)

# Paths that exist on GitLab and are denied from the public snapshot.
# Markdown pointers 404 for a GitHub user. YAML comments are developer notes;
# only non-comment YAML is scanned, because those strings appear in the
# OpenShift alert UI. "must-gather" as a word is allowed; a Layer 1 repo
# path is not.
FORBIDDEN_MD_RES = (
    re.compile(r"docs/operator-runbook\.md"),
    re.compile(r"insights-rules/"),
    re.compile(r"must-gather/(README|collection-scripts|Dockerfile)"),
    re.compile(r"docs/design/"),
    re.compile(r"(?<![A-Za-z0-9_-])CLAUDE\.md"),
    re.compile(r"python3\s+insights-rules/analyze\.py"),
)
FORBIDDEN_YAML_VALUE_RES = (
    re.compile(r"docs/operator-runbook\.md"),
    re.compile(r"insights-rules/"),
    re.compile(r"python3\s+insights-rules/analyze\.py"),
)

STALE_GATE11_RE = re.compile(
    r"Gate 11 does not measure", re.IGNORECASE,
)

REQUIRED_HEADING_RES = (
    re.compile(r"^## Gate checks\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^## Gate behavior notes\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^## Known limitations\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^## virtio-win version matrix\b", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^## Guest-side collector\b", re.IGNORECASE | re.MULTILINE),
)

GATE_SECTION_RE = re.compile(r"^## Gate (\d+): ", re.MULTILINE)
ALERT_RE = re.compile(r"^\s*- alert: (\S+)", re.MULTILINE)
RUNBOOK_URL_RE = re.compile(r"runbook_url:\s*\"?[^\s\"]*/blob/main/([^\s\"#]+)#([^\s\"]+)")
OPTION_RE = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]+")
# The scripts whose options users type. The others run in containers.
USER_SCRIPTS = (
    "cnv-win-bsod-audit.sh", "cnv-mtv-plan-gate.sh", "cnv-mtv-fleet-readiness.sh",
    "cnv-qga-fleet-collect.sh", "cnv-windows-exporter-fleet-install.sh",
    "cnv-storage-latency-calibrate.sh",
)
GATE_TABLE_ROW_RE = re.compile(r"^\|\s*(\d+)\s*\|", re.MULTILINE)

# Markdown inline/reference links whose target is a relative path.
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")

SCAN_SUFFIXES = {".md", ".yaml", ".yml"}
SCAN_SKIP_PREFIXES = (
    "scripts/ci/",
    "shared/customer-export-manifest.json",
)

def gate_numbers_from_script(script: Path = GATE_SCRIPT) -> set[int]:
    text = script.read_text()
    # v0.29.0 moved the 16 per-VM gate blocks -- and their operator-visible
    # headers -- into scripts/lib/gates/gate-NN.sh. Scanning only the audit
    # script would report just the 7 cluster-scope gates and then declare every
    # per-VM gate in the public runbook "unknown". The gate set is the union of
    # the script and its modules.
    gates_dir = script.parent / "lib" / "gates"
    if gates_dir.is_dir():
        for module in sorted(gates_dir.glob("gate-*.sh")):
            text += module.read_text()
    numbers = {int(n) for n in re.findall(r'(?:echo|info) "-- Gate (\d+)', text)}
    if not numbers:
        raise RuntimeError(f"no Gate N statements in {script}")
    return numbers


def is_gitlab_source_tree(root: Path) -> bool:
    return (root / "docs" / "public" / "README.md").is_file() and (
        root / "insights-rules" / "analyze.py"
    ).is_file()


def materialize_public_tree(root: Path) -> tuple[Path, bool]:
    """Return (tree_to_scan, owns_tree). owns_tree => caller must rmtree."""
    if not is_gitlab_source_tree(root):
        return root, False
    manifest = vce.load_manifest()
    dest = Path(tempfile.mkdtemp(prefix="bsod-public-docs-"))
    vce.export_tree(dest, manifest, repo=root)
    return dest, True


def should_scan(rel: str) -> bool:
    if any(rel.startswith(p) or rel == p.rstrip("/") for p in SCAN_SKIP_PREFIXES):
        return False
    if Path(rel).name == "CLAUDE.md":
        return False
    return Path(rel).suffix in SCAN_SUFFIXES


def check_forbidden_paths(tree: Path) -> list[str]:
    errors: list[str] = []
    for path in vce._iter_files(tree):
        rel = path.relative_to(tree).as_posix()
        if not should_scan(rel):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        suffix = path.suffix
        for lineno, line in enumerate(text.splitlines(), start=1):
            if STALE_GATE11_RE.search(line):
                errors.append(
                    f"{rel}:{lineno}: stale Gate 11 claim (F-05 / v0.28.0 "
                    f"queries Prometheus): {line.strip()!r}"
                )
            if suffix == ".md":
                patterns = FORBIDDEN_MD_RES
            elif suffix in {".yaml", ".yml"}:
                if line.lstrip().startswith("#"):
                    continue
                patterns = FORBIDDEN_YAML_VALUE_RES
            else:
                continue
            for cre in patterns:
                if cre.search(line):
                    errors.append(
                        f"{rel}:{lineno}: public Layer 3/4 doc points at a "
                        f"GitLab-only path ({cre.pattern}): {line.strip()!r}"
                    )
    return errors


def heading_anchors(text: str) -> set[str]:
    """The anchors that GitHub and GitLab create for the headings of a page."""
    anchors: set[str] = set()
    in_code = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        m = None if in_code else re.match(r"#{1,6}\s+(.*?)\s*#*$", line)
        if not m:
            continue
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m.group(1)).lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        name, n = slug, 0
        while name in anchors:
            n += 1
            name = f"{slug}-{n}"
        anchors.add(name)
    return anchors


def check_markdown_links(tree: Path, files: list[Path] | None = None) -> list[str]:
    """Relative links in *.md must lead to an existing file and section."""
    errors: list[str] = []
    for path in files if files is not None else vce._iter_files(tree):
        rel = path.relative_to(tree).as_posix()
        if path.suffix != ".md":
            continue
        in_code = False
        for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), start=1):
            if line.lstrip().startswith("```"):
                in_code = not in_code
            if in_code:
                continue
            for m in MD_LINK_RE.finditer(re.sub(r"`[^`]*`", "", line)):
                target = m.group(1).strip()
                if not target or re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
                    continue  # http:, mailto:, etc.
                path_part, _, anchor = target.partition("#")
                path_part = path_part.split("?", 1)[0]
                resolved = (path.parent / path_part).resolve() if path_part else path
                if not resolved.is_relative_to(tree.resolve()):
                    errors.append(f"{rel}:{lineno}: markdown link escapes the tree: {target!r}")
                elif not resolved.exists():
                    errors.append(f"{rel}:{lineno}: markdown link 404: {target!r}")
                elif anchor and resolved.suffix == ".md" and anchor not in heading_anchors(
                        resolved.read_text(errors="replace")):
                    errors.append(f"{rel}:{lineno}: no such section: {target!r}")
    return errors


# docs/public/: its links are only right in the exported tree.
# CHANGELOG.md: history, it names files that no longer exist.
# The others exist only on some computers (.gitignore).
SOURCE_SKIP = ("docs/public/", "CHANGELOG.md", "docs/info/", "docs/kcs/", "docs/perf-scale/")


def source_markdown_files(root: Path) -> list[Path]:
    """Markdown files of the GitLab repository. The CI image has no git to ask."""
    files = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "venv")]
        files += [Path(folder) / n for n in names if n.endswith(".md")]
    return sorted(f for f in files
                  if not f.relative_to(root).as_posix().startswith(SOURCE_SKIP))


def check_admin_runbook(tree: Path) -> list[str]:
    errors: list[str] = []
    runbook = tree / ADMIN_RUNBOOK_REL
    if not runbook.is_file():
        return [f"missing {ADMIN_RUNBOOK_REL} in the public tree"]
    text = runbook.read_text()
    for cre in REQUIRED_HEADING_RES:
        if not cre.search(text):
            errors.append(
                f"{ADMIN_RUNBOOK_REL}: missing required heading matching "
                f"{cre.pattern}"
            )
    return errors


def check_gate_reference(tree: Path, expected_gates: set[int]) -> list[str]:
    page = tree / GATE_REFERENCE_REL
    if not page.is_file():
        return [f"missing {GATE_REFERENCE_REL} in the public tree"]
    text = page.read_text()
    errors: list[str] = []
    for what, cre in (("table", GATE_TABLE_ROW_RE), ("sections", GATE_SECTION_RE)):
        found = {int(n) for n in cre.findall(text)}
        if expected_gates - found:
            errors.append(f"{GATE_REFERENCE_REL}: {what} missing Gate "
                          f"{sorted(expected_gates - found)}")
        if found - expected_gates:
            errors.append(f"{GATE_REFERENCE_REL}: {what} has unknown Gate "
                          f"{sorted(found - expected_gates)}")
    return errors


def check_alerts(tree: Path) -> list[str]:
    """Every alert is described, and its runbook_url leads to a section."""
    errors: list[str] = []
    page = tree / ALERT_RESPONSE_REL
    text = page.read_text() if page.is_file() else ""
    for rules in sorted((tree / "alerts").glob("bsod-risk-*.yaml")):
        content = rules.read_text()
        for name in ALERT_RE.findall(content):
            if not re.search(rf"\b{re.escape(name)}\b", text):
                errors.append(f"{ALERT_RESPONSE_REL}: does not describe {name}")
        for rel, anchor in RUNBOOK_URL_RE.findall(content):
            target = tree / rel
            if not target.is_file() or anchor not in heading_anchors(target.read_text()):
                errors.append(f"alerts/{rules.name}: runbook_url leads nowhere: {rel}#{anchor}")
    return errors


def script_options(script: Path) -> set[str]:
    """The options a script accepts: the patterns of its argument `case`."""
    options: set[str] = set()
    for line in script.read_text().splitlines():
        m = re.match(r"\s*((?:-[\w=*|\" -]+))\)", line)
        if m:
            options.update(OPTION_RE.findall(m.group(1)))
    return options - {"--help"}


def check_script_options(tree: Path) -> list[str]:
    errors: list[str] = []
    pages = [*(tree / "docs").glob("*.md"), *tree.glob("*/README.md")]
    described = set(OPTION_RE.findall("\n".join(p.read_text() for p in pages)))
    for name in USER_SCRIPTS:
        script = tree / "scripts" / name
        if script.is_file():
            errors.extend(f"scripts/{name}: no public page describes {opt}"
                          for opt in sorted(script_options(script) - described))
    return errors


def check_gate_script_customer_strings(tree: Path) -> list[str]:
    """Layer 4 stdout must not tell a public-tree user to run analyze.py."""
    errors: list[str] = []
    script = tree / "scripts" / "cnv-win-bsod-audit.sh"
    if not script.is_file():
        return ["missing scripts/cnv-win-bsod-audit.sh in the public tree"]
    text = script.read_text()
    if "insights-rules/analyze.py" in text:
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if "insights-rules/analyze.py" in line:
                errors.append(
                    f"scripts/cnv-win-bsod-audit.sh:{lineno}: customer-visible "
                    f"string points at insights-rules/analyze.py: {line.strip()!r}"
                )
    return errors


def check_public_readme_points_at_docs(tree: Path) -> list[str]:
    readme = tree / "README.md"
    if not readme.is_file():
        return ["missing README.md in the public tree"]
    text = readme.read_text()
    if "docs/README.md" not in text:
        return ["public README.md must point at docs/README.md"]
    return []


def run_checks(tree: Path) -> list[str]:
    expected = gate_numbers_from_script()
    errors: list[str] = []
    errors.extend(check_admin_runbook(tree))
    errors.extend(check_forbidden_paths(tree))
    errors.extend(check_markdown_links(tree))
    errors.extend(check_gate_script_customer_strings(tree))
    errors.extend(check_public_readme_points_at_docs(tree))
    errors.extend(check_gate_reference(tree, expected))
    errors.extend(check_alerts(tree))
    errors.extend(check_script_options(tree))
    return errors


def main() -> int:
    tree, owns = materialize_public_tree(REPO_ROOT)
    try:
        errors = run_checks(tree)
        if owns:
            errors.extend(check_markdown_links(REPO_ROOT, source_markdown_files(REPO_ROOT)))
    finally:
        if owns:
            shutil.rmtree(tree, ignore_errors=True)

    if errors:
        print("FAIL: public Layer 3/4 documentation does not match the "
              "customer-facing tree:")
        for e in errors:
            print(f"  {e}")
        print(
            "\nDescribe it in one of the pages in docs/. Do not link "
            "docs/operator-runbook.md, insights-rules/, or must-gather/ from "
            "files that ship in the public GitHub snapshot."
        )
        return 1
    print("OK: public Layer 3/4 docs match the exported tree "
          f"({len(gate_numbers_from_script())} gates, no GitLab-only path leaks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
