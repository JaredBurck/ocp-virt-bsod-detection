#!/usr/bin/env python3
"""Every gate of the audit has its own file in scripts/lib/gates/, and the audit runs all of it.

A gate file and the call of its functions can drift apart, and nothing else would notice: a gate
that does not run looks exactly like a gate that finds nothing. This check fails when

  - a gate in GATE_STOP_CODES has no file, or a gate file is not named for its gate;
  - a gate_NN_evaluate_vm() or gate_NN_evaluate_cluster() is never called, called twice, defined twice,
    or called but not defined;
  - a gate is written in the main script instead of its file;
  - the main script does not load every gate file;
  - a gate is not in GATE_STOP_CODES: --stop-code would skip it silently, --only-gate would reject it.

Usage: python3 scripts/ci/validate-gate-modules.py
Exit: 0 clean, 1 drift.
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
# Only a score category: Gate 15 reports some of its findings under this number.
NO_FILE = {22}

_DEF_RE = re.compile(r"^\s*(?:function\s+)?gate_(\d+)_evaluate_(vm|cluster)\s*\(\)", re.M)
_CALL_RE = re.compile(r"^\s*gate_(\d+)_evaluate_(vm|cluster)\b(?!\s*\()", re.M)
_INLINE_RE = re.compile(r"^[^#\n]*?(?:\bset_gate [\"']?([1-9]\d*)|\b(?:echo|info|note) \"-- Gate (\d+))", re.M)


def find_errors(root: Path = REPO_ROOT) -> list[str]:
    script = (root / "scripts" / "cnv-win-bsod-audit.sh").read_text(encoding="utf-8")
    files = {p: p.read_text(encoding="utf-8") for p in sorted((root / "scripts/lib/gates").glob("*.sh"))}
    errors: list[str] = []

    defined: Counter = Counter()
    for path, text in files.items():
        name = re.fullmatch(r"gate-(\d\d)\.sh", path.name)
        found = [(int(n), scope) for n, scope in _DEF_RE.findall(text)]
        defined.update(found)
        if not name:
            errors.append(f"{path.name}: the name must be gate-NN.sh, or the audit does not load it")
        elif {n for n, _ in found} != {int(name[1])}:
            errors.append(f"{path.name}: defines functions of gate(s) {sorted({n for n, _ in found})}, "
                          f"expected only gate {int(name[1])}")

    called = Counter((int(n), scope) for n, scope in _CALL_RE.findall(script))
    for gate, scope in sorted(set(defined) | set(called)):
        function = f"gate_{gate:02d}_evaluate_{scope}()"
        if defined[gate, scope] != 1:
            errors.append(f"{function}: defined {defined[gate, scope]} times, expected once")
        if called[gate, scope] != 1:
            errors.append(f"{function}: called {called[gate, scope]} times, expected once")

    for match in _INLINE_RE.finditer(script):
        errors.append(f"cnv-win-bsod-audit.sh:{script.count(chr(10), 0, match.start()) + 1}: gate "
                      f"{match[1] or match[2]} is written here; move it to scripts/lib/gates/")

    if not re.search(r'^for \w+ in "\$SCRIPT_DIR"/lib/gates/gate-\*\.sh; do$', script, re.M):
        errors.append("cnv-win-bsod-audit.sh does not load scripts/lib/gates/gate-*.sh")

    table = re.search(r"^declare -A GATE_STOP_CODES=\((.*?)^\)", script, re.M | re.S)
    listed = {int(n) for n in re.findall(r"^\s*\[(\d+)\]=", table[1], re.M)} if table else set()
    if not listed:
        errors.append("cnv-win-bsod-audit.sh: GATE_STOP_CODES was not found")
    in_files = {gate for gate, _ in defined}
    for gate in sorted(listed - in_files - NO_FILE):
        errors.append(f"gate {gate} has no file in scripts/lib/gates/")
    used = {int(n) for text in [script, *files.values()] for n in re.findall(r"\bgate_enabled (\d+)", text)}
    for gate in sorted((used | in_files) - listed):
        errors.append(f"gate {gate} is not in GATE_STOP_CODES: --stop-code skips it silently")
    return errors


def main() -> int:
    errors = find_errors()
    if errors:
        print("FAIL: the gate files and the audit script do not agree:")
        print("\n".join(f"  {e}" for e in errors))
        return 1
    print("OK: every gate has its own file, and the audit runs all of them")
    return 0


if __name__ == "__main__":
    sys.exit(main())
