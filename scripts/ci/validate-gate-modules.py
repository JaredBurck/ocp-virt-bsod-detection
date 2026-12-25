#!/usr/bin/env python3
"""Keep the per-gate modules and the audit script's dispatch in agreement.

v0.29.0 extracted the 16 per-VM gate blocks out of
scripts/cnv-win-bsod-audit.sh (3,110 lines, almost every gate inline in one
loop) into scripts/lib/gates/gate-NN.sh. That is a clear improvement -- several
of this project's own recorded defects (Gate 4's host-model gap, Gate 12's TSC
lookup, Gate 15/16's evidence parsing) were single-branch errors buried in
exactly that kind of block, each found by live-cluster observation rather than
by reading -- but it introduces a failure mode the monolith could not have:
the definition and the call can now drift apart.

Three ways that breaks, none of which the existing suite would catch:

  1. A module defines gate_NN_evaluate_vm() that nothing calls. The gate
     silently stops running. Every fixture still passes, because a gate that
     emits nothing simply contributes no findings -- and this framework's whole
     premise is that a missing check must never look like a passing one.

  2. The audit script calls gate_NN_evaluate_vm with no module defining it.
     Under `set -u` that is a hard error, so it fails loudly -- but only on the
     code path that reaches it, which for a stop-code-filtered or
     namespace-scoped run may be no path at all during testing.

  3. A module exists but is not sourced, because the glob in the audit script
     was narrowed or the file was named something the glob misses.

The monolith could not drift because definition and call were the same lines.
Having split them, the invariant has to be asserted somewhere.

Usage:
    python3 scripts/ci/validate-gate-modules.py
Exit: 0 clean, 1 drift.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_SCRIPT = REPO_ROOT / "scripts" / "cnv-win-bsod-audit.sh"
GATES_DIR = REPO_ROOT / "scripts" / "lib" / "gates"

_DEF_RE = re.compile(r"^gate_(\d+)_evaluate_vm\(\)\s*\{", re.MULTILINE)
_CALL_RE = re.compile(r"^\s*gate_(\d+)_evaluate_vm\s*$", re.MULTILINE)


def main() -> int:
    errors: list[str] = []

    if not GATES_DIR.is_dir():
        print(f"FAIL: missing {GATES_DIR.relative_to(REPO_ROOT)}")
        return 1

    script = GATE_SCRIPT.read_text()

    defined: dict[str, Path] = {}
    for module in sorted(GATES_DIR.glob("gate-*.sh")):
        found = _DEF_RE.findall(module.read_text())
        if not found:
            errors.append(
                f"{module.relative_to(REPO_ROOT)}: defines no "
                f"gate_NN_evaluate_vm() -- either it is dead weight or the "
                f"function was renamed and its call site now dangles")
            continue
        for gate in found:
            prior = defined.get(gate)
            if prior is not None:
                errors.append(
                    f"gate_{gate}_evaluate_vm() is defined in BOTH "
                    f"{prior.name} and {module.name} -- whichever is sourced "
                    f"last silently wins")
            defined[gate] = module
        # The file name must match what it defines, or `gate-07.sh` holding
        # gate 9's logic becomes a genuinely misleading place to look.
        stem = module.stem.split("-", 1)[1]
        if stem.lstrip("0") not in {g.lstrip("0") for g in found}:
            errors.append(
                f"{module.name} defines gate(s) {sorted(found)} -- the file "
                f"name says gate {stem}. Name the file for what it contains.")

    called = set(_CALL_RE.findall(script))

    for gate in sorted(set(defined) - called, key=int):
        errors.append(
            f"gate_{gate}_evaluate_vm() is defined in "
            f"{defined[gate].name} but never called from "
            f"{GATE_SCRIPT.name} -- that gate does not run, and no fixture "
            f"would notice because a gate emitting nothing looks exactly like "
            f"a gate finding nothing")
    for gate in sorted(called - set(defined), key=int):
        errors.append(
            f"{GATE_SCRIPT.name} calls gate_{gate}_evaluate_vm() but no module "
            f"in scripts/lib/gates/ defines it")

    # The sourcing loop itself: a narrowed glob would orphan every module at
    # once, which is the single change that breaks all of them silently.
    if "lib/gates/gate-*.sh" not in script:
        errors.append(
            f"{GATE_SCRIPT.name} does not source scripts/lib/gates/gate-*.sh "
            f"-- if the glob was narrowed or replaced with an enumerated list, "
            f"adding a gate module will silently not run it")

    # A gate missing from GATE_STOP_CODES is skipped by --stop-code without a
    # word and rejected by --only-gate. Gates 25 and 26 shipped that way.
    table = re.search(r"^declare -A GATE_STOP_CODES=\((.*?)^\)", script, re.M | re.S)
    listed = set(re.findall(r"^\s*\[(\d+)\]=", table.group(1), re.M)) if table else set()
    sources = [script] + [m.read_text() for m in GATES_DIR.glob("gate-*.sh")]
    used = {g for text in sources for g in re.findall(r"\bgate_enabled (\d+)", text)}
    for gate in sorted(used - listed, key=int):
        errors.append(
            f"gate {gate} is not listed in GATE_STOP_CODES in {GATE_SCRIPT.name} "
            f"-- --stop-code skips it silently and --only-gate rejects it")

    if errors:
        print("FAIL: gate module / dispatch drift:")
        for e in errors:
            print(f"  {e}")
        return 1

    print(f"OK: {len(defined)} per-gate module(s) each defined once, named for "
          f"the gate they contain, and dispatched from {GATE_SCRIPT.name}")
    print(f"  gates: {', '.join(sorted(defined, key=int))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
