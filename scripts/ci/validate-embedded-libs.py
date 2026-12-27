#!/usr/bin/env python3
"""Keep the embedded copies of scripts/lib/qga-guest.sh identical to it.

The two guest-agent fleet scripts are shared with customers as standalone
files, so each embeds the library instead of sourcing it. Their separate
copies drifted before: an ACL fix made in one never reached the other. This
check makes the library the only place to edit.

It also rejects guest-agent functions redefined outside the embedded block,
and any script that would load code from C:\\DebugInfo, a folder that
standard Windows users can create and fill.

Usage:
    python3 scripts/ci/validate-embedded-libs.py           # check
    python3 scripts/ci/validate-embedded-libs.py --write   # update the copies
Exit: 0 clean, 1 drift found.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIB = "scripts/lib/qga-guest.sh"
CONSUMERS = (
    "scripts/cnv-qga-fleet-collect.sh",
    "scripts/cnv-windows-exporter-fleet-install.sh",
)
BEGIN = f"# >>> BEGIN EMBEDDED {LIB} (edit the library, not this copy) >>>\n"
END = f"# <<< END EMBEDDED {LIB} <<<\n"
FUNC_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\(\) \{", re.MULTILINE)
UNSAFE_CODE_RE = re.compile(r"C:\\{1,2}DebugInfo[^'\"\s]*\.(?:ps1|psm1|cmd|bat|exe)", re.IGNORECASE)


def split_embedded(text: str, name: str) -> tuple[str, str, str]:
    """Return (before, embedded, after); raise ValueError if markers are wrong."""
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError(f"{name}: expected exactly one BEGIN/END EMBEDDED marker pair for {LIB}")
    before, rest = text.split(BEGIN)
    if END not in rest:
        raise ValueError(f"{name}: END EMBEDDED marker comes before BEGIN")
    embedded, after = rest.split(END)
    return before, embedded, after


def check(root: Path, write: bool = False) -> list[str]:
    errors = []
    lib = (root / LIB).read_text()
    lib_funcs = set(FUNC_RE.findall(lib))
    for name in CONSUMERS:
        path = root / name
        try:
            before, embedded, after = split_embedded(path.read_text(), name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if embedded != lib:
            if write:
                path.write_text(before + BEGIN + lib + END + after)
                print(f"updated {name}")
            else:
                errors.append(f"{name}: embedded copy differs from {LIB}; "
                              "run this script with --write")
        redefined = lib_funcs & set(FUNC_RE.findall(before + after))
        if redefined:
            errors.append(f"{name}: redefines library function(s) outside the embedded "
                          f"block: {', '.join(sorted(redefined))}")

    for pattern in ("scripts/**/*.sh", "scripts/**/*.ps1", "windows-exporter/**/*.ps1"):
        for path in sorted(root.glob(pattern)):
            for num, line in enumerate(path.read_text().splitlines(), 1):
                if not line.lstrip().startswith("#") and UNSAFE_CODE_RE.search(line):
                    errors.append(f"{path.relative_to(root)}:{num}: uses code from C:\\DebugInfo, "
                                  "which standard users can write to")
    return errors


def main() -> int:
    errors = check(REPO_ROOT, write="--write" in sys.argv[1:])
    for error in errors:
        print(f"ERROR: {error}")
    if not errors:
        print(f"OK: {len(CONSUMERS)} embedded copies match {LIB}; no code is loaded from C:\\DebugInfo")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
