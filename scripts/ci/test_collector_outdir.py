"""collect-windows-guest-info.ps1 must create -OutDir before it first writes there.

Found live: the automated run pre-creates the folder, so the bug only showed when
an administrator followed the printed manual steps, and about half the files were
silently lost (DirectoryNotFoundException on each write before line ~636).
"""
import re
import sys
from pathlib import Path

COLLECTOR = Path(__file__).resolve().parents[2] / "scripts" / "collect-windows-guest-info.ps1"
CREATE = re.compile(r"New-Item\s+-ItemType\s+Directory\s+-Path\s+\$OutDir\b")
USE = re.compile(r"Join-Path\s+\$OutDir\b|Push-Location\s+\$OutDir\b")


def first_line(pattern, lines):
    for num, line in enumerate(lines, 1):
        code = line.split("#", 1)[0]
        if pattern.search(code):
            return num
    return None


def test_outdir_created_before_first_write(path=COLLECTOR):
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    created, used = first_line(CREATE, lines), first_line(USE, lines)
    assert used is not None, "no use of $OutDir found; update this test"
    assert created is not None and created < used, (
        f"$OutDir is first used on line {used} but created on line {created}")


if __name__ == "__main__":
    test_outdir_created_before_first_write(Path(sys.argv[1]) if len(sys.argv) > 1 else COLLECTOR)
    print("OK")
