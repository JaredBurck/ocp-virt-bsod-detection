"""Tests for validate-embedded-libs.py: each kind of drift must be caught."""
import importlib.util
import shutil
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("embedded_libs", HERE / "validate-embedded-libs.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
CONSUMER = MOD.CONSUMERS[0]


@pytest.fixture
def tree(tmp_path):
    for name in (MOD.LIB, *MOD.CONSUMERS):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(MOD.REPO_ROOT / name, tmp_path / name)
    return tmp_path


def _edit(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def test_repo_is_clean():
    assert MOD.check(MOD.REPO_ROOT) == []


def test_edited_copy_is_caught_and_write_repairs_it(tree):
    _edit(tree / CONSUMER, "qga_sddl_admin_only() {", "qga_sddl_admin_only() {\n  return 0")
    assert "differs" in MOD.check(tree)[0]
    assert MOD.check(tree, write=True) == []
    assert MOD.check(tree) == []


def test_edited_library_is_caught_in_every_copy(tree):
    with open(tree / MOD.LIB, "a") as lib:
        lib.write("# changed\n")
    assert len(MOD.check(tree)) == len(MOD.CONSUMERS)


def test_missing_marker_is_caught(tree):
    _edit(tree / CONSUMER, MOD.END, "")
    assert "marker" in MOD.check(tree)[0]


def test_function_redefined_outside_the_block_is_caught(tree):
    with open(tree / CONSUMER, "a") as script:
        script.write("qga_stage_files() {\n  return 0\n}\n")
    assert "redefines" in MOD.check(tree)[0]


def test_loading_code_from_debuginfo_is_caught(tree):
    script = tree / "windows-exporter" / "x.ps1"
    script.parent.mkdir()
    script.write_text(r". 'C:\DebugInfo\lib\Get-StreamDriverVerdict.ps1'" + "\n")
    assert "DebugInfo" in MOD.check(tree)[0]
