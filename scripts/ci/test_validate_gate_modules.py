"""validate-gate-modules.py must notice each way in which a gate can stop running."""
import importlib.util
import shutil
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("validate_gate_modules", REPO_ROOT / "scripts/ci/validate-gate-modules.py")
vgm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vgm)

MAIN = "scripts/cnv-win-bsod-audit.sh"
GATE_12 = "scripts/lib/gates/gate-12.sh"


@pytest.fixture
def repo(tmp_path):
    shutil.copytree(REPO_ROOT / "scripts/lib/gates", tmp_path / "scripts/lib/gates")
    shutil.copy(REPO_ROOT / MAIN, tmp_path / MAIN)
    return tmp_path


def test_the_repository_is_clean(repo):
    assert vgm.find_errors(repo) == []


@pytest.mark.parametrize("file,old,new,expected", [
    (MAIN, "  gate_12_evaluate_cluster\n", "", "called 0 times"),
    (MAIN, "  gate_12_evaluate_cluster\n", "  # gate_12_evaluate_cluster\n", "called 0 times"),
    (MAIN, "  gate_12_evaluate_cluster\n", "  gate_12_evaluate_cluster\n" * 2, "called 2 times"),
    (MAIN, "  gate_20_evaluate_cluster\n", "", "gate_20_evaluate_cluster(): called 0 times"),
    (MAIN, "  gate_12_evaluate_cluster\n", '  set_gate 12 "" "0x101"\n  gate_12_evaluate_cluster\n', "is written here"),
    (MAIN, "  gate_12_evaluate_cluster\n", '  info "-- Gate 12: x"\n  gate_12_evaluate_cluster\n', "is written here"),
    (MAIN, "/lib/gates/gate-*.sh; do", "/lib/gates/gate-0*.sh; do", "does not load"),
    (MAIN, "\n  [12]=", "\n  #[12]=", "gate 12 is not in GATE_STOP_CODES"),
    (GATE_12, "gate_12_evaluate_cluster()", "gate_12_evaluate_all()", "gate_12_evaluate_cluster(): defined 0 times"),
    (GATE_12, "gate_12_evaluate_cluster()", "gate_13_evaluate_cluster()", "expected only gate 12"),
])
def test_each_way_to_drift_is_found(repo, file, old, new, expected):
    path = repo / file
    text = path.read_text()
    assert text.count(old) == 1
    path.write_text(text.replace(old, new))
    assert expected in "\n".join(vgm.find_errors(repo))


def test_a_gate_without_a_file_is_found(repo):
    (repo / GATE_12).unlink()
    assert "gate 12 has no file" in "\n".join(vgm.find_errors(repo))


def test_a_file_that_the_audit_does_not_load_is_found(repo):
    (repo / GATE_12).rename(repo / "scripts/lib/gates/tsc.sh")
    assert "the audit does not load it" in "\n".join(vgm.find_errors(repo))
