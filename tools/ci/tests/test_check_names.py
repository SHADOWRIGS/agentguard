import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("check_names", ROOT / "tools/ci/check_names.py")
check_names = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_names)


def test_active_tree_has_no_forbidden_names():
    assert check_names.scan(ROOT) == []


def test_pattern_catches_each_forbidden_form(tmp_path):
    # mutation guard: the check must see every form the rules list
    forms = ["Agent" + "Guard", "Agent " + "Guard", "agent" + "guard", "Marsh" + "alix",
             "marsh" + "alix", "NEX" + "ORA Guard", "nex" + "ora_guard", "NEX" + "ORA_KEY",
             "CYber" + "Eagle", "neural" + "-guard"]
    for f in forms:
        assert check_names.FORBIDDEN.search(f), f
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.py").write_text("x = '" + "marsh" + "alix'\n")
    (tmp_path / "docs" / "archive").mkdir(parents=True)
    (tmp_path / "docs" / "archive" / "old.md").write_text("Marsh" + "alix\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    hits = check_names.scan(tmp_path)
    assert hits == ["a.py:1: x = '" + "marsh" + "alix'"]
