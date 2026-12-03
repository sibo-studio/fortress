"""Criterio de las Etapas 3 y 4: FORTRESS detecta el 100 % de las fallas sembradas y la
plantilla limpia pasa sin errores."""
import datetime as dt
import pathlib
import subprocess

import pytest
import yaml

from testbed.seed import seed
from tools.fortress import project, workflows
from tools.fortress.init import init

ROOT = pathlib.Path(__file__).resolve().parents[1]
TODAY = dt.date(2026, 12, 3)
EXPECTED = yaml.safe_load((ROOT / "testbed/expected.yaml").read_text())["fortress_cli"]


def tracked(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


@pytest.fixture(scope="module")
def testbed(tmp_path_factory):
    dest = tmp_path_factory.mktemp("testbed")
    seed(dest, TODAY)
    return dest


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    dest = tmp_path_factory.mktemp("clean")
    init(dest, project_id="limpio", name="Limpio", owner="Justin", today=TODAY,
         fortress_repo="sibo-studio/fortress", fortress_sha="b" * 40, codeowner="@sibo-studio")
    subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
    subprocess.run(["git", "add", "-A"], cwd=dest, check=True)
    return dest


@pytest.mark.parametrize("code", EXPECTED["check-project"])
def test_project_findings_detected(testbed, code):
    codes = {f.code for f in project.check_all(testbed, TODAY, tracked(testbed)) if f.level == "error"}
    assert code in codes


@pytest.mark.parametrize("code", EXPECTED["check-workflows"])
def test_workflow_findings_detected(testbed, code):
    codes = {f.code for f in workflows.check_dir(testbed / ".github/workflows") if f.level == "error"}
    assert code in codes


def test_threat_model_gate_detected(testbed):
    found = project.check_threat_model_gate(testbed, ["riesgo-nuevo"], ["src/app/page.tsx"])
    assert [f.code for f in found] == EXPECTED["check-threat-model"]


def test_detection_rate_is_100_percent(testbed):
    pc = {f.code for f in project.check_all(testbed, TODAY, tracked(testbed))}
    wc = {f.code for f in workflows.check_dir(testbed / ".github/workflows")}
    expected = set(EXPECTED["check-project"]) | set(EXPECTED["check-workflows"])
    missing = expected - (pc | wc)
    assert not missing, f"Fallas sembradas no detectadas: {missing}"


def test_clean_template_has_no_errors(clean):
    errors = [f for f in project.check_all(clean, TODAY, tracked(clean)) if f.level == "error"]
    assert errors == [], [f.render() for f in errors]
    wf_errors = [f for f in workflows.check_dir(clean / ".github/workflows") if f.level == "error"]
    assert wf_errors == [], [f.render() for f in wf_errors]


def test_clean_template_is_blocked_for_release_until_reviewed(clean):
    found = project.escalate_for_release(project.check_all(clean, TODAY, tracked(clean)))
    codes = {f.code for f in found if f.level == "error"}
    assert {"THREAT_MODEL_DRAFT", "VENDOR_CANDIDATE"} <= codes


def test_no_real_looking_token_in_framework():
    import re
    pattern = re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")
    hits = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts
            and pattern.search(p.read_text(errors="ignore"))]
    assert hits == [], f"Token con formato real en el framework: {hits}"


def test_sibo_example_profile_is_valid(tmp_path):
    import shutil
    dest = tmp_path / "sibo"
    init(dest, project_id="sibo-web", name="SIBÖ", owner="Justin", today=TODAY,
         fortress_repo="sibo-studio/fortress", fortress_sha="d" * 40, codeowner="@sibo-studio")
    shutil.copyfile(ROOT / "examples/sibo/profile.yaml", dest / ".fortress/profile.yaml")
    shutil.copyfile(ROOT / "examples/sibo/threat-model.md", dest / "docs/threat-model.md")
    found = project.check_profile(dest)
    assert [f for f in found if f.level == "error"] == []
    assert {f.code for f in found} == {"THREAT_MODEL_DRAFT"}
