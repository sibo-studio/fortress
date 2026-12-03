"""Pruebas unitarias del CLI de FORTRESS."""
import datetime as dt
import json
import pathlib
import re

import pytest
import yaml

from tools.fortress import evidence, framework, metrics, project, workflows
from tools.fortress.init import init

TODAY = dt.date(2026, 12, 3)


def write(path: pathlib.Path, data) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data) if not isinstance(data, str) else data)
    return path


# ---------------------------------------------------------------- framework

def test_framework_is_valid():
    assert [f.render() for f in framework.validate() if f.level == "error"] == []


def test_every_policy_has_controls_and_coverage_is_honest():
    cov = framework.coverage()
    assert cov["unknown"] == 0
    assert cov["planned"] == len(cov["planned_controls"])
    assert cov["coverage_pct"] < 100  # hay controles planificados: no se reporta 100 %


# ---------------------------------------------------------------- excepciones

def exc(**kw):
    base = {"id": "E1", "finding": {"tool": "osv", "id": "GHSA-1"}, "severity": "low", "reason": "r",
            "risk_accepted": "r", "owner": "Justin", "approvals": [{"by": "J", "role": "security-lead",
                                                                  "date": "2026-11-01"}],
            "expires": "2027-01-15"}
    base.update(kw)
    return base


def codes_for(tmp_path, *items):
    write(tmp_path / ".fortress/exceptions.yaml", {"exceptions": list(items)})
    return {f.code for f in project.check_exceptions(tmp_path, TODAY)}


def test_valid_exception_passes(tmp_path):
    assert codes_for(tmp_path, exc()) == set()


def test_exception_expiring_soon_warns(tmp_path):
    assert codes_for(tmp_path, exc(expires="2026-12-20")) == {"EXCEPTION_EXPIRING"}


def test_exception_over_90_days(tmp_path):
    assert "EXCEPTION_TOO_LONG" in codes_for(tmp_path, exc(expires="2027-03-01"))


def test_two_renewals_ok_three_blocked(tmp_path):
    r = [{"date": "2026-11-25", "by": "J", "reason": "x", "previous_expires": "2026-11-30", "expires": "2027-01-20"}]
    ok = exc(approvals=[{"by": "J", "role": "security-lead", "date": "2026-09-01"}], expires="2027-01-20",
             renewals=[{"date": "2026-09-25", "by": "J", "reason": "x", "previous_expires": "2026-09-30",
                        "expires": "2026-11-30"}] + r)
    ok["approvals"][0]["date"] = "2026-07-15"
    ok["renewals"][0]["previous_expires"] = "2026-09-30"
    assert "EXCEPTION_RENEWALS" not in codes_for(tmp_path, ok)
    bad = dict(ok, renewals=ok["renewals"] + [{"date": "2027-01-10", "by": "J", "reason": "x",
                                               "previous_expires": "2027-01-20", "expires": "2027-03-01"}],
               expires="2027-03-01")
    assert "EXCEPTION_RENEWALS" in codes_for(tmp_path, bad)


def test_renewal_needs_explicit_approval(tmp_path):
    e = exc(renewals=[{"date": "2026-11-20", "previous_expires": "2026-11-30", "expires": "2027-01-15"}])
    assert "EXCEPTION_RENEWAL_FIELD" in codes_for(tmp_path, e)


def test_high_needs_both_roles(tmp_path):
    assert "EXCEPTION_APPROVAL" in codes_for(tmp_path, exc(severity="high"))
    both = exc(severity="high", approvals=[{"by": "J", "role": "security-lead", "date": "2026-11-01"},
                                           {"by": "C", "role": "project-owner", "date": "2026-11-02"}])
    assert "EXCEPTION_APPROVAL" not in codes_for(tmp_path, both)


def test_malformed_exception(tmp_path):
    assert "EXCEPTION_INVALID" in codes_for(tmp_path, {"id": "X"})


def test_exceptions_report(tmp_path):
    write(tmp_path / ".fortress/exceptions.yaml", {"exceptions": [exc(), exc(id="E2", expires="2026-11-01")]})
    text = project.exceptions_report(tmp_path, TODAY)
    assert "E1" in text and "vencida" in text


def test_sync_osv_only_osv_exceptions(tmp_path):
    write(tmp_path / ".fortress/exceptions.yaml",
          {"exceptions": [exc(), exc(id="E2", finding={"tool": "semgrep", "id": "x"})]})
    toml = project.osv_ignores(tmp_path)
    assert 'id = "GHSA-1"' in toml and toml.count("[[IgnoredVulns]]") == 1


# ---------------------------------------------------------------- proveedores y versión

def test_vendor_without_mfa(tmp_path):
    v = {"name": "X", "status": "approved", "data_classes": ["INTERNAL"],
         "review": {"date": "2026-11-01", "by": "J", "certifications": ["ISO27001"], "incidents_reviewed": True,
                    "auth": {"mfa": False}, "data_region": "eu", "dpa": True, "exit_plan": "export"}}
    write(tmp_path / ".fortress/vendors.yaml", {"vendors": [v]})
    assert {f.code for f in project.check_vendors(tmp_path, TODAY)} == {"VENDOR_NO_MFA"}


@pytest.mark.parametrize("version,expected", [
    ("1.0.3", set()),
    ("0.9.1", {"FORTRESS_DEPRECATED"}),
    ("0.8.0", {"FORTRESS_UNSUPPORTED"}),
    ("0.7.0", {"FORTRESS_UNSUPPORTED_GRACE"}),
    ("2.0.0", {"FORTRESS_UNKNOWN_VERSION"}),
])
def test_support_matrix(tmp_path, version, expected):
    support = write(tmp_path / "support.yaml", {"supported": ["1.0.x"], "deprecated": ["0.9.x"],
                                                 "unsupported": [{"versions": "0.8.x", "since": "2026-09-01"},
                                                                 {"versions": "0.7.x", "since": "2026-11-20"}]})
    write(tmp_path / ".fortress/fortress.lock", {"version": version})
    assert {f.code for f in project.check_support(tmp_path, TODAY, support)} == expected


# ---------------------------------------------------------------- workflows

def test_framework_workflows_have_no_errors():
    root = pathlib.Path(__file__).resolve().parents[1]
    errors = [f for f in workflows.check_dir(root / ".github/workflows") if f.level == "error"]
    assert errors == [], [f.render() for f in errors]


def test_docker_image_must_use_digest(tmp_path):
    write(tmp_path / "w.yml", "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
                              "      - uses: docker://alpine:3\n")
    assert {f.code for f in workflows.check_file(tmp_path / "w.yml")} == {"WF_DOCKER_UNPINNED"}


# ---------------------------------------------------------------- evidencias

def test_evidence_blocks_on_failed_or_missing_gate(tmp_path):
    gates = {f"gate-{n:02d}": "pass" for n in range(1, 9)}
    with pytest.raises(ValueError):
        evidence.build(tmp_path / "e", version="v1.0.0", commit="c", project="p", inputs=[],
                       gates={**gates, "gate-03": "fail"})
    with pytest.raises(ValueError):
        evidence.build(tmp_path / "e", version="v1.0.0", commit="c", project="p", inputs=[],
                       gates={k: v for k, v in gates.items() if k != "gate-01"})


def test_evidence_detects_tampering(tmp_path):
    sbom = tmp_path / "sbom.json"
    sbom.write_text('{"components": []}')
    gates = {f"gate-{n:02d}": "pass" for n in range(1, 9)}
    out = tmp_path / "evidence"
    m = evidence.build(out, version="v1.0.0", commit="abc", project="p", inputs=[sbom], gates=gates)
    assert m["files"][0]["name"] == "sbom.json"
    assert evidence.verify(out) == []
    (out / "sbom.json").write_text('{"components": ["malicioso"]}')
    assert evidence.verify(out) == ["sbom.json fue modificado"]


# ---------------------------------------------------------------- métricas

def test_metrics_sla_and_means():
    now = dt.datetime(2026, 12, 3, 12, tzinfo=dt.timezone.utc)
    findings = [
        {"id": "a", "severity": "critical", "published_at": "2026-12-01T00:00:00Z",
         "detected_at": "2026-12-01T06:00:00Z", "fixed_at": "2026-12-02T06:00:00Z"},
        {"id": "b", "severity": "high", "detected_at": "2026-11-20T00:00:00Z"},
        {"id": "c", "severity": "low", "detected_at": "2026-12-02T00:00:00Z"},
    ]
    releases = [{"version": "v1.0.0", "gates": {"gate-03": "fail", "gate-01": "pass"}}]
    m = metrics.compute(findings, releases, {"coverage_pct": 90.9}, {"expired": 0}, now,
                        restores=[{"met_rto": True}, {"met_rto": False}])
    assert m["mttd_hours"] == 6.0
    assert m["mttr_hours"]["critical"] == 24.0 and m["mttr_within_sla"]["critical"] is True
    assert m["overdue_vulnerabilities"]["high"] == 1 and m["open_vulnerabilities"]["low"] == 1
    assert m["gate_blocks"] == {"gate-03": 1}
    assert m["restore_success_pct"] == 50.0
    assert "Cobertura de controles" in metrics.to_markdown(m)


# ---------------------------------------------------------------- init

def test_init_refuses_non_empty_and_bad_inputs(tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "x/archivo").write_text("1")
    with pytest.raises(FileExistsError):
        init(tmp_path / "x", project_id="a", name="a", owner="a", today=TODAY)
    with pytest.raises(ValueError):
        init(tmp_path / "y", project_id="a", name="a", owner="a", today=TODAY, fortress_sha="main")
    with pytest.raises(ValueError):
        init(tmp_path / "z", project_id="a", name="a", owner="a", today=TODAY, codeowner="justin")


def test_init_renders_placeholders(tmp_path):
    dest = tmp_path / "p"
    init(dest, project_id="sibo-web", name="SIBÖ", owner="Justin", today=TODAY,
         fortress_repo="sibo-studio/fortress", fortress_sha="c" * 40, codeowner="@sibo-studio")
    marker = re.compile(r"\{\{[A-Z_]+\}\}")
    leftovers = [p for p in dest.rglob("*") if p.is_file() and marker.search(p.read_text(errors="ignore"))]
    assert leftovers == []
    assert "sibo-studio/fortress/.github/workflows/fortress-pr.yml@" + "c" * 40 in \
        (dest / ".github/workflows/fortress.yml").read_text()
    assert yaml.safe_load((dest / ".fortress/profile.yaml").read_text())["project"]["id"] == "sibo-web"
    assert json.loads((dest / ".claude/settings.json").read_text())["hooks"]["PreToolUse"]
    assert len(list((dest / ".claude/agents").glob("*.md"))) == 5
    assert len(list((dest / ".fortress/semgrep").glob("*.yml"))) == 9
