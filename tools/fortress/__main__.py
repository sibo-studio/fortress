"""CLI de FORTRESS.

Uso:  python3 -m tools.fortress <comando> [opciones]

Comandos del framework:
  validate-framework        Valida políticas, catálogo, reglas Semgrep y documentos generados.
  render-policies           Regenera core/policies/POL-*.md desde policies.yaml.
  coverage                  Cobertura de controles (JSON).

Comandos sobre un proyecto (--project, por defecto el directorio actual):
  check-project             Perfil, SECURITY.md, .env.example, CODEOWNERS, pnpm, Vercel,
                            excepciones, proveedores y versión soportada.
  check-env | check-exceptions | check-vendors | check-support
  check-threat-model --labels a,b --changed-file f ...
  check-workflows [--dir .github/workflows]
  sync-osv [--check]        Genera osv-scanner.toml desde las excepciones.
  exceptions-report         Reporte mensual en Markdown.
  evidence --out D --version V --commit C --gate gate-01=pass ... [--input F ...]
  verify-evidence D
  metrics --findings F --releases F [--restores F]
  init DEST --id ID --name NOMBRE --owner DUEÑO --fortress-repo O/R --fortress-sha SHA --codeowner @usuario
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import subprocess
import sys

from . import evidence, framework, metrics, project, workflows
from .common import FRAMEWORK_ROOT, Finding, load_yaml, report, today
from .init import init


def _tracked(root: pathlib.Path) -> list[str] | None:
    try:
        res = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True, check=True)
        return res.stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fortress", description="Comprobaciones deterministas de FORTRESS")
    ap.add_argument("command")
    ap.add_argument("rest", nargs="*")
    ap.add_argument("--project", default=".")
    ap.add_argument("--today")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--dir")
    ap.add_argument("--labels", default="")
    ap.add_argument("--changed-file", action="append", default=[])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--release", action="store_true", help="Escala advertencias que bloquean una publicación")
    ap.add_argument("--out")
    ap.add_argument("--version")
    ap.add_argument("--commit")
    ap.add_argument("--gate", action="append", default=[])
    ap.add_argument("--input", action="append", default=[])
    ap.add_argument("--findings")
    ap.add_argument("--releases")
    ap.add_argument("--restores")
    ap.add_argument("--id")
    ap.add_argument("--name")
    ap.add_argument("--owner")
    ap.add_argument("--support-file")
    ap.add_argument("--fortress-repo", default="CAMBIAR/fortress")
    ap.add_argument("--fortress-sha", default="0" * 40)
    ap.add_argument("--codeowner", default="@CAMBIAR")
    a = ap.parse_args(argv)
    root = pathlib.Path(a.project).resolve()
    day = today(a.today)
    cmd = a.command

    if cmd == "validate-framework":
        return report(framework.validate(), as_json=a.json)
    if cmd == "render-policies":
        for p in framework.render_policies():
            print(p.relative_to(FRAMEWORK_ROOT))
        return 0
    if cmd == "coverage":
        print(json.dumps(framework.coverage(), indent=2, ensure_ascii=False))
        return 0
    if cmd == "check-project":
        found = project.check_all(root, day, _tracked(root))
        if a.release:
            found = project.escalate_for_release(found)
        return report(found, as_json=a.json)
    if cmd == "check-env":
        return report(project.check_env_example(root) + project.check_tracked_env(root, _tracked(root)),
                      as_json=a.json)
    if cmd == "check-exceptions":
        return report(project.check_exceptions(root, day), as_json=a.json)
    if cmd == "check-vendors":
        return report(project.check_vendors(root, day), as_json=a.json)
    if cmd == "check-support":
        sf = pathlib.Path(a.support_file) if a.support_file else None
        return report(project.check_support(root, day, sf), as_json=a.json)
    if cmd == "check-threat-model":
        labels = [x.strip() for x in a.labels.split(",") if x.strip()]
        return report(project.check_threat_model_gate(root, labels, a.changed_file), as_json=a.json)
    if cmd == "check-workflows":
        return report(workflows.check_dir(pathlib.Path(a.dir) if a.dir else root / ".github/workflows"),
                      as_json=a.json)
    if cmd == "sync-osv":
        text = project.osv_ignores(root)
        target = root / "osv-scanner.toml"
        if a.check:
            current = target.read_text(encoding="utf-8") if target.exists() else ""
            if current != text:
                return report([Finding("error", "OSV_OUT_OF_SYNC",
                                       "osv-scanner.toml no coincide con exceptions.yaml; ejecuta sync-osv",
                                       str(target))])
            return report([])
        target.write_text(text, encoding="utf-8")
        print(target)
        return 0
    if cmd == "exceptions-report":
        sys.stdout.write(project.exceptions_report(root, day))
        return 0
    if cmd == "evidence":
        gates = dict(g.split("=", 1) for g in a.gate)
        try:
            m = evidence.build(pathlib.Path(a.out), version=a.version, commit=a.commit,
                               project=a.name or root.name, inputs=[pathlib.Path(i) for i in a.input],
                               gates=gates)
        except ValueError as err:
            return report([Finding("error", "EVIDENCE_BLOCKED", str(err))])
        print(json.dumps(m, indent=2, ensure_ascii=False))
        return 0
    if cmd == "verify-evidence":
        problems = evidence.verify(pathlib.Path(a.rest[0]))
        return report([Finding("error", "EVIDENCE_TAMPERED", p) for p in problems])
    if cmd == "metrics":
        findings = json.loads(pathlib.Path(a.findings).read_text()) if a.findings else []
        releases = json.loads(pathlib.Path(a.releases).read_text()) if a.releases else []
        restores = json.loads(pathlib.Path(a.restores).read_text()) if a.restores else []
        exc = project._load_list(root / ".fortress/exceptions.yaml", "exceptions")
        expired = 0
        for e in exc:
            try:
                expired += project.parse_date(e["expires"], "expires") < day
            except (KeyError, ValueError):
                pass
        m = metrics.compute(findings, releases, framework.coverage(),
                            {"active": len(exc) - expired, "expired": expired,
                             "renewed": sum(1 for e in exc if e.get("renewals"))},
                            dt.datetime.combine(day, dt.time(12), dt.timezone.utc), restores)
        print(json.dumps(m, indent=2, ensure_ascii=False) if a.json else metrics.to_markdown(m))
        return 0
    if cmd == "init":
        if not a.rest:
            ap.error("init necesita un destino")
        init(pathlib.Path(a.rest[0]), project_id=a.id, name=a.name, owner=a.owner, today=day,
             fortress_repo=a.fortress_repo, fortress_sha=a.fortress_sha, codeowner=a.codeowner)
        print(f"Proyecto creado en {a.rest[0]}")
        return 0
    ap.error(f"comando desconocido: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
