"""Validación del propio framework: políticas, catálogo, reglas Semgrep y documentos generados."""
from __future__ import annotations

import pathlib
import re
import unicodedata

from .common import FRAMEWORK_ROOT, Finding, load_yaml
from . import registry

VERIFICATIONS = {"automated", "evidence"}
APPLIES = {"always", "auth", "api", "database", "storage", "payments", "admin"}
MAPPING_PATTERNS = {
    "asvs_5_0": re.compile(r"^V(1[0-7]|[1-9])$"),
    "owasp_top10_2025": re.compile(r"^A(0[1-9]|10)$"),
    "nist_ssdf": re.compile(r"^(PO|PS|PW|RV)\.[1-9]$"),
    "cis_v8": re.compile(r"^(1[0-8]|[1-9])$"),
    "nist_800_53": re.compile(r"^[A-Z]{2}-\d{1,2}$"),
}
RULE_ID = re.compile(r"^\s*-\s*id:\s*([a-z0-9-]+)\s*$", re.M)


def _paths(root: pathlib.Path) -> dict[str, pathlib.Path]:
    return {
        "policies": root / "core/policies/policies.yaml",
        "catalog": root / "core/controls/catalog.yaml",
        "rules": root / "security/semgrep/rules",
        "policy_md": root / "core/policies",
    }


def semgrep_rules(root: pathlib.Path) -> dict[str, pathlib.Path]:
    found: dict[str, pathlib.Path] = {}
    for f in sorted(_paths(root)["rules"].glob("*.yml")):
        for rid in RULE_ID.findall(f.read_text(encoding="utf-8")):
            found[rid] = f
    return found


def slug(text: str) -> str:
    norm = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", norm.lower()).strip("-")


def render_policy(policy: dict, controls: list[dict]) -> str:
    lines = [
        f"# {policy['id']} — {policy['title']}",
        "",
        "> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.",
        "",
        f"**Propósito.** {policy['purpose']}",
        "",
        f"**Aplica cuando.** {policy['applies_when']}",
        "",
        "## Reglas",
        "",
    ]
    lines += [f"{i}. {rule}" for i, rule in enumerate(policy["rules"], 1)]
    lines += ["", "## Controles que la hacen cumplir", ""]
    if controls:
        lines += ["| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |", "| --- | --- | --- | --- | --- |"]
        for c in controls:
            gate = str(c["gate"]) if c.get("gate") else "—"
            asvs = ", ".join(c["mappings"].get("asvs_5_0", [])) or "—"
            lines.append(f"| {c['id']} | {c['title']} | `{c['check']}` | {gate} | {asvs} |")
    lines += [
        "",
        "## Excepciones",
        "",
        "Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, "
        "vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.",
        "",
    ]
    return "\n".join(lines)


def expected_policy_docs(root: pathlib.Path) -> dict[pathlib.Path, str]:
    p = _paths(root)
    policies = load_yaml(p["policies"])["policies"]
    controls = load_yaml(p["catalog"])["controls"]
    docs = {}
    for pol in policies:
        mine = [c for c in controls if c["policy"] == pol["id"]]
        name = f"{pol['id']}-{slug(pol['title'])}.md"
        docs[p["policy_md"] / name] = render_policy(pol, mine)
    return docs


def render_policies(root: pathlib.Path = FRAMEWORK_ROOT) -> list[pathlib.Path]:
    written = []
    for path, text in expected_policy_docs(root).items():
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written


def validate(root: pathlib.Path = FRAMEWORK_ROOT) -> list[Finding]:
    p = _paths(root)
    out: list[Finding] = []
    policies = load_yaml(p["policies"])["policies"]
    catalog = load_yaml(p["catalog"])
    controls = catalog["controls"]

    pol_ids = [x["id"] for x in policies]
    if len(set(pol_ids)) != len(pol_ids):
        out.append(Finding("error", "POLICY_DUPLICATE", "Hay IDs de política repetidos", str(p["policies"])))
    for pol in policies:
        for key in ("id", "title", "purpose", "rules", "applies_when"):
            if not pol.get(key):
                out.append(Finding("error", "POLICY_FIELD", f"{pol.get('id')} sin campo '{key}'", str(p["policies"])))

    rules = semgrep_rules(root)
    seen: set[str] = set()
    for c in controls:
        cid = c.get("id", "?")
        if cid in seen:
            out.append(Finding("error", "CONTROL_DUPLICATE", f"{cid} repetido", str(p["catalog"])))
        seen.add(cid)
        if c.get("policy") not in pol_ids:
            out.append(Finding("error", "CONTROL_POLICY", f"{cid} apunta a política inexistente {c.get('policy')}"))
        if c.get("verification") not in VERIFICATIONS:
            out.append(Finding("error", "CONTROL_VERIFICATION", f"{cid}: verification inválida"))
        if c.get("applies_to") not in APPLIES:
            out.append(Finding("error", "CONTROL_APPLIES", f"{cid}: applies_to inválido"))
        gate = c.get("gate")
        if gate is not None and not (isinstance(gate, int) and 1 <= gate <= 10):
            out.append(Finding("error", "CONTROL_GATE", f"{cid}: gate debe ser 1-10 o null"))
        for key, values in (c.get("mappings") or {}).items():
            pattern = MAPPING_PATTERNS.get(key)
            if pattern is None:
                out.append(Finding("error", "MAPPING_KEY", f"{cid}: marco desconocido '{key}'"))
                continue
            for v in values:
                if not pattern.match(str(v)):
                    out.append(Finding("error", "MAPPING_VALUE", f"{cid}: '{v}' no es un ID válido de {key}"))
        missing = [k for k in ("asvs_5_0", "owasp_top10_2025", "nist_ssdf") if k not in (c.get("mappings") or {})]
        if missing:
            out.append(Finding("error", "MAPPING_MISSING", f"{cid}: falta mapeo {missing}"))
        status = registry.status_of(c.get("check", ""), set(rules))
        if status is None:
            out.append(Finding("error", "CHECK_UNKNOWN", f"{cid}: check '{c.get('check')}' no existe en el registro"))
        if c.get("verification") == "evidence" and status not in (registry.EVIDENCE, None):
            out.append(Finding("warning", "CHECK_KIND", f"{cid}: verificación por evidencia con check automático"))

    for pid in pol_ids:
        if not any(c.get("policy") == pid for c in controls):
            out.append(Finding("error", "POLICY_UNCONTROLLED", f"{pid} no tiene ningún control en el catálogo"))

    # Cada archivo de reglas es YAML válido con los campos que Semgrep exige.
    for f in sorted(p["rules"].glob("*.yml")):
        try:
            doc = load_yaml(f) or {}
        except Exception as err:  # noqa: BLE001 - se reporta cualquier error de parseo
            out.append(Finding("error", "SEMGREP_YAML", f"YAML inválido: {err}".splitlines()[0], str(f)))
            continue
        for r in doc.get("rules", []):
            missing = [k for k in ("id", "languages", "severity", "message") if not r.get(k)]
            has_pattern = any(k in r for k in ("pattern", "patterns", "pattern-either", "pattern-regex"))
            if missing or not has_pattern:
                out.append(Finding("error", "SEMGREP_RULE_FIELDS",
                                   f"Regla {r.get('id')} incompleta: {missing or 'sin patrón'}", str(f)))

    # Cada regla Semgrep tiene un archivo de prueba con casos positivos y negativos.
    for rid, f in rules.items():
        tests = [t for t in f.parent.glob(f"{f.stem}.*") if t.suffix not in (".yml", ".yaml")]
        if not tests:
            out.append(Finding("error", "SEMGREP_NO_TEST", f"Regla {rid} sin archivo de prueba", str(f)))
            continue
        body = "\n".join(t.read_text(encoding="utf-8") for t in tests)
        if f"ruleid: {rid}" not in body:
            out.append(Finding("error", "SEMGREP_NO_POSITIVE", f"Regla {rid} sin caso 'ruleid'", str(f)))
        if f"ok: {rid}" not in body:
            out.append(Finding("error", "SEMGREP_NO_NEGATIVE", f"Regla {rid} sin caso 'ok'", str(f)))

    # Un check de prueba marcado "ready" debe existir de verdad en la plantilla.
    tests_root = root / "templates/nextjs-app/tests"
    for check, st in registry.STATUS.items():
        if check.startswith("test:") and st == registry.READY:
            rel = check.split(":", 1)[1]
            if not list(tests_root.glob(f"{rel}.test.ts")) + list(tests_root.glob(f"{rel}.spec.ts")):
                out.append(Finding("error", "CHECK_TEST_MISSING", f"{check} marcado ready pero no existe la prueba"))

    # Los .md de políticas coinciden con lo generado.
    for path, text in expected_policy_docs(root).items():
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            out.append(Finding("error", "POLICY_DOC_STALE",
                               "Documento de política desactualizado; ejecuta render-policies", str(path)))
    return out


def coverage(root: pathlib.Path = FRAMEWORK_ROOT) -> dict:
    catalog = load_yaml(_paths(root)["catalog"])["controls"]
    rules = set(semgrep_rules(root))
    counts = {registry.READY: 0, registry.PLANNED: 0, registry.EVIDENCE: 0, "unknown": 0}
    planned = []
    for c in catalog:
        st = registry.status_of(c["check"], rules) or "unknown"
        counts[st] += 1
        if st == registry.PLANNED:
            planned.append(c["id"])
    total = len(catalog)
    covered = counts[registry.READY] + counts[registry.EVIDENCE]
    return {
        "total_controls": total,
        "automated_ready": counts[registry.READY],
        "evidence_based": counts[registry.EVIDENCE],
        "planned": counts[registry.PLANNED],
        "unknown": counts["unknown"],
        "coverage_pct": round(100 * covered / total, 1) if total else 0.0,
        "planned_controls": planned,
    }
