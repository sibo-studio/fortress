"""Comprobaciones deterministas sobre un proyecto que usa FORTRESS.

Todas reciben la raíz del proyecto y devuelven una lista de Finding. Ninguna se conecta a
internet ni lee secretos: solo leen archivos del repositorio.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re

from .common import FRAMEWORK_ROOT, Finding, load_yaml, parse_date

DATA_CLASSES = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")
FEATURES = {"auth", "api", "database", "storage", "payments", "admin"}
SEVERITIES = ("critical", "high", "medium", "low")
MAX_EXCEPTION_DAYS = 90
MAX_RENEWALS = 2
VENDOR_REVIEW_DAYS = 365
PROTECTED_PATHS = (
    "/.github/",
    "/.fortress/",
    "/.claude/",
    "/CLAUDE.md",
    "/lefthook.yml",
    "/docs/threat-model",
    "/src/lib/security/",
    "/vercel.json",
)
THREAT_MODEL_LABEL = "riesgo-nuevo"


def _f(root: pathlib.Path, rel: str) -> pathlib.Path:
    return root / rel


# ---------------------------------------------------------------- perfil


def check_profile(root: pathlib.Path) -> list[Finding]:
    path = _f(root, ".fortress/profile.yaml")
    if not path.exists():
        return [Finding("error", "PROFILE_MISSING", "Falta .fortress/profile.yaml", str(path))]
    prof = load_yaml(path) or {}
    out: list[Finding] = []
    project = prof.get("project") or {}
    for key in ("id", "name", "owner"):
        if not project.get(key):
            out.append(Finding("error", "PROFILE_FIELD", f"project.{key} es obligatorio", str(path)))
    feats = set(prof.get("features") or [])
    unknown = feats - FEATURES
    if unknown:
        out.append(Finding("error", "PROFILE_FEATURE", f"features desconocidas: {sorted(unknown)}", str(path)))
    data = prof.get("data")
    if not data:
        out.append(Finding("error", "DATA_UNDECLARED",
                           "Declara al menos un tipo de dato con su clasificación (POL-15)", str(path)))
        data = []
    for item in data:
        cls = (item or {}).get("class")
        if cls not in DATA_CLASSES:
            out.append(Finding("error", "DATA_UNCLASSIFIED",
                               f"Dato '{(item or {}).get('name')}' sin clasificación válida (POL-15)", str(path)))
    classes = {(i or {}).get("class") for i in data}
    if "RESTRICTED" in classes and prof.get("external_review") != "required":
        out.append(Finding("error", "RESTRICTED_REVIEW",
                           "Datos RESTRICTED exigen external_review: required (POL-15)", str(path)))
    if "CONFIDENTIAL" in classes or "RESTRICTED" in classes:
        for item in data:
            if item.get("class") in ("CONFIDENTIAL", "RESTRICTED") and not item.get("retention"):
                out.append(Finding("warning", "DATA_RETENTION",
                                   f"Dato '{item.get('name')}' sin retención definida", str(path)))
    if feats & {"database", "storage"}:
        for key in ("rpo_hours", "rto_hours"):
            if not isinstance(prof.get(key), (int, float)):
                out.append(Finding("error", "PROFILE_RECOVERY", f"{key} es obligatorio con datos guardados (POL-10)",
                                   str(path)))
    asvs = prof.get("asvs") or {}
    if asvs.get("level") not in (1, 2, 3):
        out.append(Finding("error", "PROFILE_ASVS", "asvs.level debe ser 1, 2 o 3", str(path)))
    tm = prof.get("threat_model", "docs/threat-model.md")
    tm_path = _f(root, tm)
    if not tm_path.exists():
        out.append(Finding("error", "THREAT_MODEL_MISSING", f"Falta el modelo de amenazas {tm}", str(tm_path)))
    elif "PENDIENTE-APROBACION" in tm_path.read_text(encoding="utf-8"):
        out.append(Finding("warning", "THREAT_MODEL_DRAFT", "El modelo de amenazas no está aprobado", str(tm_path)))
    return out


def check_security_md(root: pathlib.Path) -> list[Finding]:
    path = _f(root, "SECURITY.md")
    if not path.exists():
        return [Finding("error", "SECURITY_MD", "Falta SECURITY.md (POL-14)", str(path))]
    text = path.read_text(encoding="utf-8")
    if not re.search(r"[\w.+-]+@[\w-]+\.[\w.]+|https?://", text):
        return [Finding("error", "SECURITY_MD_CONTACT", "SECURITY.md no tiene canal de contacto", str(path))]
    return []


def check_env_example(root: pathlib.Path) -> list[Finding]:
    out = []
    for path in sorted(root.glob(".env*")):
        if path.name == ".env.example":
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "=" not in s:
                    out.append(Finding("error", "ENV_EXAMPLE_FORMAT", f"Línea {n} sin formato CLAVE=", str(path)))
                    continue
                key, value = s.split("=", 1)
                if value.strip():
                    out.append(Finding("error", "ENV_EXAMPLE_VALUE",
                                       f"Línea {n}: {key} tiene un valor; .env.example solo lleva nombres (POL-05)",
                                       str(path)))
    return out


def check_tracked_env(root: pathlib.Path, tracked: list[str] | None) -> list[Finding]:
    """Archivos .env reales versionados (no .env.example)."""
    out = []
    for rel in tracked or []:
        name = pathlib.PurePosixPath(rel).name
        if name.startswith(".env") and name != ".env.example":
            out.append(Finding("error", "ENV_TRACKED", f"{rel} está versionado; los .env nunca van al repositorio"))
    return out


def check_codeowners(root: pathlib.Path) -> list[Finding]:
    path = _f(root, ".github/CODEOWNERS")
    if not path.exists():
        return [Finding("error", "CODEOWNERS_MISSING", "Falta .github/CODEOWNERS (POL-12)", str(path))]
    patterns = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            parts = s.split()
            if len(parts) >= 2:
                patterns.add(parts[0])
    out = []
    for p in PROTECTED_PATHS:
        variants = {p, p.rstrip("/"), p + "*", p.rstrip("/") + "/**", p + "**"}
        if not variants & patterns:
            out.append(Finding("error", "CODEOWNERS_PATH", f"Ruta protegida sin dueño: {p}", str(path)))
    return out


def check_package_manager(root: pathlib.Path) -> list[Finding]:
    out = []
    pkg_path = _f(root, "package.json")
    if not pkg_path.exists():
        return [Finding("error", "PACKAGE_JSON", "Falta package.json", str(pkg_path))]
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    pm = pkg.get("packageManager", "")
    if not pm.startswith("pnpm@"):
        out.append(Finding("error", "PM_NOT_PNPM", "packageManager debe ser pnpm@<versión exacta> (POL-06)",
                           str(pkg_path)))
    for lock in ("package-lock.json", "yarn.lock", "bun.lockb"):
        if _f(root, lock).exists():
            out.append(Finding("error", "PM_FOREIGN_LOCK", f"{lock} no debe existir; solo pnpm-lock.yaml"))
    for section in ("dependencies", "devDependencies"):
        for name, ver in (pkg.get(section) or {}).items():
            if not re.match(r"^\d+\.\d+\.\d+([-+][\w.]+)?$", str(ver)):
                out.append(Finding("error", "PM_RANGE",
                                   f"{name}@{ver}: usa versión exacta, sin ^ ni ~ (POL-06)", str(pkg_path)))
    ws_path = _f(root, "pnpm-workspace.yaml")
    ws = load_yaml(ws_path) if ws_path.exists() else {}
    ws = ws or {}
    age = ws.get("minimumReleaseAge")
    if not isinstance(age, int) or age < 1440:
        out.append(Finding("error", "PM_RELEASE_AGE", "minimumReleaseAge debe ser >= 1440 en pnpm-workspace.yaml",
                           str(ws_path)))
    if "allowBuilds" not in ws and "onlyBuiltDependencies" not in ws:
        out.append(Finding("error", "PM_BUILD_SCRIPTS",
                           "Declara allowBuilds (lista permitida de scripts de instalación)", str(ws_path)))
    if ws.get("strictDepBuilds") is False:
        out.append(Finding("error", "PM_STRICT_BUILDS", "strictDepBuilds no puede ser false", str(ws_path)))
    if ws.get("blockExoticSubdeps") is False:
        out.append(Finding("error", "PM_EXOTIC", "blockExoticSubdeps no puede ser false", str(ws_path)))
    if ws.get("trustPolicy") != "no-downgrade":
        out.append(Finding("warning", "PM_TRUST", "Recomendado trustPolicy: no-downgrade", str(ws_path)))
    return out


def check_vercel_config(root: pathlib.Path, hosting: str | None) -> list[Finding]:
    if hosting != "vercel":
        return []
    path = _f(root, "vercel.json")
    if not path.exists():
        return [Finding("error", "VERCEL_JSON", "Hosting Vercel sin vercel.json (POL-11)", str(path))]
    cfg = json.loads(path.read_text(encoding="utf-8"))
    enabled = ((cfg.get("git") or {}).get("deploymentEnabled") or {})
    if enabled.get("main") is not False:
        return [Finding("error", "VERCEL_AUTODEPLOY",
                        "git.deploymentEnabled.main debe ser false: producción solo desde CI (POL-11)", str(path))]
    return []


def check_threat_model_gate(root: pathlib.Path, labels: list[str], changed: list[str]) -> list[Finding]:
    prof_path = _f(root, ".fortress/profile.yaml")
    tm = "docs/threat-model.md"
    if prof_path.exists():
        tm = (load_yaml(prof_path) or {}).get("threat_model", tm)
    if THREAT_MODEL_LABEL not in labels:
        return []
    tm_dir = str(pathlib.PurePosixPath(tm).parent / "threat-model") + "/"
    if any(c == tm or c.startswith(tm_dir) for c in changed):
        return []
    return [Finding("error", "THREAT_MODEL_NOT_UPDATED",
                    f"El PR tiene la etiqueta '{THREAT_MODEL_LABEL}' pero no modifica {tm}")]


# ---------------------------------------------------------------- excepciones


def _load_list(path: pathlib.Path, key: str) -> list:
    if not path.exists():
        return []
    return (load_yaml(path) or {}).get(key) or []


def check_exceptions(root: pathlib.Path, today: dt.date) -> list[Finding]:
    path = _f(root, ".fortress/exceptions.yaml")
    out: list[Finding] = []
    for exc in _load_list(path, "exceptions"):
        eid = exc.get("id", "?")
        try:
            for key in ("id", "finding", "severity", "reason", "risk_accepted", "owner", "approvals", "expires"):
                if not exc.get(key):
                    raise ValueError(f"campo '{key}' obligatorio")
            if exc["severity"] not in SEVERITIES:
                raise ValueError(f"severity debe ser una de {SEVERITIES}")
            finding = exc["finding"]
            if not finding.get("tool") or not finding.get("id"):
                raise ValueError("finding necesita tool e id")
            approvals = exc["approvals"]
            first = min(parse_date(a["date"], "approvals.date") for a in approvals)
            renewals = exc.get("renewals") or []
            expires = parse_date(exc["expires"], "expires")
        except (ValueError, KeyError, TypeError) as err:
            out.append(Finding("error", "EXCEPTION_INVALID", f"{eid}: {err}", str(path)))
            continue
        if len(renewals) > MAX_RENEWALS:
            out.append(Finding("error", "EXCEPTION_RENEWALS",
                               f"{eid}: {len(renewals)} renovaciones; máximo {MAX_RENEWALS}. Corrige o rediseña.",
                               str(path)))
        # Cada periodo (aprobación inicial y cada renovación) dura como máximo 90 días.
        period_start = first
        period_end = parse_date(renewals[0]["previous_expires"], "renewals.previous_expires") if renewals else expires
        periods = [(period_start, period_end)]
        for i, r in enumerate(renewals):
            for key in ("date", "by", "reason", "expires", "previous_expires"):
                if not r.get(key):
                    out.append(Finding("error", "EXCEPTION_RENEWAL_FIELD",
                                       f"{eid}: renovación {i + 1} sin '{key}' (aprobación explícita)", str(path)))
            if r.get("date") and r.get("expires"):
                periods.append((parse_date(r["date"], "renewals.date"), parse_date(r["expires"], "renewals.expires")))
        for start, end in periods:
            if (end - start).days > MAX_EXCEPTION_DAYS:
                out.append(Finding("error", "EXCEPTION_TOO_LONG",
                                   f"{eid}: periodo {start}→{end} supera {MAX_EXCEPTION_DAYS} días", str(path)))
        current_end = periods[-1][1]
        if current_end != expires:
            out.append(Finding("error", "EXCEPTION_EXPIRES_MISMATCH",
                               f"{eid}: expires ({expires}) no coincide con la última renovación ({current_end})",
                               str(path)))
        if expires < today:
            out.append(Finding("error", "EXCEPTION_EXPIRED", f"{eid}: venció el {expires}", str(path)))
        elif (expires - today).days <= 30:
            out.append(Finding("warning", "EXCEPTION_EXPIRING", f"{eid}: vence el {expires}", str(path)))
        if exc["severity"] in ("critical", "high"):
            roles = {a.get("role") for a in approvals}
            if not {"security-lead", "project-owner"} <= roles:
                out.append(Finding("error", "EXCEPTION_APPROVAL",
                                   f"{eid}: severidad {exc['severity']} requiere security-lead y project-owner",
                                   str(path)))
    return out


def exceptions_report(root: pathlib.Path, today: dt.date) -> str:
    items = _load_list(_f(root, ".fortress/exceptions.yaml"), "exceptions")
    rows = []
    counts = {"activas": 0, "por vencer (30 días)": 0, "vencidas": 0, "renovadas": 0}
    for e in items:
        try:
            exp = parse_date(e.get("expires"), "expires")
        except ValueError:
            continue
        state = "vencida" if exp < today else ("por vencer" if (exp - today).days <= 30 else "activa")
        counts["vencidas" if state == "vencida" else "activas"] += 1
        if state == "por vencer":
            counts["por vencer (30 días)"] += 1
        if e.get("renewals"):
            counts["renovadas"] += 1
        rows.append(f"| {e.get('id')} | {e.get('severity')} | {e.get('owner')} | {exp} | "
                    f"{len(e.get('renewals') or [])} | {state} |")
    lines = [f"# Reporte de excepciones — {today.isoformat()}", ""]
    lines += [f"- **{k}:** {v}" for k, v in counts.items()]
    lines += ["", "| ID | Severidad | Responsable | Vence | Renovaciones | Estado |",
              "| --- | --- | --- | --- | --- | --- |"] + rows
    return "\n".join(lines) + "\n"


def osv_ignores(root: pathlib.Path) -> str:
    """Genera osv-scanner.toml a partir de las excepciones con tool: osv (fuente única)."""
    lines = ["# Generado por `fortress sync-osv` desde .fortress/exceptions.yaml. No editar a mano.", ""]
    for e in _load_list(_f(root, ".fortress/exceptions.yaml"), "exceptions"):
        f = e.get("finding") or {}
        if f.get("tool") != "osv":
            continue
        reason = str(e.get("reason", "")).replace('"', "'")
        lines += ["[[IgnoredVulns]]", f'id = "{f.get("id")}"', f"ignoreUntil = {e.get('expires')}",
                  f'reason = "{e.get("id")}: {reason}"', ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- proveedores


def check_vendors(root: pathlib.Path, today: dt.date) -> list[Finding]:
    path = _f(root, ".fortress/vendors.yaml")
    if not path.exists():
        return [Finding("error", "VENDORS_MISSING", "Falta .fortress/vendors.yaml (POL-16)", str(path))]
    out = []
    for v in _load_list(path, "vendors"):
        name = v.get("name", "?")
        status = v.get("status")
        if status not in ("approved", "candidate", "rejected"):
            out.append(Finding("error", "VENDOR_STATUS", f"{name}: status inválido", str(path)))
            continue
        for cls in v.get("data_classes") or []:
            if cls not in DATA_CLASSES:
                out.append(Finding("error", "VENDOR_DATA_CLASS", f"{name}: clase de dato '{cls}' inválida", str(path)))
        if status == "candidate":
            out.append(Finding("warning", "VENDOR_CANDIDATE",
                               f"{name}: candidato sin revisar; no puede recibir datos de producción", str(path)))
            continue
        if status == "rejected":
            continue
        rev = v.get("review") or {}
        missing = [k for k in ("date", "by", "certifications", "incidents_reviewed", "auth", "data_region",
                               "dpa", "exit_plan") if rev.get(k) in (None, "", [])]
        if missing:
            out.append(Finding("error", "VENDOR_REVIEW_INCOMPLETE", f"{name}: revisión sin {missing}", str(path)))
            continue
        auth = rev.get("auth") or {}
        if not auth.get("mfa"):
            out.append(Finding("error", "VENDOR_NO_MFA", f"{name}: la cuenta no tiene MFA (POL-13)", str(path)))
        age = (today - parse_date(rev["date"], "review.date")).days
        if age > VENDOR_REVIEW_DAYS:
            out.append(Finding("error", "VENDOR_REVIEW_STALE", f"{name}: revisión de hace {age} días", str(path)))
    return out


# ---------------------------------------------------------------- versión soportada


def check_support(root: pathlib.Path, today: dt.date, support_file: pathlib.Path | None = None) -> list[Finding]:
    lock_path = _f(root, ".fortress/fortress.lock")
    if not lock_path.exists():
        return [Finding("error", "LOCK_MISSING", "Falta .fortress/fortress.lock", str(lock_path))]
    version = str((load_yaml(lock_path) or {}).get("version", ""))
    support = load_yaml(support_file or FRAMEWORK_ROOT / "support.yaml") or {}

    def matches(pattern: str) -> bool:
        return re.fullmatch(re.escape(pattern).replace(r"\.x", r"\.\d+"), version) is not None

    if any(matches(p) for p in support.get("supported", [])):
        return []
    for p in support.get("deprecated", []):
        if matches(p):
            return [Finding("warning", "FORTRESS_DEPRECATED",
                            f"FORTRESS {version} está obsoleta; actualiza pronto", str(lock_path))]
    for item in support.get("unsupported", []):
        if matches(item["versions"]):
            since = parse_date(item["since"], "unsupported.since")
            if (today - since).days > 30:
                return [Finding("error", "FORTRESS_UNSUPPORTED",
                                f"FORTRESS {version} sin soporte desde {since}; publicaciones bloqueadas",
                                str(lock_path))]
            return [Finding("warning", "FORTRESS_UNSUPPORTED_GRACE",
                            f"FORTRESS {version} sin soporte desde {since}; se bloquea a los 30 días",
                            str(lock_path))]
    return [Finding("error", "FORTRESS_UNKNOWN_VERSION", f"Versión {version!r} no figura en support.yaml",
                    str(lock_path))]


RELEASE_BLOCKERS = {"THREAT_MODEL_DRAFT", "VENDOR_CANDIDATE", "FORTRESS_DEPRECATED"}


def escalate_for_release(findings: list[Finding]) -> list[Finding]:
    """En una publicación, lo que en un PR es advertencia pasa a bloquear."""
    return [Finding("error", f.code, f.message + " (bloquea la publicación)", f.path)
            if f.code in RELEASE_BLOCKERS else f for f in findings]


def check_all(root: pathlib.Path, today: dt.date, tracked: list[str] | None = None) -> list[Finding]:
    prof_path = _f(root, ".fortress/profile.yaml")
    hosting = (load_yaml(prof_path) or {}).get("hosting") if prof_path.exists() else None
    out: list[Finding] = []
    out += check_profile(root)
    out += check_security_md(root)
    out += check_env_example(root)
    out += check_tracked_env(root, tracked)
    out += check_codeowners(root)
    out += check_package_manager(root)
    out += check_vercel_config(root, hosting)
    out += check_exceptions(root, today)
    out += check_vendors(root, today)
    out += check_support(root, today)
    return out
