"""Registro de comprobaciones que el catálogo puede referenciar.

Cada control del catálogo apunta a un `check`. Aquí se declara qué comprobaciones existen
y si ya están implementadas (`ready`) o solo planificadas (`planned`). La cobertura de
controles (KPI) se calcula a partir de este estado, así nunca se reporta como cubierto
un control cuya prueba todavía no existe.
"""
from __future__ import annotations

READY = "ready"
PLANNED = "planned"
EVIDENCE = "evidence"  # requiere una evidencia humana fechada

# Prefijo -> descripción. Un check se escribe como "prefijo" o "prefijo:detalle".
PREFIXES = {
    "gitleaks": "Gitleaks en pre-commit y CI",
    "semgrep": "Regla Semgrep de security/semgrep/rules",
    "codeql": "CodeQL (repos públicos o con GitHub Code Security)",
    "osv": "OSV-Scanner sobre el lockfile",
    "zizmor": "zizmor sobre .github/workflows",
    "zap": "OWASP ZAP (baseline en PR, completo semanal)",
    "test": "Prueba del proyecto (tests/<ruta>)",
    "fortress": "Subcomando del CLI de FORTRESS",
    "ci": "Paso de los workflows reutilizables",
    "github": "Configuración de GitHub (reglas, ambientes)",
    "ops": "Proceso de FORTRESS Operations",
    "evidence": "Evidencia humana fechada en docs/evidence",
}

# Estado de cada check concreto. Lo que no aparece aquí se considera desconocido (error).
STATUS = {
    "gitleaks": READY,
    "codeql": READY,
    "osv": READY,
    "zizmor": READY,
    "zap:baseline": READY,
    "zap:10037": READY,
    "ci:frozen-lockfile": READY,
    "ci:sbom": READY,
    "github:tag-ruleset": EVIDENCE,
    "ops:access-review": READY,
    # Pruebas de la plantilla Next.js (templates/nextjs-app/tests)
    "test:unit/headers": READY,
    "test:unit/rate-limit": READY,
    "test:unit/logger": READY,
    "test:unit/errors": READY,
    "test:unit/env": READY,
    "test:unit/outbound": READY,
    "test:security/access-matrix": READY,
    "test:security/cookies": PLANNED,  # requiere feature auth en la plantilla
    "test:security/admin-mfa": PLANNED,
    "test:security/cors": PLANNED,  # requiere feature api
    "test:security/body-limit": PLANNED,
    # Subcomandos del CLI
    "fortress:hook-tests": READY,
    "fortress:check-env-example": READY,
    "fortress:check-workflows": READY,
    "fortress:check-package-manager": READY,
    "fortress:check-vercel-config": READY,
    "fortress:check-codeowners": READY,
    "fortress:check-project": READY,
    "fortress:check-vendors": READY,
    "fortress:check-exceptions": READY,
    "fortress:check-threat-model": READY,
    "fortress:check-support": READY,
    "fortress:evidence": READY,
    "fortress:check-rls": PLANNED,  # requiere conexión a Supabase (Etapa 0)
    # Evidencias humanas
    "evidence:adr-auth-provider": EVIDENCE,
    "evidence:secret-rotation-log": EVIDENCE,
    "evidence:db-roles": EVIDENCE,
    "evidence:restore-test": EVIDENCE,
    "evidence:access-review": EVIDENCE,
}


def status_of(check: str, semgrep_rules: set[str]) -> str | None:
    """Devuelve el estado del check o None si no existe."""
    if check.startswith("semgrep:"):
        return READY if check.split(":", 1)[1] in semgrep_rules else None
    if check == "semgrep":
        return READY
    return STATUS.get(check)
