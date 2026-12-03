# Cambios de FORTRESS

## 1.0.1 — 2026-12-03

- Hook guardián falla cerrado (`onFailure: block`) y usa `python` si no existe `python3` (Windows).

## 1.0.0 — 2026-12-03

Primera versión construida (Etapas 1 a 6 del plan; Etapa 0 y verificación en GitHub pendientes).

- Core: 16 políticas generadas desde `policies.yaml`; catálogo de 55 controles con mapeo a ASVS 5.0,
  OWASP Top 10:2025, NIST SSDF, CIS v8 y NIST 800-53 (estado: borrador); estándares de modelado de
  amenazas y clasificación de datos; KPI; 5 ADR.
- Agents: 5 subagentes de Claude Code, permisos y hook guardián con restricciones por rol (114 pruebas).
- Security: 9 reglas Semgrep propias con casos de prueba; configuración de Gitleaks, OSV, ZAP y CodeQL.
- CLI `fortress`: comprobaciones de proyecto, excepciones, proveedores, versión soportada, workflows,
  modelo de amenazas, evidencias, métricas e `init`.
- QA: plantilla Next.js 16 endurecida con 58 pruebas de seguridad ejecutables; testbed con 29 fallas
  sembradas, todas detectadas.
- Deploy: workflows reutilizables (PR, preview, nocturno, publicación) con actions fijadas por commit.
- Operations: IR-01, 5 runbooks, backups, monitoreo, revisión de accesos.
