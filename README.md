# FORTRESS 1.0.1

Framework de desarrollo seguro de **Sibö** para construir, probar, auditar y publicar aplicaciones
web con controles verificables. Línea base: OWASP ASVS 5.0 nivel 2, OWASP Top 10:2025 y NIST SSDF.

> Principio: **las máquinas bloquean y las personas aprueban.** Las reglas críticas son código
> probado (hooks, CLI, CI, reglas de GitHub), no instrucciones a la IA.

## Qué hay aquí

| Carpeta | Módulo | Contenido |
| --- | --- | --- |
| `core/` | Core | 16 políticas (`policies.yaml` → `POL-*.md`), catálogo de 55 controles con mapeos, estándares, KPI, ADR |
| `agents/` | Agents | 5 subagentes de Claude Code, `settings.json`, `CLAUDE.md` y el hook `fortress_guard.py` |
| `security/` | Security | 9 reglas Semgrep propias (con pruebas), Gitleaks, OSV, ZAP, CodeQL |
| `templates/nextjs-app/` | QA + plantilla | Next.js 16 endurecido: CSP con nonce, autorización con denegación por defecto, validación, límite de solicitudes, logger con redacción, 58 pruebas |
| `.github/workflows/` | Deploy | `fortress-pr`, `fortress-preview`, `fortress-nightly`, `fortress-release` (reutilizables) y `ci.yml` |
| `operations/` | Operations | IR-01, runbooks, backups, monitoreo, revisión de accesos |
| `docs/` | Documentation | Plantillas, `ETAPA-0.md` (tus pasos) y `PENDIENTES.md` (límites conocidos) |
| `tools/fortress/` | CLI | Comprobaciones deterministas: `python3 -m tools.fortress --help` |
| `testbed/` | Verificación | Proyecto saboteado con 29 fallas; FORTRESS debe detectarlas todas |
| `examples/sibo/` | SIBÖ | Perfil y modelo de amenazas propuestos para SIBÖ v1 |

## Verificar el framework

Requisitos: Python 3.11+ con PyYAML y pytest, Node 22.18+.

```bash
python3 -m tools.fortress validate-framework   # políticas, catálogo, reglas y documentos
python3 -m pytest -q                            # CLI, hook guardián (114 casos), testbed, operaciones
(cd templates/nextjs-app && node --test "tests/unit/**/*.test.ts" "tests/security/**/*.test.ts")
python3 -m tools.fortress coverage              # cobertura honesta de controles
```

## Crear un proyecto

```bash
python3 -m tools.fortress init ../mi-proyecto --id mi-proyecto --name "Mi proyecto" --owner Justin \
  --fortress-repo <org>/fortress --fortress-sha <commit> --codeowner @<usuario>
python3 -m tools.fortress check-project --project ../mi-proyecto
```

## Las 10 puertas de publicación

| # | Puerta | Dónde |
| --- | --- | --- |
| 1 | Secretos | Gitleaks (pre-commit y CI), `check-env` |
| 2 | Análisis estático | Semgrep (reglas FORTRESS), CodeQL si aplica |
| 3 | Dependencias | OSV-Scanner + excepciones sincronizadas |
| 4 | Calidad | lint, tipos, pruebas, build, `check-project`, modelo de amenazas |
| 5 | Seguridad funcional | Matriz de acceso, cabeceras, límites, errores |
| 6 | DAST | ZAP baseline + Playwright contra el preview |
| 7 | Integridad del pipeline | `check-workflows`, zizmor, versión soportada |
| 8 | Excepciones y proveedores | `check-exceptions`, `check-vendors` |
| 9 | Aprobación humana | Etiqueta `v*` protegida |
| 10 | Evidencia | SBOM + manifiesto sha256 + copia externa |

Empieza por `docs/ETAPA-0.md`.
