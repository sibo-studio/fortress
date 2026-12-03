# POL-06 — Dependencias y cadena de suministro

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Evitar que una dependencia o action comprometida entre al producto.

**Aplica cuando.** Siempre.

## Reglas

1. Lockfile congelado en CI (pnpm install --frozen-lockfile).
2. Esperar al menos 1440 minutos antes de instalar versiones recién publicadas (minimumReleaseAge).
3. Scripts de instalación bloqueados salvo lista permitida explícita (allowBuilds, strictDepBuilds).
4. Sin dependencias transitivas desde git o tarballs (blockExoticSubdeps) y trustPolicy no-downgrade.
5. Toda GitHub Action fijada por commit completo de 40 caracteres; binarios descargados verificados por checksum.
6. Plazos de corrección según POL-14.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-DEP-001 | Sin vulnerabilidades conocidas fuera de plazo en dependencias | `osv` | 3 | V15 |
| FTR-DEP-002 | Actions fijadas por commit y binarios con checksum | `fortress:check-workflows` | 7 | V15 |
| FTR-DEP-003 | pnpm con minimumReleaseAge y scripts de instalación bloqueados | `fortress:check-package-manager` | 7 | V15 |
| FTR-DEP-004 | Lockfile congelado en CI | `ci:frozen-lockfile` | 7 | V15 |
| FTR-DEP-005 | Workflows sin patrones peligrosos (zizmor) | `zizmor` | 7 | V15 |
| FTR-DEP-006 | SBOM generado en cada versión | `ci:sbom` | 10 | V15 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
