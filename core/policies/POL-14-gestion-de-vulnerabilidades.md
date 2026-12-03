# POL-14 — Gestión de vulnerabilidades

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que toda vulnerabilidad tenga severidad, responsable y plazo, o un riesgo aceptado formalmente.

**Aplica cuando.** Siempre.

## Reglas

1. Severidad base por CVSS (v4 si existe, si no v3.1).
2. Sube a Crítica si está en el catálogo KEV de CISA o si es explotable sin autenticación desde internet.
3. Puede bajar un nivel si el código no es alcanzable o es solo de desarrollo, con justificación aprobada por una persona.
4. Plazos - Crítica 48 h, Alta 7 días, Media 30 días, Baja próxima versión y máximo 90 días.
5. El plazo empieza en la detección por FORTRESS.
6. Aceptar un riesgo Alta o Crítica requiere al responsable de seguridad y al dueño del proyecto.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-VUL-001 | Análisis estático sin hallazgos altos o críticos abiertos | `semgrep` | 2 | V15 |
| FTR-VUL-002 | Análisis semántico CodeQL (repos públicos o con Code Security) | `codeql` | 2 | V15 |
| FTR-VUL-003 | SECURITY.md con canal de reporte | `fortress:check-project` | 4 | — |
| FTR-EXC-001 | Excepciones vigentes, con dueño, máximo 90 días y 2 renovaciones | `fortress:check-exceptions` | 8 | — |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
