# POL-12 — Revisión antes de publicar

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que nada llegue a producción sin pasar las puertas de FORTRESS.

**Aplica cuando.** Siempre.

## Reglas

1. Todo cambio entra por pull request con comprobaciones obligatorias en verde.
2. Las rutas protegidas requieren aprobación humana.
3. Cada versión publicada deja un paquete de evidencias y un informe del Release Auditor.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-REL-001 | Paquete de evidencias por versión | `fortress:evidence` | 10 | V15 |
| FTR-REL-002 | Rutas protegidas con CODEOWNERS | `fortress:check-codeowners` | 7 | V15 |
| FTR-REL-003 | Etiqueta de versión creada por una persona autorizada | `github:tag-ruleset` | 9 | V15 |
| FTR-TM-001 | Modelo de amenazas actualizado en PR con etiqueta riesgo-nuevo | `fortress:check-threat-model` | 4 | V15 |
| FTR-VER-001 | Versión de FORTRESS soportada | `fortress:check-support` | 7 | V15 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
