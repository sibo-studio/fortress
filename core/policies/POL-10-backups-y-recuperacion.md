# POL-10 — Backups y recuperación

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Poder volver a operar tras una pérdida o corrupción de datos.

**Aplica cuando.** El proyecto guarda datos (feature database o storage).

## Reglas

1. Backups cifrados en una cuenta distinta a la de producción.
2. RPO y RTO definidos por proyecto en profile.yaml (SIBÖ - 24 h y 4 h).
3. Prueba de restauración cada trimestre, registrada como evidencia.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-BAK-001 | Prueba de restauración trimestral dentro del RTO | `evidence:restore-test` | — | V14 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
