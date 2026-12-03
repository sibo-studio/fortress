# POL-15 — Clasificación de datos

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que cada dato tenga un nivel y herede los controles de ese nivel.

**Aplica cuando.** Siempre.

## Reglas

1. Niveles - PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED.
2. Todo tipo de dato del proyecto se declara en profile.yaml con su nivel.
3. El nivel más alto del proyecto define los controles exigidos.
4. Datos RESTRICTED exigen revisión externa antes de publicar.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-DATA-001 | Todo tipo de dato del proyecto clasificado | `fortress:check-project` | 4 | V14 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
