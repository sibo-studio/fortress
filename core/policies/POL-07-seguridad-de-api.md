# POL-07 — Seguridad de API

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que las API tengan las mismas garantías que la interfaz.

**Aplica cuando.** El proyecto expone API (feature api).

## Reglas

1. Mismas reglas de autenticación y autorización que la interfaz.
2. Esquema de entrada y de salida en cada endpoint; la salida no expone campos internos.
3. Límite de solicitudes y tamaño máximo de cuerpo.
4. CORS cerrado por defecto; orígenes permitidos explícitos.
5. Errores sin trazas ni detalles internos.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-API-001 | CORS cerrado por defecto | `test:security/cors` | 5 | V4, V3 |
| FTR-API-002 | Errores de API sin trazas ni detalles internos | `test:unit/errors` | 5 | V16, V4 |
| FTR-API-003 | Tamaño máximo de cuerpo en endpoints | `test:security/body-limit` | 5 | V4 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
