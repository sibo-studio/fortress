# POL-05 — Secretos

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que ningún secreto quede expuesto en código, historial, registros o equipos de desarrollo.

**Aplica cuando.** Siempre.

## Reglas

1. Ningún secreto en el código, el historial de git, los registros, los issues ni la computadora de un agente.
2. Un secreto distinto por ambiente; los de producción solo existen en el ambiente production de CI y en el proveedor.
3. Rotación inmediata al salir un colaborador, ante cualquier sospecha y según el calendario del proveedor.
4. .env.example solo contiene nombres de variables, nunca valores.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-SEC-001 | Sin secretos en el código ni el historial | `gitleaks` | 1 | V13 |
| FTR-SEC-002 | Los agentes no pueden leer archivos de secretos | `fortress:hook-tests` | 7 | V13 |
| FTR-SEC-003 | .env.example sin valores | `fortress:check-env-example` | 1 | V13 |
| FTR-SEC-004 | Rotación de secretos registrada | `evidence:secret-rotation-log` | — | V13 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
