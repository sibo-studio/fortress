# POL-03 — Validación de entradas

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que ningún dato externo llegue a la lógica sin validarse contra un esquema.

**Aplica cuando.** Siempre.

## Reglas

1. Todo dato que entra (formularios, API, parámetros, cabeceras usadas, variables de entorno) pasa por un esquema Zod.
2. Lo que no cumple el esquema se rechaza; no se intenta corregir.
3. Prohibidos eval, new Function y dangerouslySetInnerHTML sin sanitizar.
4. La salida se codifica según el contexto; React codifica por defecto y no se desactiva.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-VAL-001 | Prohibidos eval y new Function | `semgrep:fortress-no-eval` | 2 | V1 |
| FTR-VAL-002 | dangerouslySetInnerHTML solo con contenido sanitizado | `semgrep:fortress-dangerous-html` | 2 | V1, V3 |
| FTR-VAL-003 | Toda Server Action valida su entrada con un esquema | `semgrep:fortress-server-action-no-schema` | 2 | V2 |
| FTR-VAL-004 | Variables de entorno validadas al arrancar | `test:unit/env` | 4 | V13 |
| FTR-VAL-005 | Prohibido ejecutar comandos del sistema con texto armado | `semgrep:fortress-child-process-injection` | 2 | V1 |
| FTR-ERR-001 | Ante un error, falla cerrada y sin trazas al usuario | `test:unit/errors` | 5 | V16 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
