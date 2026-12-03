# POL-11 — Separación de ambientes

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que un error o compromiso en un ambiente no alcance a otro.

**Aplica cuando.** Siempre.

## Reglas

1. Cuatro ambientes - local, preview, staging y production.
2. Cuentas, secretos y datos separados por ambiente.
3. Solo CI publica en production, desde una etiqueta v* protegida.
4. El despliegue automático del proveedor a producción desde git está desactivado.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-ENV-001 | Producción solo desde etiqueta v* y ambiente protegido | `fortress:check-workflows` | 7 | V13 |
| FTR-ENV-002 | Despliegue automático a producción del proveedor desactivado | `fortress:check-vercel-config` | 7 | V13 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
