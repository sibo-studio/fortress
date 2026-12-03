# POL-16 — Proveedores externos

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que ningún servicio externo entre sin revisión de su riesgo.

**Aplica cuando.** Siempre.

## Reglas

1. Ningún proveedor se integra sin revisión documentada en .fortress/vendors.yaml.
2. La revisión cubre certificaciones, incidentes, autenticación, datos compartidos, región, salida y costo.
3. Se revisa cada año o tras un incidente del proveedor.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-VEN-001 | Proveedores revisados y vigentes en vendors.yaml | `fortress:check-vendors` | 8 | V15 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
