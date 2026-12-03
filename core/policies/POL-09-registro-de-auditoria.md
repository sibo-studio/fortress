# POL-09 — Registro de auditoría

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Poder reconstruir qué pasó, quién lo hizo y cuándo.

**Aplica cuando.** Siempre.

## Reglas

1. Registros JSON estructurados con eventos de seguridad - login, fallos de login, cambios de permisos, acciones de administrador, bloqueos por límite de solicitudes, errores de autorización.
2. Sin secretos ni datos CONFIDENTIAL o RESTRICTED en los registros; se redactan automáticamente.
3. Retención mínima de 90 días fuera del servidor de la aplicación.
4. Cada solicitud lleva un identificador de correlación.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-LOG-001 | Eventos de seguridad registrados en JSON con correlación | `test:unit/logger` | 5 | V16 |
| FTR-LOG-002 | Redacción automática de secretos y datos personales en registros | `test:unit/logger` | 5 | V16, V14 |
| FTR-LOG-003 | Prohibido console.log de objetos de sesión, tokens o contraseñas | `semgrep:fortress-log-sensitive` | 2 | V16 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
