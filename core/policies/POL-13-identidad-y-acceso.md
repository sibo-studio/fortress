# POL-13 — Identidad y acceso

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Proteger las cuentas que controlan el código, el pipeline y la infraestructura.

**Aplica cuando.** Siempre.

## Reglas

1. MFA en todas las cuentas - GitHub, hosting, Cloudflare, Supabase, correo y registrador del dominio.
2. Llaves FIDO2 (física o passkey) para administradores y propietarios.
3. SMS prohibido como segundo factor.
4. Mínimo dos propietarios de la organización de GitHub, personas distintas.
5. Tokens con permisos mínimos y fecha de caducidad; nunca tokens clásicos sin caducidad.
6. Revisión de accesos cada trimestre, con evidencia.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-IAM-001 | 2FA obligatorio en la organización de GitHub | `ops:access-review` | — | V6 |
| FTR-IAM-002 | Revisión trimestral de miembros, permisos y tokens | `evidence:access-review` | — | V8 |
| FTR-IAM-003 | Dos propietarios de la organización, personas distintas | `evidence:access-review` | — | — |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
