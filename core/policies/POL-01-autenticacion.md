# POL-01 — Autenticación

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que solo personas legítimas inicien sesión, con mecanismos probados y no inventados.

**Aplica cuando.** El proyecto tiene cuentas de usuario (feature auth).

## Reglas

1. Usar una librería o un proveedor de identidad probado; está prohibido escribir un sistema de login propio.
2. MFA obligatorio para cuentas con rol de administrador.
3. Sesiones en cookies con HttpOnly, Secure y SameSite=Lax o Strict; nunca tokens de sesión en localStorage.
4. Expiración de sesión por inactividad y absoluta, definidas por proyecto en profile.yaml.
5. Mensajes de error de login genéricos; nunca revelan si el usuario existe.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-AUTH-001 | Login mediante librería o proveedor probado, sin implementación propia | `evidence:adr-auth-provider` | 10 | V6 |
| FTR-AUTH-002 | Cookies de sesión con HttpOnly, Secure y SameSite | `test:security/cookies` | 5 | V7 |
| FTR-AUTH-003 | Prohibido guardar tokens de sesión en localStorage o sessionStorage | `semgrep:fortress-token-in-web-storage` | 2 | V7, V3 |
| FTR-AUTH-004 | MFA obligatorio para administradores de la aplicación | `test:security/admin-mfa` | 5 | V6 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
