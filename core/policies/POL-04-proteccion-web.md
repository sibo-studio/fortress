# POL-04 — Protección web

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Reducir XSS, clickjacking, CSRF, SSRF y fugas mediante cabeceras y defaults seguros.

**Aplica cuando.** Siempre.

## Reglas

1. Cabeceras obligatorias en todas las respuestas - CSP con nonce y sin unsafe-inline ni unsafe-eval en scripts, HSTS, X-Content-Type-Options, frame-ancestors 'none', Referrer-Policy, Permissions-Policy.
2. Sin cabecera X-Powered-By ni versiones de servidor.
3. Protección CSRF - las Server Actions verifican Origin; los formularios externos usan token.
4. Las llamadas salientes del servidor solo van a dominios de una lista permitida (SSRF).
5. Límite de solicitudes en todo endpoint público.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-WEB-001 | CSP con nonce, sin unsafe-inline ni unsafe-eval en scripts | `test:unit/headers` | 5 | V3 |
| FTR-WEB-002 | Cabeceras HSTS, X-Content-Type-Options, Referrer-Policy y Permissions-Policy presentes | `test:unit/headers` | 5 | V3, V12 |
| FTR-WEB-003 | Sin X-Powered-By ni versión del servidor | `zap:10037` | 6 | V13 |
| FTR-WEB-004 | Límite de solicitudes en endpoints públicos | `test:unit/rate-limit` | 5 | V2, V4 |
| FTR-WEB-005 | Llamadas salientes solo a dominios permitidos (SSRF) | `test:unit/outbound` | 5 | V1, V15 |
| FTR-WEB-006 | Escaneo dinámico pasivo sin alertas FAIL | `zap:baseline` | 6 | V3, V13 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
