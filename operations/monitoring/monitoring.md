# Monitoreo y alertas (POL-09)

| Señal | Fuente | Alerta cuando | Canal |
| --- | --- | --- | --- |
| Disponibilidad | Monitor externo contra `/api/health` cada 5 min | 2 fallas seguidas | Correo + teléfono |
| Errores 5xx | Registros del hosting | > 1 % de solicitudes en 10 min | Correo |
| Eventos de seguridad | Logger de FORTRESS (`category: security`) | `authz.denied` o `ratelimit.blocked` por encima de la línea base | Correo |
| Certificado TLS | Monitor externo | Vence en < 14 días | Correo |
| Cambios de DNS | Cloudflare (skill de Cloudflare) | Cualquier cambio no registrado | Correo |
| Reglas de GitHub | Registro de auditoría de la organización | Cambio en reglas de rama o etiquetas, ambientes o secretos | Correo |
| Hallazgos programados | `fortress-nightly` | Abre un issue con etiqueta `seguridad` | GitHub |

## Registros

- La app escribe JSON por stdout (`src/lib/security/logger.ts`), con redacción de datos sensibles.
- El hosting los conserva solo por poco tiempo: para cumplir la retención de 90 días se envían a un
  destino externo (log drain). El proveedor se elige y revisa con POL-16 antes de activarlo.

## Pendiente de elegir (POL-16)

Monitor externo de disponibilidad, destino de registros y canal de alertas. Ninguno se activa sin
revisión de proveedor.
