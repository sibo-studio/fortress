# Política de backups y recuperación (POL-10)

| Elemento | Qué se respalda | Dónde | Frecuencia | Retención |
| --- | --- | --- | --- | --- |
| Código | Repositorio git | GitHub + espejo mensual en almacenamiento externo | Continuo / mensual | Indefinida |
| Base de datos (si existe) | Volcado lógico cifrado | Cuenta de almacenamiento distinta a producción | Diario | 30 días |
| Evidencias de versión | Paquetes de `fortress-release` | Bucket externo (S3 compatible) | Cada versión | 3 años |
| Configuración | `vercel.json`, variables (nombres), DNS exportado | Repositorio + export trimestral | Trimestral | 1 año |

Los secretos **no** se respaldan: se vuelven a emitir (runbook de secreto filtrado).

## Objetivos por proyecto

Se declaran en `.fortress/profile.yaml` (`rpo_hours`, `rto_hours`). SIBÖ v1 no guarda datos
propios fuera del proveedor de correo; si más adelante tiene base de datos: RPO 24 h, RTO 4 h.

## Prueba de restauración (trimestral)

1. Restaurar el último backup en un proyecto aislado (nunca sobre producción).
2. Verificar integridad (conteos, una muestra de registros, la app arranca contra la copia).
3. Medir el tiempo total y compararlo con el RTO.
4. Registrar en `docs/evidence/restores.json`: `{"date", "project", "duration_minutes", "met_rto"}`.
   Ese archivo alimenta la métrica "Restauraciones exitosas".
