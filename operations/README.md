# FORTRESS Operations

Lo que se usa para mantener vivos y seguros los proyectos publicados.

| Área | Documento | Frecuencia |
| --- | --- | --- |
| Respuesta a incidentes | `incident-response/IR-01.md` y `runbooks/` | Ante cada incidente; simulacro semestral |
| Revisión de accesos (POL-13) | `access-review/` | Trimestral |
| Backups y restauración (POL-10) | `backups/backup-policy.md` | Diario / prueba trimestral |
| Monitoreo y alertas (POL-09) | `monitoring/monitoring.md` | Continuo |
| Métricas | `python3 -m tools.fortress metrics` | Mensual |
| Excepciones | `python3 -m tools.fortress exceptions-report` | Mensual |
| Mantenimiento | Este archivo, sección siguiente | Semanal y mensual |

## Calendario de mantenimiento

| Cuándo | Qué | Responsable |
| --- | --- | --- |
| Lunes | Revisar y fusionar los PR agrupados de Dependabot (pasan por las 10 puertas) | Responsable de seguridad |
| Diario (automático) | `fortress-nightly`: OSV, Gitleaks del historial, excepciones, proveedores | CI |
| Semanal (automático) | ZAP completo contra staging | CI |
| Mensual | Reporte de métricas y de excepciones; actualizar binarios de CI (versión + checksum) | Responsable de seguridad |
| Trimestral | Revisión de accesos; prueba de restauración; rotación de secretos de larga vida | Responsable de seguridad |
| Semestral | Simulacro de incidente (runbook de secreto filtrado o cuenta tomada) | Equipo |
| Anual | Revisión de proveedores; actualización de modelos de amenazas; autoevaluación OWASP SAMM | Equipo |
