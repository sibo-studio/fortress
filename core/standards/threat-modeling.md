# Estándar de modelado de amenazas

Cada proyecto y cada cambio de riesgo tiene un modelo de amenazas aprobado antes de programarse.
CI lo hace cumplir: un PR con la etiqueta `riesgo-nuevo` no se fusiona si no modifica
`docs/threat-model.md` (`fortress check-threat-model`, control FTR-TM-001).

| Pregunta | Regla |
| --- | --- |
| Cuándo se requiere | Al crear un proyecto; antes de agregar autenticación, pagos, datos CONFIDENTIAL o RESTRICTED nuevos, un proveedor nuevo, una API pública o un cambio de arquitectura |
| Método | STRIDE sobre un diagrama de flujo de datos con límites de confianza |
| Resultado de cada amenaza | Un control asignado (ID FTR-…) o un riesgo aceptado con responsable |
| Quién lo elabora | Agente Security Architect (borrador) |
| Quién lo aprueba | Responsable de seguridad; en proyectos de clientes, el cliente aprueba los riesgos aceptados |
| Dónde se guarda | `docs/threat-model.md` y diagramas en `docs/threat-model/` (ruta protegida) |
| Cuándo se actualiza | Con cada disparador, después de cada incidente y como mínimo una vez al año |

## Cómo se marca la aprobación

La plantilla trae el marcador `PENDIENTE-APROBACION`. Mientras exista, `fortress check-project`
emite una advertencia. Al aprobar, se reemplaza por la línea:
`Aprobado por <nombre> el AAAA-MM-DD (versión del modelo N)`.

## STRIDE en una línea

| Letra | Amenaza | Propiedad que rompe | Controles típicos de FORTRESS |
| --- | --- | --- | --- |
| S | Suplantación | Autenticidad | POL-01, POL-13 |
| T | Manipulación | Integridad | POL-03, POL-06, POL-08 |
| R | Repudio | Trazabilidad | POL-09 |
| I | Divulgación | Confidencialidad | POL-05, POL-15, POL-04 |
| D | Denegación de servicio | Disponibilidad | POL-04 (límites), POL-10 |
| E | Elevación de privilegios | Autorización | POL-02, POL-08 |

La plantilla está en `docs/templates/threat-model.md`.
