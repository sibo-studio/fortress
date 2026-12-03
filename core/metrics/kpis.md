# Indicadores de FORTRESS

Se calculan con `python3 -m tools.fortress metrics` a partir de datos que exporta CI. Las metas
son propuestas iniciales; se ajustan con los primeros tres meses de datos.

| Indicador | Definición exacta | Fuente | Meta |
| --- | --- | --- | --- |
| Cobertura de controles | (controles con check `ready` + controles por evidencia) / total del catálogo | `fortress coverage` | 80 % en v1.0 |
| Vulnerabilidades abiertas | Hallazgos sin `fixed_at`, por severidad | Exportación de OSV, Semgrep, CodeQL, ZAP | — |
| Fuera de plazo | Abiertas cuya antigüedad supera el plazo de POL-14 | Igual | 0 |
| MTTD | Promedio de `detected_at − published_at` (aviso público → hallazgo en FORTRESS) | Igual | < 24 h para dependencias |
| MTTR | Promedio de `fixed_at − detected_at`, por severidad | Issues y versiones | Dentro de POL-14 |
| Excepciones | Activas, vencidas y renovadas | `.fortress/exceptions.yaml` | 0 vencidas |
| Hallazgos por versión | Puertas en `fail` por versión | Paquetes de evidencia | Tendencia a la baja |
| Bloqueos por puerta | Conteo de `fail` por puerta | Paquetes de evidencia | Solo seguimiento |
| Restauraciones exitosas | Pruebas de restauración que cumplen el RTO / total | Registro de Operations | 100 % |

Limitación: con un equipo de una persona, MTTD solo se mide para vulnerabilidades con fecha de
publicación conocida (dependencias). Para fallas propias no existe una fecha de "publicación".
