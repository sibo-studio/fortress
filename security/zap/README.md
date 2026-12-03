# Reglas de ZAP (puerta 6)

`rules.tsv` decide qué alertas pasivas bloquean el PR (`FAIL`), cuáles solo avisan (`WARN`) y
cuáles se ignoran (`IGNORE`). Cambiar una regla de FAIL a WARN o IGNORE equivale a aceptar un
riesgo: requiere una excepción aprobada (POL-14) y el cambio es una ruta protegida.

ZAP solo se ejecuta contra previews `*.vercel.app` (baseline, pasivo, en cada PR) y contra
staging (completo, activo, semanal). Nunca contra producción ni sistemas de terceros.
