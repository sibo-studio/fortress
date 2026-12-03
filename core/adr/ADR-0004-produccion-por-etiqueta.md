# ADR-0004 — Producción solo desde etiquetas v* creadas por una persona

- Estado: aceptada · Fecha: 2026-12-03
- Contexto: en planes Free/Pro/Team de GitHub, los revisores obligatorios de ambientes solo funcionan en repos públicos.
- Decisión: producción se publica solo desde `fortress-release` al empujar una etiqueta `v*`; una regla de etiquetas permite crearlas únicamente al responsable. El despliegue automático de Vercel a producción desde git queda desactivado (`vercel.json`).
- Consecuencias: la etiqueta es el acto humano de aprobación. Los previews de PR siguen siendo automáticos.
