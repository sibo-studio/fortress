# ADR-0002 — Ejecutor de pruebas nativo de Node en lugar de Vitest

- Estado: aceptada · Fecha: 2026-12-03 · Cambia lo previsto en el diseño de la Fase 1.
- Contexto: el diseño proponía Vitest. Node 22 ejecuta TypeScript (eliminación de tipos) y trae `node:test`.
- Decisión: pruebas unitarias y de seguridad con `node --test`. Una dependencia menos que mantener y auditar (POL-06).
- Consecuencias: los módulos probados no usan `enum` ni sintaxis TS que requiera transformación; los imports llevan extensión `.ts`. Playwright se mantiene para pruebas en navegador.
