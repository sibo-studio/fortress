# ADR-0001 — pnpm como gestor de paquetes

- Estado: aceptada · Fecha: 2026-12-03
- Contexto: los ataques recientes a npm publican versiones maliciosas que se retiran en horas y usan scripts de instalación.
- Decisión: pnpm 12 con `minimumReleaseAge: 1440`, `allowBuilds` (lista permitida), `strictDepBuilds: true`, `blockExoticSubdeps: true`, `trustPolicy: no-downgrade` y versiones exactas en package.json.
- Consecuencias: un parche urgente publicado hace menos de 24 h requiere excluirlo temporalmente con `minimumReleaseAgeExclude`, registrado como excepción.
