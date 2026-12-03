# {{PROJECT_NAME}}

Proyecto creado con FORTRESS {{FORTRESS_VERSION}}. Lee `CLAUDE.md` antes de trabajar.

## Primeros pasos (una sola vez)

1. `pnpm install` y luego, con versión exacta, los tipos:
   `pnpm add -D --save-exact @types/node @types/react @types/react-dom`
2. Instala Gitleaks y Semgrep localmente y ejecuta `lefthook install`.
3. Completa `.fortress/profile.yaml` y `docs/threat-model.md` con el agente security-architect.

## Comandos

| Comando | Para qué |
| --- | --- |
| `pnpm dev` | Desarrollo local |
| `pnpm lint` · `pnpm typecheck` · `pnpm test` | Puertas 4 y 5 en local |
| `pnpm test:e2e` | Cabeceras y flujos contra `BASE_URL` |

## Publicar

Solo una persona autorizada crea la etiqueta `vX.Y.Z` sobre `main` después de leer el informe del
release-auditor. El workflow `fortress-release` hace el resto o se detiene.
