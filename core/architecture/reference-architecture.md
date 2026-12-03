# Arquitectura de referencia

## Capas

- **FORTRESS Framework** construye: Core, Agents, Security, QA, Deploy, Documentation.
- **FORTRESS Operations** opera: monitoreo, backups, incidentes (IR-01), accesos, métricas.

## Recorrido de un cambio

1. Issue → Security Architect si hay riesgo nuevo (modelo de amenazas).
2. Secure Developer en una rama → hooks locales (Gitleaks, Semgrep) antes de cada commit.
3. Pull request → `fortress-pr` (puertas 1 a 8) → Vercel crea un preview.
4. `fortress-preview` (al terminar el preview): Playwright + ZAP baseline contra la URL del preview.
5. Merge a `main` (sin despliegue a producción: está desactivado en `vercel.json`).
6. Una persona crea la etiqueta `vX.Y.Z` (regla de etiquetas protegidas).
7. `fortress-release`: repite puertas → SBOM → evidencias → producción → verificación.
8. Operations: monitoreo, alertas, backups, métricas mensuales.

## Perfiles de aplicación

| Perfil | `features` | Ejemplo | Controles extra |
| --- | --- | --- | --- |
| Sitio comercial | ninguna | SIBÖ v1 | Línea base |
| Sitio con CMS | admin, database | Blog de cliente | POL-01, POL-08, POL-10, MFA admin |
| App con usuarios | auth, database, api | Portal de clientes | POL-01, POL-07, POL-08, matriz de acceso completa |
| Comercio | auth, database, payments | Tienda | Lo anterior + proveedor de pagos certificado + revisión externa |

## Límites de confianza en Next.js

- El navegador nunca recibe secretos: solo variables `NEXT_PUBLIC_*`, que se tratan como públicas.
- La autorización vive en `src/server/` (capa de acceso a datos). El proxy/middleware solo
  agrega cabeceras y redirecciones; nunca es la única barrera (lección de CVE-2025-29927).
- Server Actions y Route Handlers son endpoints públicos: cada uno llama a `authorize()` o
  `assertPublic()` (reglas Semgrep FTR-AUTHZ-002 y 002B).
