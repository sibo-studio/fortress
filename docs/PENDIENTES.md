# Pendientes y límites conocidos de FORTRESS 1.0.0

Lo que está construido pero **no se pudo ejecutar** en el entorno de construcción (sin acceso al
registro de npm ni a Semgrep, Gitleaks u OSV-Scanner instalados):

| Elemento | Estado | Cómo se cierra |
| --- | --- | --- |
| 9 reglas Semgrep | Escritas con casos de prueba; validadas solo en estructura | `semgrep --test` en el CI del framework (Etapa 0, paso 2) |
| Gitleaks y OSV-Scanner | Versiones y checksums tomados de los archivos oficiales de cada versión; no ejecutados | Primera ejecución de `fortress-pr` |
| Plantilla Next.js | 58 pruebas de seguridad ejecutadas y tipos estrictos verificados en los módulos de seguridad; `pnpm install`, `next build`, ESLint y Playwright no ejecutados | Etapa 0, paso 3 |
| Workflows | Validados por `fortress check-workflows`; nunca ejecutados en GitHub | Primer PR y primera etiqueta de prueba |
| Entrada `advanced-security` de zizmor-action y opciones de reemplazo de ZAP | Según documentación, sin probar | Primer PR |
| `cooldown` de Dependabot | Sin probar | Primer ciclo semanal |

Backlog del framework:

- Instalar Semgrep desde un archivo con hashes (`--require-hashes`) en lugar de versión exacta.
- Controles planificados: cookies de sesión, MFA de administradores, CORS, tamaño de cuerpo (llegan con
  la plantilla "app con usuarios") y verificación automática de RLS en Supabase.
- Validar uno por uno los identificadores de mapeo (`mapping_status: draft`).
- Tienda compartida para el límite de solicitudes (la de memoria no sirve en varias instancias).
- Sanitizador de HTML enriquecido (hoy `sanitizeHtml` escapa todo).
- Firma de etiquetas y atestaciones de compilación (requieren GitHub Enterprise en repos privados).
