# Runbook — Caída o degradación

1. Confirma con el monitor externo y con `/api/health`.
2. Revisa la página de estado del proveedor (Vercel, Supabase, Cloudflare) antes de cambiar nada.
3. Si la causa es la última publicación: rollback en Vercel a la versión anterior verificada.
4. Si hay ataque de denegación: activa las reglas de límite en WAF o CDN (con aprobación humana,
   ver la skill de Cloudflare).
5. Registra la duración para la métrica de disponibilidad.
