# Runbook — Secreto filtrado (SEV1 si es de producción)

1. **No borres nada todavía.** Anota dónde apareció (commit, log, issue, captura) y la hora.
2. **Revoca primero, investiga después.** En el proveedor del secreto (Vercel, Supabase, GitHub,
   correo), revoca la credencial y emite una nueva con permisos mínimos y caducidad.
3. Actualiza el secreto nuevo solo en el ambiente correspondiente (GitHub `production` o el proveedor).
4. Revisa los registros de acceso del proveedor desde la hora probable de exposición. Cualquier uso
   desconocido eleva el incidente a "producción comprometida".
5. Si el secreto quedó en git: una persona limpia el historial (`git filter-repo`), fuerza el push
   en coordinación con el equipo y pide a GitHub limpiar las vistas en caché. Un agente nunca lo hace.
6. Verifica que Gitleaks detecta el patrón; si no lo detectó, agrega una regla a
   `security/gitleaks/gitleaks.toml` con su prueba.
7. Postmortem: ¿por qué falló la puerta 1 o el hook local?
