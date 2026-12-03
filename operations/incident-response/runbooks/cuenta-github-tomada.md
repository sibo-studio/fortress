# Runbook — Cuenta de GitHub comprometida (SEV1)

1. El **segundo propietario** (POL-13) entra con su llave FIDO2 y suspende la membresía de la cuenta
   afectada en la organización.
2. Revisa el registro de auditoría de la organización: cambios en reglas de rama y etiquetas,
   ambientes, secretos, workflows, apps instaladas, tokens y miembros nuevos.
3. Revierte cualquier cambio de reglas. Rota todos los secretos de Actions y de los proveedores
   conectados (Vercel, Supabase, Cloudflare).
4. Compara las últimas versiones publicadas contra el paquete de evidencias guardado **fuera de
   GitHub** (`fortress verify-evidence`). Una diferencia indica publicación maliciosa: vuelve a la
   última versión verificada.
5. La persona afectada recupera la cuenta (soporte de GitHub), cambia contraseña y registra llaves
   FIDO2 nuevas; se revocan sesiones y tokens.
6. Postmortem y revisión extraordinaria de accesos.
