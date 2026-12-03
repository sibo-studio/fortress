# Etapa 0 — Lo que te toca a ti (cuentas y decisiones)

FORTRESS está construido y probado aquí, pero estas acciones requieren tus cuentas. Hazlas en orden;
cada una indica cómo verificar que quedó bien.

## 1. GitHub
- [ ] Crear la organización de SIBÖ en plan **Team**.
- [ ] Segundo propietario: una persona de confianza distinta de ti (POL-13, decisión 8).
- [ ] Ambos con llave FIDO2 o passkey; quitar SMS como segundo factor.
- [ ] Ajustes de la organización → Seguridad: exigir 2FA a todos los miembros.
- [ ] Crear el repositorio `fortress` (**público**, recomendado) y subir este código.
- [ ] Regla para `main`: PR obligatorio y comprobaciones obligatorias `fortress-ci` (ambos trabajos);
      cero aprobaciones mientras trabajes solo.
- [ ] Regla de etiquetas `v*`: solo tú puedes crearlas, nadie puede borrarlas ni moverlas.
- [ ] Acciones → General: "Allow actions... and reusable workflows" limitado a las actions usadas y
      a la propia organización; permisos del token en solo lectura.
- Verificación: `python3 operations/access-review/access_review.py <organizacion>` sale sin errores.

## 2. Primera ejecución del CI del framework
- [ ] Abrir un PR cualquiera en `fortress` y confirmar que pasan `framework` y `semgrep-rules`.
      `semgrep --test` nunca se ejecutó en el entorno de construcción: si alguna regla falla, se ajusta
      su patrón (ver `docs/PENDIENTES.md`).

## 3. Proyecto SIBÖ
- [ ] `python3 -m tools.fortress init ../sibo-web --id sibo-web --name "SIBÖ" --owner Justin \
       --fortress-repo <organizacion>/fortress --fortress-sha <commit-de-fortress> --codeowner @<tu-usuario>`
- [ ] Copiar `examples/sibo/profile.yaml` y `examples/sibo/threat-model.md` sobre los del proyecto.
- [ ] `pnpm install` y `pnpm add -D --save-exact @types/node @types/react @types/react-dom`.
- [ ] Instalar en tu computadora Gitleaks, Semgrep y Lefthook; `lefthook install`.
- [ ] Abrir la carpeta en VS Code con la extensión de Claude Code; confirmar con `/status` que carga
      `.claude/settings.json` y aprobar la confianza de la carpeta (los hooks la requieren).

## 4. Vercel
- [ ] Revisar a Vercel con `docs/templates/vendor-review.md` y pasarlo a `approved` en `vendors.yaml`.
- [ ] Crear el proyecto conectado al repositorio. `vercel.json` ya desactiva la publicación
      automática de `main`.
- [ ] Activar "Protection Bypass for Automation" y guardar el secreto como
      `VERCEL_AUTOMATION_BYPASS_SECRET` en GitHub (ZAP y Playwright contra previews).
- [ ] En GitHub, ambiente `production` limitado a etiquetas `v*`, con `VERCEL_TOKEN` (permisos
      mínimos, con caducidad), `VERCEL_ORG_ID` y `VERCEL_PROJECT_ID`.
- [ ] Variables `PRODUCTION_URL` y `STAGING_URL`.

## 5. Legal y contacto
- [ ] Confirmar con asesoría legal las obligaciones de la Ley 8968 (aviso de privacidad del
      formulario, notificación de brechas).
- [ ] Crear el buzón `seguridad@…` y actualizar `SECURITY.md`.

## 6. Supabase y Cloudflare (cuando un proyecto los necesite)
- Supabase no entra en SIBÖ v1. Antes de usarlo: revisión POL-16, RLS en toda tabla (FTR-DB-002) y
  el control automático de RLS (hoy planificado).
- Cloudflare: usar la skill `cloudflare-security-infrastructure`, que exige aprobación humana para
  cualquier cambio de DNS, WAF o TLS.
