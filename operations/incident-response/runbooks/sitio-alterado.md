# Runbook — Sitio alterado (defacement)

1. Captura evidencia (capturas, HTML, cabeceras) con hora.
2. En Vercel, vuelve a la última publicación verificada (instant rollback) — es una acción humana.
3. Compara el despliegue alterado con el commit y el paquete de evidencias de su etiqueta.
4. Si el código del repositorio no cambió, el problema está en el proveedor, el DNS o el CDN:
   revisa registros DNS, Cloudflare y el acceso a Vercel (runbook de cuenta tomada si aplica).
5. Publica la corrección por `fortress-release`.
