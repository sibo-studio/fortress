# Runbook — Dependencia o action comprometida

1. Identifica paquete, versiones afectadas y ventana de exposición (aviso del ecosistema u OSV).
2. Busca la versión en `pnpm-lock.yaml` de cada proyecto y en `.github/workflows` (SHA de actions).
3. Si se instaló en CI dentro de la ventana: **trata todos los secretos de ese pipeline como
   comprometidos** y aplica el runbook de secreto filtrado (fue el consejo oficial en el incidente
   de Trivy de marzo de 2026).
4. Fija una versión segura, regenera el lockfile y publica por el pipeline normal.
5. Si es una action, cambia el SHA por el de un commit verificado y revisa por qué Dependabot lo propuso.
6. Revisa si `minimumReleaseAge` habría evitado la instalación; si no, evalúa subirlo.
