# ADR-0003 — Herramientas de CI como binarios con checksum o actions fijadas por commit

- Estado: aceptada · Fecha: 2026-12-03
- Contexto: en marzo de 2026 se comprometieron casi todas las etiquetas de `trivy-action`; la action oficial de Gitleaks pide licencia para organizaciones.
- Decisión: Gitleaks y OSV-Scanner se descargan como binarios de una versión exacta y se verifican con sha256 antes de ejecutarse. Toda action se fija por commit de 40 caracteres. Semgrep se instala por pip con versión exacta (pendiente: archivo con hashes, ver backlog).
- Consecuencias: actualizar una herramienta exige cambiar versión y checksum en el mismo PR (lo hace Dependabot para actions; para binarios, PR manual mensual).
