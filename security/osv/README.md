# OSV-Scanner (puerta 3)

Cada proyecto tiene `osv-scanner.toml` generado por `python3 -m tools.fortress sync-osv` a partir de
`.fortress/exceptions.yaml` (solo las excepciones con `finding.tool: osv`). Nunca se edita a mano:
la puerta 3 verifica con `sync-osv --check` que ambos coinciden, así una vulnerabilidad ignorada
siempre tiene responsable, motivo y vencimiento.
