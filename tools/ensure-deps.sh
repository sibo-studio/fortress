#!/usr/bin/env bash
# Asegura PyYAML para el CLI de FORTRESS en el runner. Usa el paquete firmado de Ubuntu (apt),
# no pip, para no depender de un índice sin verificación de hashes.
set -euo pipefail
PKGS=""
python3 -c "import yaml" 2>/dev/null || PKGS="$PKGS python3-yaml"
if [ "${1:-}" = "--dev" ]; then
  python3 -c "import pytest" 2>/dev/null || PKGS="$PKGS python3-pytest"
fi
if [ -n "$PKGS" ]; then
  sudo apt-get update -qq
  # shellcheck disable=SC2086
  sudo apt-get install -y -qq $PKGS
fi
python3 -c "import yaml; print('PyYAML', yaml.__version__)"
