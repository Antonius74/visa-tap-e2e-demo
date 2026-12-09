#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PYTHON="$ROOT/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
  echo "Environment non trovato. Crea e installa le dipendenze:"
  echo "  cd '$ROOT' && python3 -m venv .venv && .venv/bin/pip install -e ."
  exit 1
fi
exec "$PYTHON" "$ROOT/run_demo.py"
