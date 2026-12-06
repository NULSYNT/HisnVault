#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VENV_PY="$ROOT_DIR/.venv/bin/python"

if [ ! -x "$VENV_PY" ]; then
    echo "[INFO] HisnVault is not set up yet."
    echo "Please run './scripts/linux/1_setup.sh' first."
    exit 1
fi

cd "$ROOT_DIR"
exec "$VENV_PY" "$ROOT_DIR/main.py"
