#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VENV_PY="$ROOT_DIR/.venv/bin/python"

if [ ! -x "$VENV_PY" ]; then
    echo "[INFO] HisnVault is not set up yet."
    echo "Please double-click '1_setup.command' first to install required files."
    read -r -p "Press Enter to close..."
    exit 1
fi

cd "$ROOT_DIR"
exec "$VENV_PY" "$ROOT_DIR/main.py"
