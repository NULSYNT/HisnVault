#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "=================================================="
echo "  HisnVault - First-Time Setup (Linux)"
echo "=================================================="
echo "Project folder: $ROOT_DIR"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 was not found. Install it with your package manager (e.g. sudo apt install python3 python3-venv python3-tk)."
    exit 1
fi

if ! python3 -c "import tkinter" >/dev/null 2>&1; then
    echo "[ERROR] Python Tkinter is not installed."
    echo "On Ubuntu/Debian run: sudo apt install python3-tk python3-venv"
    echo "On Fedora run:        sudo dnf install python3-tkinter"
    exit 1
fi

echo "[1/3] Creating local Python environment (.venv)..."
if [ ! -x "$ROOT_DIR/.venv/bin/python" ]; then
    python3 -m venv "$ROOT_DIR/.venv"
else
    echo "      .venv already exists. Skipping creation."
fi

echo "[2/3] Upgrading pip..."
"$ROOT_DIR/.venv/bin/python" -m pip install --upgrade pip --quiet

echo "[3/3] Installing required libraries from requirements.txt..."
"$ROOT_DIR/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"

echo ""
echo "=================================================="
echo "  Setup Complete!"
echo "  Run './scripts/linux/2_run_hisnvault.sh' to open HisnVault."
echo "=================================================="
