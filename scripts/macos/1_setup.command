#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "=================================================="
echo "  HisnVault - First-Time Setup (macOS)"
echo "=================================================="
echo "Project folder: $ROOT_DIR"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Python 3 was not found on this Mac."
    echo "Please install Python 3 from https://www.python.org/downloads/ (or via Homebrew: brew install python python-tk)"
    read -r -p "Press Enter to close..."
    exit 1
fi

if ! python3 -c "import tkinter" >/dev/null 2>&1; then
    echo "[WARN] Python Tkinter support is missing."
    echo "If you use Homebrew Python, run: brew install python-tk"
    echo "Or install the official macOS installer from https://www.python.org/downloads/"
    read -r -p "Press Enter to close..."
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
echo "  Double-click '2_run_hisnvault.command' to open HisnVault."
echo "=================================================="
read -r -p "Press Enter to close..."
