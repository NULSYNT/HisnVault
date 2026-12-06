#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "=================================================="
echo "  HisnVault - Update Checker (macOS)"
echo "=================================================="
echo ""

UPDATES_FOUND=0
GIT_UPDATES=0

# 1. Check Git repository updates (if cloned from GitHub)
if [ -d "$ROOT_DIR/.git" ] && command -v git >/dev/null 2>&1; then
    echo "Checking for HisnVault application updates..."
    if git fetch origin >/dev/null 2>&1; then
        GIT_UPDATES="$(git rev-list --count HEAD..@{u} 2>/dev/null || echo 0)"
        if [ "$GIT_UPDATES" -gt 0 ]; then
            UPDATES_FOUND=1
            echo ""
            echo "[UPDATE AVAILABLE] $GIT_UPDATES new update(s) found:"
            git log --oneline HEAD..@{u}
        else
            echo "[OK] Application code is up to date."
        fi
    else
        echo "[WARN] Could not reach the remote repository (check internet connection)."
    fi
else
    echo "[INFO] Not a Git clone - skipping app code remote check."
fi

# 2. Check installed Python library updates
echo ""
if [ -x "$ROOT_DIR/.venv/bin/pip" ]; then
    echo "Checking installed libraries for updates..."
    OUTDATED="$("$ROOT_DIR/.venv/bin/pip" list --outdated --format=columns 2>/dev/null || true)"
    if [ -n "$OUTDATED" ]; then
        UPDATES_FOUND=1
        echo ""
        echo "[LIBRARY UPDATES AVAILABLE]:"
        echo "$OUTDATED"
    else
        echo "[OK] All installed libraries are up to date."
    fi
else
    echo "[WARN] .venv not found. Run '1_setup.command' first."
fi

echo ""
if [ "$UPDATES_FOUND" -eq 0 ]; then
    echo "Everything is already up to date!"
    read -r -p "Press Enter to close..."
    exit 0
fi

read -r -p "Updates are available. Do you want to update now? [y/N]: " CHOICE
case "$CHOICE" in
    y|Y|yes|YES)
        if [ "$GIT_UPDATES" -gt 0 ]; then
            echo ""
            echo "Applying application updates (your local hisnvault.db is safe)..."
            git pull --ff-only
        fi
        if [ -x "$ROOT_DIR/.venv/bin/pip" ]; then
            echo ""
            echo "Updating Python libraries..."
            "$ROOT_DIR/.venv/bin/pip" install --upgrade -r "$ROOT_DIR/requirements.txt"
        fi
        echo ""
        echo "=================================================="
        echo "  HisnVault has been updated successfully!"
        echo "=================================================="
        ;;
    *)
        echo "Update skipped."
        ;;
esac
read -r -p "Press Enter to close..."
