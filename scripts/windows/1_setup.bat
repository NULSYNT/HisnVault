@echo off
setlocal EnableDelayedExpansion
title HisnVault - Windows Setup

for %%I in ("%~dp0..\..") do set "ROOT_DIR=%%~fI"
cd /d "%ROOT_DIR%"

echo ==================================================
echo   HisnVault - First-Time Setup (Windows)
echo ==================================================
echo Project folder: "%ROOT_DIR%"
echo.

:: Detect Python (supports both 'python' and Windows 'py -3' launcher)
set "PY_CMD="
where python >nul 2>&1
if %errorlevel%==0 (
    python --version >nul 2>&1
    if !errorlevel!==0 set "PY_CMD=python"
)
if not defined PY_CMD (
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3 --version >nul 2>&1
        if !errorlevel!==0 set "PY_CMD=py -3"
    )
)

if not defined PY_CMD (
    echo [ERROR] Python 3 was not found on this PC.
    echo.
    echo Please install Python from https://www.python.org/downloads/
    echo IMPORTANT: Check "Add python.exe to PATH" during installation.
    echo.
    pause
    exit /b 1
)

echo [1/3] Creating local Python environment (.venv)...
if not exist "%ROOT_DIR%\.venv\Scripts\python.exe" (
    %PY_CMD% -m venv "%ROOT_DIR%\.venv"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
) else (
    echo       .venv already exists. Skipping creation.
)

echo [2/3] Upgrading pip...
"%ROOT_DIR%\.venv\Scripts\python.exe" -m pip install --upgrade pip --quiet

echo [3/3] Installing required libraries from requirements.txt...
"%ROOT_DIR%\.venv\Scripts\pip.exe" install -r "%ROOT_DIR%\requirements.txt"
if errorlevel 1 (
    echo.
    echo [ERROR] Failed to install dependencies. Check your internet connection and try again.
    pause
    exit /b 1
)

echo.
echo ==================================================
echo   Setup Complete!
echo   Double-click "2_run_hisnvault.bat" to open HisnVault.
echo ==================================================
pause
