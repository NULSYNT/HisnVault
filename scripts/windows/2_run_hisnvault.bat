@echo off
setlocal
title HisnVault

for %%I in ("%~dp0..\..") do set "ROOT_DIR=%%~fI"
set "VENV_PYW=%ROOT_DIR%\.venv\Scripts\pythonw.exe"
set "VENV_PY=%ROOT_DIR%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" (
    echo [INFO] HisnVault is not set up yet.
    echo Please double-click "1_setup.bat" first to install required files.
    echo.
    pause
    exit /b 1
)

cd /d "%ROOT_DIR%"
if exist "%VENV_PYW%" (
    start "" "%VENV_PYW%" "%ROOT_DIR%\main.py"
) else (
    start "" "%VENV_PY%" "%ROOT_DIR%\main.py"
)
exit /b 0
