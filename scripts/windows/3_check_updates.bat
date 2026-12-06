@echo off
setlocal EnableDelayedExpansion
title HisnVault - Update Checker

for %%I in ("%~dp0..\..") do set "ROOT_DIR=%%~fI"
cd /d "%ROOT_DIR%"

echo ==================================================
echo   HisnVault - Update Checker (Windows)
echo ==================================================
echo.

set "UPDATES_FOUND=0"
set "GIT_UPDATES=0"
set "PIP_UPDATES=0"

:: 1. Check Git repository updates (if cloned from GitHub)
if exist "%ROOT_DIR%\.git" (
    where git >nul 2>&1
    if !errorlevel!==0 (
        echo Checking for HisnVault application updates...
        git fetch origin >nul 2>&1
        if !errorlevel!==0 (
            for /f %%C in ('git rev-list --count HEAD..@{u} 2^>nul') do set "GIT_UPDATES=%%C"
            if !GIT_UPDATES! GTR 0 (
                set "UPDATES_FOUND=1"
                echo.
                echo [UPDATE AVAILABLE] !GIT_UPDATES! new update^(s^) found:
                git log --oneline HEAD..@{u}
            ) else (
                echo [OK] Application code is up to date.
            )
        ) else (
            echo [WARN] Could not reach the remote repository ^(check internet connection^).
        )
    )
) else (
    echo [INFO] Not a Git clone - skipping app code remote check.
)

:: 2. Check installed Python dependency updates
echo.
if exist "%ROOT_DIR%\.venv\Scripts\pip.exe" (
    echo Checking installed libraries for updates...
    "%ROOT_DIR%\.venv\Scripts\pip.exe" list --outdated --format=columns > "%TEMP%\hisnvault_outdated.txt" 2>nul
    for %%A in ("%TEMP%\hisnvault_outdated.txt") do set "OUT_SIZE=%%~zA"
    if !OUT_SIZE! GTR 0 (
        set "PIP_UPDATES=1"
        set "UPDATES_FOUND=1"
        echo.
        echo [LIBRARY UPDATES AVAILABLE]:
        type "%TEMP%\hisnvault_outdated.txt"
    ) else (
        echo [OK] All installed libraries are up to date.
    )
    del /q "%TEMP%\hisnvault_outdated.txt" >nul 2>&1
) else (
    echo [WARN] .venv not found. Run "1_setup.bat" first.
)

echo.
if "!UPDATES_FOUND!"=="0" (
    echo Everything is already up to date!
    pause
    exit /b 0
)

set /p "CHOICE=Updates are available. Do you want to update now? [Y/N]: "
if /I not "!CHOICE!"=="Y" (
    echo Update skipped.
    pause
    exit /b 0
)

if !GIT_UPDATES! GTR 0 (
    echo.
    echo Applying application updates ^(your local hisnvault.db is safe^)...
    git pull --ff-only
    if errorlevel 1 (
        echo [ERROR] Could not fast-forward update automatically. Please check local changes.
        pause
        exit /b 1
    )
)

if exist "%ROOT_DIR%\.venv\Scripts\pip.exe" (
    echo.
    echo Updating Python libraries...
    "%ROOT_DIR%\.venv\Scripts\pip.exe" install --upgrade -r "%ROOT_DIR%\requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Library update failed.
        pause
        exit /b 1
    )
)

echo.
echo ==================================================
echo   HisnVault has been updated successfully!
echo ==================================================
pause
