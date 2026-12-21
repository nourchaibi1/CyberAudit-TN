@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0.venv\Scripts\cyberaudit.exe" (
    echo CyberAudit-TN is not installed. See README.md for local setup.
    echo Installation requise. Consultez README.md.
    pause
    exit /b 1
)
"%~dp0.venv\Scripts\cyberaudit.exe" gui
if errorlevel 1 (
    echo Startup failed. Close the other instance or check the local installation.
    echo Echec du demarrage. Verifiez le port et l'installation locale.
    pause
    exit /b 1
)
