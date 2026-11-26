@echo off
cd /d "%~dp0"

if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" main.py --ui qt %*
) else if exist "..\venv\Scripts\python.exe" (
    "..\venv\Scripts\python.exe" main.py --ui qt %*
) else (
    python main.py --ui qt %*
)

if errorlevel 1 (
    echo.
    echo [ERROR] Home-NIDS v3.0 (Qt 6) exited with an error.
    pause
)
