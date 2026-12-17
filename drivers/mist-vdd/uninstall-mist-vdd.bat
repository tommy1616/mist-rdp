@echo off
setlocal
cd /d "%~dp0"

:: Auto-elevate via UAC if not Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges to uninstall MistVDD...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs -Wait"
    exit /b %errorlevel%
)

echo ============================================================
echo   MistStream Virtual Display Driver (MistVDD) Uninstaller
echo ============================================================
echo.

"%~dp0mist_vdd_setup.exe" uninstall
set RC=%errorlevel%

echo.
if %RC%==0 (
    echo [OK] MistVDD completely removed!
) else (
    echo [WARN] Uninstaller exited with code %RC%.
)
echo.
pause
exit /b %RC%
