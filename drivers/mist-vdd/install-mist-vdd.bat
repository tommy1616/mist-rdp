@echo off
setlocal
cd /d "%~dp0"

:: Auto-elevate via UAC if not Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges to install MistVDD...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs -Wait"
    exit /b %errorlevel%
)

echo ============================================================
echo   MistStream Virtual Display Driver (MistVDD) Installer
echo   Pure User-Mode UMDF2 + IddCx 1.4 (No Test Signing needed)
echo ============================================================
echo.

if exist "%~dp0MistVdd.cer" (
    echo [1/2] Trusting local MistVDD Code Signing certificate (Code Signing EKU only)...
    certutil -addstore -f Root "%~dp0MistVdd.cer" >nul
    certutil -addstore -f TrustedPublisher "%~dp0MistVdd.cer" >nul
)

echo [2/2] Installing MistVDD driver package via SetupAPI...
"%~dp0mist_vdd_setup.exe" install "%~dp0MistVdd.inf"
set RC=%errorlevel%

echo.
if %RC%==0 (
    echo [OK] MistVDD installed successfully!
    echo MistStream Host will now automatically create a virtual display matching your Viewer window.
) else (
    echo [ERROR] Installation failed with exit code %RC%.
)
echo.
pause
exit /b %RC%
