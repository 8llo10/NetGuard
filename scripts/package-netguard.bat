@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0package-netguard.ps1"
if errorlevel 1 (
  echo.
  echo Delivery ZIP was not created. Check the message above.
  pause
  exit /b 1
)
echo.
echo Export completed. The ZIP is next to your NetGuard project folder.
pause
