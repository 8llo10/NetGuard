@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\python.exe" (
  echo Please run scripts\setup-netguard.bat first.
  pause
  exit /b 1
)
echo Starting NetGuard locally at http://127.0.0.1:5000
echo Keep this window open while monitoring.
".venv\Scripts\python.exe" -m netguard.web run --interval 90
if errorlevel 1 echo NetGuard stopped due to an error.
pause
