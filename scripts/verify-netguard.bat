@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\python.exe" (
  echo Missing Python environment. Run scripts\setup-netguard.bat first.
  exit /b 1
)
if not exist "results\acceptance-workspace" mkdir "results\acceptance-workspace"
set "NETGUARD_DATA_DIR=%CD%\results\acceptance-workspace"
set "NETGUARD_DESKTOP_ALERTS=0"
set "NETGUARD_SMTP_HOST="
set "NETGUARD_TELEGRAM_TOKEN="
set "NETGUARD_TELEGRAM_CHAT_ID="
set "REPORT=%NETGUARD_DATA_DIR%\automated-verification.txt"
echo NetGuard automated verification > "%REPORT%"
git rev-parse HEAD >> "%REPORT%" 2>&1
".venv\Scripts\python.exe" --version >> "%REPORT%" 2>&1
echo [1/3] Python syntax...
".venv\Scripts\python.exe" -m compileall -q netguard scanner tests >> "%REPORT%" 2>&1
if errorlevel 1 goto failed
echo [2/3] Browser JavaScript syntax...
where node >nul 2>&1
if errorlevel 1 (
  echo SKIPPED: Node.js not installed. JavaScript syntax must be checked separately. >> "%REPORT%"
  set "JS_SKIPPED=1"
) else (
  for %%f in (app.js i18n.js ux-live.js) do (
    node --check "netguard\web\static\js\%%f" >> "%REPORT%" 2>&1
    if errorlevel 1 goto failed
  )
)
echo [3/3] Unit and integration tests...
".venv\Scripts\python.exe" -m unittest discover -s tests -v >> "%REPORT%" 2>&1
if errorlevel 1 goto failed
if defined JS_SKIPPED (
  echo PARTIAL: Python checks passed; JavaScript check was skipped. >> "%REPORT%"
  type "%REPORT%"
  exit /b 2
)
echo PASS: automated checks only. Physical Windows and network testing still required. >> "%REPORT%"
type "%REPORT%"
exit /b 0
:failed
echo FAIL: do not approve this build for delivery. >> "%REPORT%"
type "%REPORT%"
exit /b 1
