@echo off
setlocal
cd /d "%~dp0\.."
if not exist ".venv\Scripts\python.exe" (
  echo Missing Python environment. Run scripts\setup-netguard.bat first.
  pause
  exit /b 1
)
rem Isolated testing environment. Do not change, delete or reset the normal results folder.
set "NETGUARD_DATA_DIR=%CD%\results\acceptance-workspace"
echo.
echo NetGuard - isolated end-to-end test workspace
echo Local URL: http://127.0.0.1:8766
echo Test data: results\acceptance-workspace
echo Your regular results\ databases will not be touched.
echo Stop any other NetGuard monitoring sessions before network testing.
echo.
if not exist "%NETGUARD_DATA_DIR%\web_auth.sqlite3" goto setup_admin
if not exist "%NETGUARD_DATA_DIR%\.admin-ready" goto setup_admin
goto start_test

:setup_admin
echo First test run: create a NEW admin password for the isolated workspace.
".venv\Scripts\python.exe" -m netguard.web create-admin --username admin
if errorlevel 1 (
  echo Admin setup was interrupted. Run this script again.
  pause
  exit /b 1
)
echo ready>"%NETGUARD_DATA_DIR%\.admin-ready"

:start_test
echo Starting the isolated NetGuard workspace...
echo Keep this window open during the physical tests.
".venv\Scripts\python.exe" -m netguard.web run --port 8766 --interval 10
if errorlevel 1 echo NetGuard isolated test stopped due to an error.
pause
