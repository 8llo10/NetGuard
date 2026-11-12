@echo off
setlocal
cd /d "%~dp0"
echo.
echo NetGuard - Real LAN Test - Windows
echo ---------------------------------
echo This runs ONLY on this PC, at http://127.0.0.1:17888
echo It never uploads scanned IP/MAC addresses to the Internet.
echo.
where py >nul 2>&1
if errorlevel 1 (
  echo ERROR: Install Python 3.11 or newer from https://www.python.org/downloads/
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 (echo Could not create Python environment.& pause& exit /b 1)
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements-agent.txt
if errorlevel 1 (echo Installation failed. Check your Internet connection.& pause& exit /b 1)
echo.
echo IMPORTANT: Npcap must also be installed from https://npcap.com/
echo If first scan fails, install Npcap and restart this window.
echo.
echo Opening local NetGuard. Keep this terminal open.
start "" "http://127.0.0.1:17888/"
".venv\Scripts\python.exe" agent.py
pause
