@echo off
setlocal
cd /d "%~dp0"
echo.
echo ================================================
echo      NetGuard Cloud Agent - Windows
echo ================================================
echo This agent scans only the local authorized LAN.
echo Device IP and MAC observations are uploaded
echo over HTTPS to your private NetGuard workspace.
echo.
where py >nul 2>&1
if errorlevel 1 (
 echo Python is missing. Install Python 3.11+ from:
 echo https://www.python.org/downloads/
 pause
 exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
 py -3 -m venv .venv
 if errorlevel 1 (echo Failed to create virtual environment.& pause& exit /b 1)
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements-agent.txt
if errorlevel 1 (echo Dependency installation failed.& pause& exit /b 1)
echo.
echo Npcap is needed for Scapy on Windows:
echo https://npcap.com/
echo.
echo Create account and Agent Key on the website:
start "" "https://netguard-client-preview.vercel.app/"
".venv\Scripts\python.exe" cloud_agent.py
echo.
echo NetGuard Agent exited.
pause
