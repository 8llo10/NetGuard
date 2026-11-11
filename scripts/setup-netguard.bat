@echo off
setlocal
cd /d "%~dp0\.."
echo.
echo  NetGuard - Windows local setup
echo  --------------------------------
if not exist ".venv\Scripts\python.exe" (
  py -m venv .venv
  if errorlevel 1 (echo Python virtual environment failed.& exit /b 1)
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (echo Dependency installation failed.& exit /b 1)
".venv\Scripts\python.exe" -m unittest discover -s tests -q
if errorlevel 1 (echo Tests failed. Do not launch until repaired.& exit /b 1)
echo.
echo Configure or reset administrator login securely:
".venv\Scripts\python.exe" -m netguard.web create-admin --username admin
if errorlevel 1 (echo Admin creation failed.& exit /b 1)
echo.
echo Setup completed. Run scripts\start-netguard.bat to launch the web app.
pause
