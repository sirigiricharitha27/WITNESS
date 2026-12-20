@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
echo Installing required packages...
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo.
echo Starting WITNESS at http://127.0.0.1:5000
.venv\Scripts\python.exe api\app.py
pause
exit /b 0
:failed
echo.
echo Setup failed. Check Python 3.10+ and your internet connection, then try again.
pause
exit /b 1
