@echo off
REM Runs every attack against both modes. Add --attach if start_servers.bat is already running.
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  py -3 -m venv venv
  venv\Scripts\python -m pip install -r requirements.txt
)
venv\Scripts\python attacks.py %*
pause
