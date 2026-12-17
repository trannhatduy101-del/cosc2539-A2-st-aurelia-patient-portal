@echo off
REM Opens two windows: vulnerable portal on 5001, secure portal on 5002 (watch its security alerts live).
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  py -3 -m venv venv
  venv\Scripts\python -m pip install -r requirements.txt
)
start "VULNERABLE portal :5001" cmd /k venv\Scripts\python app.py --mode vulnerable --port 5001
start "SECURE portal :5002" cmd /k venv\Scripts\python app.py --mode secure --port 5002
echo Open http://127.0.0.1:5001 and http://127.0.0.1:5002
