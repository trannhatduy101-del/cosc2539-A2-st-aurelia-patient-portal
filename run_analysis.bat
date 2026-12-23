@echo off
REM Runs the three analyses (layer sweep, payload variants, timing). Takes about 4 minutes.
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  py -3 -m venv venv
  venv\Scripts\python -m pip install -r requirements.txt
)
venv\Scripts\python -m pip install -q -r requirements-analysis.txt
venv\Scripts\python analysis\layer_sweep.py
venv\Scripts\python analysis\variants.py
venv\Scripts\python analysis\timing.py
pause
