@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
set APP_URL=http://localhost:4173
.venv\Scripts\python.exe launch.py
pause
