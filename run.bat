@echo off
cd /d %~dp0
if not exist venv\Scripts\python.exe (
 echo Run setup.bat first, or manually create/install the environment.
 pause
 exit /b
)
call venv\Scripts\activate
python app.py
