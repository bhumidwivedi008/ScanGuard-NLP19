@echo off
cd /d %~dp0
call venv\Scripts\activate
pip install -r requirements-deep.txt
python train_bigru.py
pause
