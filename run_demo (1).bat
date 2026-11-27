@echo off
cd /d "%~dp0"
if not exist requirements-lab.txt (
    echo Move this file into the folder that contains requirements-lab.txt
    pause
    exit /b 1
)
set "PY=%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
if not exist "%PY%" set "PY=python"

"%PY%" -c "import requests, bs4, flask" >nul 2>&1 || "%PY%" -m pip install -r requirements-lab.txt
if errorlevel 1 (
    echo Python or the packages could not be set up. Take a screenshot of this window.
    pause
    exit /b 1
)

echo Starting the practice website in a second window...
start "Practice website - close when finished" "%PY%" lab\vulnerable_app.py
timeout /t 5 /nobreak >nul

"%PY%" -m pyvulnscan http://127.0.0.1:5000 --ports 4990-5010
if errorlevel 1 (
    echo The scan failed. Take a screenshot of this window.
    pause
    exit /b 1
)
start "" reports\report.html
pause
