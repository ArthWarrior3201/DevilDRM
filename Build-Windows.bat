@echo off
cd /d "%~dp0"
python -m venv .venv
if errorlevel 1 goto fail
.venv\Scripts\python -m pip install -r requirements.txt
if errorlevel 1 goto fail
.venv\Scripts\python -m unittest discover -s tests -v
if errorlevel 1 goto fail
echo DevilDRM SDK ready. See README.md for publisher configuration.
pause
exit /b 0
:fail
echo Setup or tests failed.
pause
exit /b 1
