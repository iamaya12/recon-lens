@echo off
cd /d "%~dp0"
echo Starting Recon Lens at http://127.0.0.1:8765
python app.py
if errorlevel 1 (
  echo.
  echo Python was not found or the app failed to start.
  echo Install Python 3.10 or newer, then try again.
  pause
)
