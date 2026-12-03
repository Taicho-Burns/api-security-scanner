@echo off
rem =========================================================================
rem  API Security Scanner - one-click demo for Windows.
rem
rem  Double-click this file. The first time, it installs the Python packages
rem  the project needs. Then it starts the whole demo in this one window:
rem  two test APIs, the dashboard and an agent, and opens your browser,
rem  already logged in. Close this window to stop everything.
rem =========================================================================
setlocal

rem Work in the folder this file is in, wherever it was started from.
cd /d "%~dp0"
title API Security Scanner - demo

rem Find Python: "python" on most PCs, "py" (the Python launcher) on others.
set "PY="
python --version >nul 2>&1 && set "PY=python"
if not defined PY (
  py -3 --version >nul 2>&1 && set "PY=py -3"
)
if not defined PY (
  echo Python was not found.
  echo Install Python 3.10 or newer from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" during setup, then double-click this file again.
  echo.
  pause
  exit /b 1
)

rem Install the packages only when one of them is missing, so later starts are quick.
%PY% -c "import flask, sqlalchemy, dns.resolver, yaml, requests" >nul 2>&1
if errorlevel 1 (
  echo Installing the required Python packages - first run only, this takes a minute...
  %PY% -m pip install -r requirements.txt
  if errorlevel 1 (
    echo.
    echo Installing the packages failed. Check the internet connection and try again.
    pause
    exit /b 1
  )
)

rem Start the demo. It keeps running until this window is closed or Ctrl+C is pressed.
%PY% -m demo

rem Keep the window open afterwards, so the last messages stay readable.
echo.
pause
