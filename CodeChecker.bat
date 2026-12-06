@echo off
title CodeChecker
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Node.js is required to run CodeChecker.
  echo  Opening https://nodejs.org so you can install the LTS version...
  start "" "https://nodejs.org/en/download"
  pause
  exit /b 1
)

if not exist "node_modules" (
  echo.
  echo  First-time setup: installing required packages...
  call npm.cmd install --omit=dev
  if errorlevel 1 (
    echo.
    echo  Setup failed. Check your internet connection and try again.
    pause
    exit /b 1
  )
)

echo.
echo  Starting CodeChecker... (Close this window when you are done.)
node server.js --open
if errorlevel 1 pause
