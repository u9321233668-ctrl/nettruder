@echo off
rem NetTruder - start the newest saved request.
rem
rem Use this after the console reports:
rem   Engine launch blocked ...
rem The console writes the request before it tries to launch, so that request is
rem already on disk. This helper starts it in your normal user context and prints
rem its events. It does not disable or route around any security control: mshta
rem does not start PowerShell, you do.
rem
rem   NetTruder-Resume.cmd                 newest saved request
rem   NetTruder-Resume.cmd "path\req.json" a specific request
rem   NetTruder-Resume.cmd -list           show saved requests, newest first
setlocal EnableExtensions
set "RC=0"
set "RUNS=%LOCALAPPDATA%\NetTruder\runs"
set "ROOT=%~dp0"
set "ENGINE=%ROOT%engine\NetTruder.ps1"
set "REQ="

if /i "%~1"=="-list" goto :list

if not exist "%ENGINE%" (
  echo [x] Engine not found: "%ENGINE%"
  set "RC=2"
  goto :end
)
if not exist "%RUNS%" (
  echo [x] No saved requests yet. Click an action in NetTruder, then run this again.
  set "RC=2"
  goto :end
)

if not "%~1"=="" (
  set "REQ=%~1"
  if not exist "%REQ%" (
    echo [x] Request not found: "%REQ%"
    set "RC=2"
    goto :end
  )
  goto :run
)

for /f "delims=" %%F in ('dir /b /a-d /o-d "%RUNS%\*.request.json" 2^>nul') do (
  if not defined REQ set "REQ=%RUNS%\%%F"
)
if not defined REQ (
  echo [x] No saved request found. Click an action in NetTruder, then run this again.
  set "RC=2"
  goto :end
)

:run
echo Starting saved request:
echo   "%REQ%"
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%" -RequestFile "%REQ%"
set "RC=%ERRORLEVEL%"
echo.
echo Engine exit code: %RC%
set "EVT=%REQ:.request.json=.events.ndjson%"
if exist "%EVT%" (
  echo.
  echo --- events ---
  type "%EVT%"
) else (
  echo.
  echo No events file at: "%EVT%"
)
goto :end

:list
echo Saved requests, newest first:
for /f "delims=" %%F in ('dir /b /a-d /o-d "%RUNS%\*.request.json" 2^>nul') do echo   %%~nF
goto :end

:end
if defined NETTRUDER_NOPAUSE exit /b %RC%
echo "%cmdcmdline%" | find /i "%~nx0" >nul && pause
exit /b %RC%
