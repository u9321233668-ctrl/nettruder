@echo off
setlocal
cd /d "%~dp0"
rem If this host has already refused the console -> PowerShell spawn, the
rem console cannot start the engine by itself. Start the visible user-space
rem agent first; the console then queues each request to it. The agent is not
rem a service and stops when its window is closed.
set "NT_ROOT=%LOCALAPPDATA%\NetTruder"
if exist "%NT_ROOT%\state\launch-blocked.txt" (
  start "NetTruder engine agent" cmd /c ""%~dp0NetTruder-Agent.cmd""
  timeout /t 2 /nobreak >nul
)
start "" mshta.exe "%~dp0NetTruder.hta"
exit /b 0
