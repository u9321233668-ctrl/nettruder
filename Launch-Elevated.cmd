@echo off
setlocal
rem NetTruder - elevated launcher. Block (firewall) actions need administrator.
net session >nul 2>&1
if %errorlevel%==0 goto run
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b 0
:run
cd /d "%~dp0"
rem Same fallback as Launch.cmd, but here the agent inherits the elevated token
rem so block actions can work. Close an already-running standard agent first.
set "NT_ROOT=%LOCALAPPDATA%\NetTruder"
if exist "%NT_ROOT%\state\launch-blocked.txt" (
  start "NetTruder engine agent" cmd /c ""%~dp0NetTruder-Agent.cmd""
  timeout /t 2 /nobreak >nul
)
start "" mshta.exe "%~dp0NetTruder.hta"
exit /b 0
