@echo off
rem NetTruder engine agent - start once, then use the console normally.
rem The console cannot start PowerShell on this host; this user-started agent
rem runs each saved request in a normal user context. Ctrl+C or
rem "NetTruder-Agent.cmd -Stop" stops it. It installs nothing and starts nothing
rem automatically.
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetTruder-Agent.ps1" %*
exit /b %ERRORLEVEL%
