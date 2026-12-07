@echo off
rem NetTruder CLI launcher - runs the engine without mshta or Windows Script Host.
rem Use this when the endpoint refuses the UI's mshta -> powershell launch.
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetTruder-CLI.ps1" %*
exit /b %ERRORLEVEL%
