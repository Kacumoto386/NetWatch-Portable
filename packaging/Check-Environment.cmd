@echo off
setlocal
title NetWatch Portable - Environment Check
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Check-Environment.ps1"
echo.
pause
endlocal
