@echo off
setlocal EnableExtensions
title NETWATCH // PORTABLE

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
set "DATA=%ROOT%\portable-data"
set "USERDATA=%DATA%\NetWatch"

if not exist "%ROOT%\NetWatch.exe" (
    echo [ERROR] NetWatch.exe is missing. Use the complete release ZIP, not this script alone.
    pause
    exit /b 1
)

if not exist "%USERDATA%\settings.json" (
    echo [NETWATCH Portable] First run: creating portable profile...
    if not exist "%ROOT%\portable-seed\NetWatch\settings.json" (
        echo [ERROR] Portable seed data is missing. Extract the complete release ZIP again.
        pause
        exit /b 1
    )
    robocopy "%ROOT%\portable-seed\NetWatch" "%USERDATA%" /E /COPY:DAT /R:1 /W:1 /NFL /NDL /NJH /NJS /NP >nul
    if errorlevel 8 (
        echo [ERROR] Could not write portable-data. Move this folder to a writable local disk and retry.
        pause
        exit /b 1
    )
)

if not exist "%DATA%\LocalAppData" mkdir "%DATA%\LocalAppData" >nul 2>nul
if not exist "%DATA%\Temp" mkdir "%DATA%\Temp" >nul 2>nul

rem Keep every writable path inside this folder for the launched app and its children.
set "APPDATA=%DATA%"
set "LOCALAPPDATA=%DATA%\LocalAppData"
set "TEMP=%DATA%\Temp"
set "TMP=%DATA%\Temp"
set "EDEX_PORTABLE_ROOT=%ROOT%"
set "EDEX_NETWATCH_AUTORUN=1"
set "ELECTRON_RUN_AS_NODE="

rem Public builds do not redistribute Wireshark or Npcap. Locate a system install.
set "TSHARK="
set "WSGUI="
if defined EDEX_NETOPS_TSHARK if exist "%EDEX_NETOPS_TSHARK%" set "TSHARK=%EDEX_NETOPS_TSHARK%"
if defined EDEX_NETOPS_WIRESHARK if exist "%EDEX_NETOPS_WIRESHARK%" set "WSGUI=%EDEX_NETOPS_WIRESHARK%"
if not defined TSHARK if exist "%ProgramFiles%\Wireshark\tshark.exe" set "TSHARK=%ProgramFiles%\Wireshark\tshark.exe"
if not defined WSGUI if exist "%ProgramFiles%\Wireshark\Wireshark.exe" set "WSGUI=%ProgramFiles%\Wireshark\Wireshark.exe"
if not defined TSHARK if exist "%LOCALAPPDATA%\Programs\Wireshark\tshark.exe" set "TSHARK=%LOCALAPPDATA%\Programs\Wireshark\tshark.exe"
if not defined WSGUI if exist "%LOCALAPPDATA%\Programs\Wireshark\Wireshark.exe" set "WSGUI=%LOCALAPPDATA%\Programs\Wireshark\Wireshark.exe"
for /f "delims=" %%I in ('where.exe tshark.exe 2^>nul') do if not defined TSHARK set "TSHARK=%%I"
for /f "delims=" %%I in ('where.exe Wireshark.exe 2^>nul') do if not defined WSGUI set "WSGUI=%%I"

if defined TSHARK set "EDEX_NETOPS_TSHARK=%TSHARK%"
if not defined TSHARK set "EDEX_NETOPS_TSHARK="
if defined WSGUI set "EDEX_NETOPS_WIRESHARK=%WSGUI%"
if not defined WSGUI set "EDEX_NETOPS_WIRESHARK="

if not defined TSHARK (
    echo.
    echo [NETWATCH] Wireshark/TShark was not found.
    echo            Install Wireshark first: https://www.wireshark.org/download.html
    echo            During setup, keep the Npcap option enabled for live packet capture.
    echo            The UI can still open, but the packet HUD needs TShark.
    echo.
    pause
)

rem Check only. This launcher never installs or redistributes Npcap.
set "EDEX_NETWATCH_SKIP_AUTOENSURE=1"
if exist "%ROOT%\tools\Ensure-Npcap.ps1" powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\tools\Ensure-Npcap.ps1"

start "" /D "%ROOT%" "%ROOT%\NetWatch.exe"
if errorlevel 1 (
    echo [ERROR] NetWatch could not be started.
    pause
    exit /b 1
)

endlocal
exit /b 0
