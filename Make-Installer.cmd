@echo off
title PrintBridge - Make an installer for a client
color 1F
cls
echo.
echo   =============================================================
echo      PrintBridge  -  Make an installer for a client
echo   =============================================================
echo.
echo   Type the address your client uses to open the ERP.
echo   Copy it from the top of their web browser.
echo.
echo   Examples:
echo       https://erp.clientname.com
echo       http://192.168.1.50:8080
echo       http://localhost:8080
echo.
set "ERPURL="
set /p "ERPURL=  ERP address:  "

if "%ERPURL%"=="" (
    echo.
    echo   You didn't type an address. Close this window and try again.
    echo.
    pause
    exit /b 1
)

echo.
echo   Making the installer... (this takes about a minute)
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\build.ps1" "%ERPURL%" -Open
if errorlevel 1 (
    echo.
    echo   Something went wrong - see the message above.
    echo.
    pause
    exit /b 1
)

echo.
echo   =============================================================
echo      DONE!  A folder has opened showing two new files:
echo.
echo        printbridge-setup-....exe   for Windows PCs
echo        printbridge-mac-....zip     for Macs
echo.
echo      Send your client the one for their computers.
echo      Windows: they double-click it.
echo      Mac: they open it, then double-click PrintBridge.
echo   =============================================================
echo.
pause
