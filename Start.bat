@echo off
rem Startet Win11-Datenschutz mit Administratorrechten und zeigt Fehler an.
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Fordere Administratorrechte an ...
    if "%~1"=="" (
        powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)
title Win11-Datenschutz
echo Starte Win11-Datenschutz ...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Win11-Datenschutz.ps1" %*
if errorlevel 1 (
    echo.
    echo *** Es ist ein Fehler aufgetreten - siehe Meldung oben. ***
    echo Bitte Fenster-Inhalt kopieren oder Screenshot machen.
    pause
)
