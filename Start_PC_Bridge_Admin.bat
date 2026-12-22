@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
chcp 65001 >nul
title AI Work — Мост ПК (Администратор)
cd /d "%~dp0"

echo ========================================================
echo   AI Work — Мост ПК: запуск с правами администратора
echo   Windows покажет запрос UAC. Без подтверждения запуск
echo   с правами администратора невозможен.
echo ========================================================
echo.

set "PC_BRIDGE_DIR=%~dp0"

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$bat = Join-Path $env:PC_BRIDGE_DIR 'Start_PC_Bridge.bat'; if (-not (Test-Path -LiteralPath $bat)) { Write-Error 'Start_PC_Bridge.bat not found.'; exit 1 }; try { Start-Process -FilePath $bat -WorkingDirectory $env:PC_BRIDGE_DIR -Verb RunAs } catch { Write-Error $_; exit 1 }"

if errorlevel 1 (
    echo.
    echo [Ошибка] Запуск от администратора отменён или Start_PC_Bridge.bat не найден.
    echo.
    pause
    exit /b 1
)

endlocal
exit /b 0
