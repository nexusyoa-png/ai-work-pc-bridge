@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
chcp 65001 >nul
title AI Work — Настройка Брандмауэра Windows

echo ========================================================
echo   AI Work — Открытие портов Wi-Fi в Брандмауэре Windows
echo ========================================================
echo.

:: Проверяем права администратора
"%SystemRoot%\System32\net.exe" session >nul 2>&1
if not %errorlevel%==0 (
    echo Запрашиваем права администратора ^(UAC^)...
    echo Нажмите "Да" в окне Windows, чтобы открыть порты 8765, 8766 и 8767.
    set "SCRIPT_PATH=%~f0"
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SCRIPT_PATH -Verb RunAs"
    if errorlevel 1 (
        echo.
        echo [Ошибка] Не удалось запросить права администратора.
        echo Нажмите правой кнопкой мыши по Fix_Windows_Firewall.bat и выберите
        echo "Запуск от имени администратора".
        pause
        exit /b 1
    )
    exit /b 0
)

echo Добавляем правила входящего трафика Windows Defender Firewall...
echo   - TCP 8765 ^(локальное подключение / совместимость^)
echo   - TCP 8767 ^(шифрованный TLS wss:// в Wi-Fi^)
echo   - UDP 8766 ^(автопоиск ПК в Wi-Fi^)
echo   - только для частной/доменной сети и только для python.exe
echo.

:: Правило привязано к конкретной программе: другой процесс не сможет
:: слушать эти порты через нашу брешь в файрволе (M3).
set "PY_EXE="
for /f "delims=" %%P in ('"%SystemRoot%\System32\where.exe" python 2^>nul') do (
    echo "%%P" | "%SystemRoot%\System32\findstr.exe" /i "WindowsApps" >nul 2>&1
    if errorlevel 1 (
        if not defined PY_EXE set "PY_EXE=%%P"
    )
)
if not defined PY_EXE (
    for /f "delims=" %%P in ('"%SystemRoot%\System32\where.exe" python3 2^>nul') do (
        echo "%%P" | "%SystemRoot%\System32\findstr.exe" /i "WindowsApps" >nul 2>&1
        if errorlevel 1 (
            if not defined PY_EXE set "PY_EXE=%%P"
        )
    )
)
if not defined PY_EXE (
    echo.
    echo [Ошибка] Не найден python.exe в PATH.
    echo Установите Python 3 и повторите, либо запустите Start_PC_Bridge.bat.
    pause
    exit /b 1
)

"%SystemRoot%\System32\netsh.exe" advfirewall firewall delete rule name="AI Work PC Bridge TCP 8765" >nul 2>&1
"%SystemRoot%\System32\netsh.exe" advfirewall firewall delete rule name="AI Work PC Bridge TCP 8767" >nul 2>&1
"%SystemRoot%\System32\netsh.exe" advfirewall firewall delete rule name="AI Work PC Bridge UDP 8766" >nul 2>&1

"%SystemRoot%\System32\netsh.exe" advfirewall firewall add rule name="AI Work PC Bridge TCP 8765" dir=in action=allow protocol=TCP localport=8765 program="%PY_EXE%" profile=private,domain
set "TCP_ERR=%errorlevel%"

"%SystemRoot%\System32\netsh.exe" advfirewall firewall add rule name="AI Work PC Bridge TCP 8767" dir=in action=allow protocol=TCP localport=8767 program="%PY_EXE%" profile=private,domain
set "TLS_ERR=%errorlevel%"

"%SystemRoot%\System32\netsh.exe" advfirewall firewall add rule name="AI Work PC Bridge UDP 8766" dir=in action=allow protocol=UDP localport=8766 program="%PY_EXE%" profile=private,domain
set "UDP_ERR=%errorlevel%"

echo.
if not "%TCP_ERR%"=="0" goto :failed
if not "%TLS_ERR%"=="0" goto :failed
if not "%UDP_ERR%"=="0" goto :failed

echo ========================================================
echo   Готово! Порты 8765, 8766 и 8767 (TLS) открыты для Wi-Fi
echo ========================================================
echo.
echo Теперь запустите Start_PC_Bridge.bat и подключитесь с телефона.
echo Совет: убедитесь, что телефон и ПК подключены к одной сети Wi-Fi.
echo.
pause
exit /b 0

:failed
echo ========================================================
echo   [Ошибка] Не удалось добавить правила Брандмауэра.
echo ========================================================
echo Код TCP: %TCP_ERR%, код TLS: %TLS_ERR%, код UDP: %UDP_ERR%.
echo Попробуйте запустить файл правой кнопкой мыши -^>
echo "Запуск от имени администратора".
echo.
pause
exit /b 1
