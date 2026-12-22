@echo off
setlocal EnableDelayedExpansion
set "NoDefaultCurrentDirectoryInExePath=1"
chcp 65001 >nul
title AI Work — Мост ПК
cd /d "%~dp0"

echo ========================================================
echo   AI Work — Мост ПК ^(Windows 10 / 11^)
echo   Подсказка: если телефон не подключается по Wi-Fi,
echo   запустите Fix_Windows_Firewall.bat ^(откроет порты 8765/8766/8767^).
echo ========================================================
echo.

set "PY_CMD="
set "PY_ARGS="

call :find_python

if not defined PY_CMD (
    echo [Настройка] Python 3 не найден на этом компьютере.
    where winget >nul 2>&1
    if not errorlevel 1 (
        echo Пытаемся автоматически установить Python 3.12 через winget...
        winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
        call :find_python
    )
)

if not defined PY_CMD (
    echo.
    echo [Ошибка] Не найден Python 3.
    echo Скачайте и установите Python 3 с официального сайта:
    echo   https://www.python.org/downloads/windows/
    echo При установке обязательно поставьте галочку "Add python.exe to PATH".
    echo После установки снова запустите Start_PC_Bridge.bat.
    echo.
    pause
    exit /b 1
)

echo Найден Python: %PY_CMD% %PY_ARGS%

"!PY_CMD!" !PY_ARGS! -c "import aiohttp, PIL, cryptography" >nul 2>&1
if errorlevel 1 (
    echo.
    echo [Настройка] Не хватает библиотек aiohttp / Pillow / cryptography — устанавливаем автоматически...
    "!PY_CMD!" !PY_ARGS! -m pip install --user aiohttp Pillow cryptography
    "!PY_CMD!" !PY_ARGS! -c "import aiohttp, PIL" >nul 2>&1
    if errorlevel 1 (
        echo.
        echo [Ошибка] Не удалось автоматически установить aiohttp и Pillow.
        echo Проверьте подключение к интернету и выполните вручную:
        echo   "!PY_CMD!" !PY_ARGS! -m pip install --user aiohttp Pillow cryptography
        echo.
        pause
        exit /b 1
    )
)

echo Запуск AI Work — Мост ПК...
"%PY_CMD%" %PY_ARGS% "%~dp0pc_bridge_server.py" %*
set "BRIDGE_EXIT=%errorlevel%"
if not "%BRIDGE_EXIT%"=="0" (
    echo.
    echo [Ошибка] Мост ПК завершился с ошибкой ^(код %BRIDGE_EXIT%^).
    pause
    exit /b %BRIDGE_EXIT%
)

endlocal
exit /b 0

:find_python
if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
    call :try_python "%LOCALAPPDATA%\Python\bin\python.exe"
)
if not defined PY_CMD (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%~D\python.exe" call :try_python "%%~D\python.exe"
    )
)
if not defined PY_CMD (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        if exist "%%~D\python.exe" call :try_python "%%~D\python.exe"
    )
)
if not defined PY_CMD (
    where py >nul 2>&1
    if not errorlevel 1 call :try_python "py" "-3"
)
if not defined PY_CMD (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        call :try_python "%%~P"
    )
)
if not defined PY_CMD (
    for /f "delims=" %%P in ('where python3 2^>nul') do (
        call :try_python "%%~P"
    )
)
exit /b 0

:try_python
if defined PY_CMD exit /b 0
set "CAND=%~1"
set "CAND_ARG=%~2"
if "%CAND%"=="" exit /b 1
echo "%CAND%" | findstr /i "WindowsApps" >nul 2>&1
if not errorlevel 1 exit /b 1
if "%CAND_ARG%"=="" (
    "%CAND%" -c "import sys; raise SystemExit(0 if sys.version_info.major>=3 else 1)" >nul 2>&1
) else (
    "%CAND%" %CAND_ARG% -c "import sys; raise SystemExit(0 if sys.version_info.major>=3 else 1)" >nul 2>&1
)
if not errorlevel 1 (
    set "PY_CMD=%CAND%"
    set "PY_ARGS=%CAND_ARG%"
    exit /b 0
)
exit /b 1
