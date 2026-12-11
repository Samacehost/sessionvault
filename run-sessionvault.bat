@echo off
setlocal EnableDelayedExpansion

title SessionVault Launcher

:: Determine current directory without trailing slash
set "EXT_DIR=%~dp0"
if "%EXT_DIR:~-1%"=="\" set "EXT_DIR=%EXT_DIR:~0,-1%"

echo ========================================================
echo               SessionVault Chrome Launcher
echo ========================================================
echo.
echo Extension Location: "%EXT_DIR%"
echo.

:: Detect Chrome Executable Path
set "CHROME_EXE="

if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
    set "CHROME_EXE=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
) else if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" (
    set "CHROME_EXE=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
) else if exist "%LocalAppData%\Google\Chrome\Application\chrome.exe" (
    set "CHROME_EXE=%LocalAppData%\Google\Chrome\Application\chrome.exe"
)

:: Priority 1: Passed as parameter (e.g. run-sessionvault.bat https://domain.com)
set "TARGET_URL=%~1"

:: Priority 2: Read from url.txt if present
if "%TARGET_URL%"=="" (
    if exist "%EXT_DIR%\url.txt" (
        set /p TARGET_URL=<"%EXT_DIR%\url.txt"
    )
)

:: Priority 3: Fallback default domain
if "%TARGET_URL%"=="" (
    set "TARGET_URL=https://invite.swiftvtu.com"
)

echo Target Invitation URL: %TARGET_URL%
echo.

:: Check if Chrome is currently running and restart it cleanly to load the extension
tasklist /FI "IMAGENAME eq chrome.exe" 2>NUL | find /I /N "chrome.exe">NUL
if "%ERRORLEVEL%"=="0" (
    echo Existing Chrome processes detected.
    echo Restarting Chrome to ensure SessionVault loads cleanly...
    taskkill /F /IM chrome.exe >nul 2>&1
    timeout /t 2 /nobreak >nul
)

echo Launching Google Chrome with SessionVault enabled...
echo.

if defined CHROME_EXE (
    start "" "%CHROME_EXE%" --load-extension="%EXT_DIR%" "%TARGET_URL%"
) else (
    start "" chrome.exe --load-extension="%EXT_DIR%" "%TARGET_URL%"
)

echo Done! Chrome should now be open with SessionVault loaded.
timeout /t 3 >nul
exit
