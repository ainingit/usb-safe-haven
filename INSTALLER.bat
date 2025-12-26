@echo off
REM USB Safe Haven - Simple Installer
REM Run this file as Administrator

echo ========================================
echo USB Safe Haven - Installation
echo ========================================
echo.

REM Check for admin rights
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: This installer requires Administrator privileges.
    echo.
    echo Please right-click this file and select "Run as Administrator"
    echo.
    pause
    exit /b 1
)

echo Installing USB Safe Haven...
echo.

REM Get the directory where this batch file is located
set "SCRIPT_DIR=%~dp0"
set "APP_FOLDER=%SCRIPT_DIR%USBSafeHaven"
set "EXE_PATH=%SCRIPT_DIR%USBSafeHaven.exe"
set "EXE_IN_FOLDER=%APP_FOLDER%\USBSafeHaven.exe"
set "INTERNAL_PATH=%SCRIPT_DIR%_internal"

REM Check for USBSafeHaven folder (onedir mode) or standalone exe
set "SOURCE_PATH="
if exist "%APP_FOLDER%" (
    REM Found USBSafeHaven folder (onedir mode)
    set "SOURCE_PATH=%APP_FOLDER%"
    echo Found USBSafeHaven folder (onedir mode)
) else if exist "%EXE_IN_FOLDER%" (
    REM Found exe inside USBSafeHaven folder
    set "SOURCE_PATH=%APP_FOLDER%"
    echo Found USBSafeHaven folder
) else if exist "%EXE_PATH%" (
    REM Found standalone exe - check for _internal folder
    if exist "%INTERNAL_PATH%" (
        REM Has _internal folder
        set "SOURCE_PATH=%SCRIPT_DIR%"
        echo Found standalone exe with _internal folder
    ) else (
        echo ERROR: USBSafeHaven.exe found but _internal folder is missing!
        echo The application requires the _internal folder for dependencies.
        echo Please ensure you have the complete USBSafeHaven folder.
        echo.
        pause
        exit /b 1
    )
) else (
    echo ERROR: USBSafeHaven folder or USBSafeHaven.exe not found!
    echo Please run this installer from the distribution package folder.
    echo.
    pause
    exit /b 1
)

REM Create installation directory
set "INSTALL_DIR=C:\USBSafeHaven"
set "CONFIG_DIR=%INSTALL_DIR%\config"

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
if not exist "%CONFIG_DIR%" mkdir "%CONFIG_DIR%"

REM Copy files
echo Copying files...
if "%SOURCE_PATH%"=="%APP_FOLDER%" (
    REM Copy entire USBSafeHaven folder contents (not the folder itself)
    xcopy /E /I /Y "%SOURCE_PATH%\*" "%INSTALL_DIR%\" >nul
) else (
    REM Copy exe and _internal folder
    copy /Y "%EXE_PATH%" "%INSTALL_DIR%\USBSafeHaven.exe" >nul
    xcopy /E /I /Y "%INTERNAL_PATH%" "%INSTALL_DIR%\_internal" >nul
)

REM Create startup shortcut using PowerShell
echo Creating startup shortcut...
powershell -Command "$WshShell = New-Object -ComObject WScript.Shell; $Shortcut = $WshShell.CreateShortcut('%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\USBSafeHaven Monitor.lnk'); $Shortcut.TargetPath = '%INSTALL_DIR%\USBSafeHaven.exe'; $Shortcut.Arguments = '--monitor'; $Shortcut.WorkingDirectory = '%INSTALL_DIR%'; $Shortcut.WindowStyle = 7; $Shortcut.Description = 'USB Safe Haven Monitor'; $Shortcut.Save()" >nul 2>&1

REM Start monitor
echo Starting monitor...
start "" /MIN "%INSTALL_DIR%\USBSafeHaven.exe" --monitor

echo.
echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo Installation directory: %INSTALL_DIR%
echo Monitor will start automatically on Windows boot
echo.
echo Next steps:
echo 1. Insert your USB drive
echo 2. Copy the USBSafeHaven folder to your USB root
echo 3. Run USBSafeHaven.exe from the USB to complete setup
echo 4. Register your USB drive during setup
echo.
pause

