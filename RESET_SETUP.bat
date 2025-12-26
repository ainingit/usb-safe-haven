@echo off
echo ========================================
echo USB Safe Haven - Reset Setup
echo ========================================
echo.
echo This will delete your passwords and allow you to run setup again.
echo WARNING: This will delete your current passwords!
echo.
pause

if exist "config\passwords.json" (
    del "config\passwords.json"
    echo.
    echo [SUCCESS] passwords.json deleted!
    echo You can now run USBSafeHaven.exe to see the setup page again.
) else (
    echo.
    echo [INFO] passwords.json not found. Setup page should already be available.
)

echo.
pause












