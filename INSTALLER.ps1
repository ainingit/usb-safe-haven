# USB Safe Haven - Installation Script
# Run this script as Administrator to install on any PC

param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

# Check for admin rights
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: This script requires Administrator privileges." -ForegroundColor Red
    Write-Host "Right-click and select 'Run as Administrator'" -ForegroundColor Yellow
    exit 1
}

$installDir = "C:\USBSafeHaven"
$configDir = "$installDir\config"
$startupFolder = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
$shortcutPath = "$startupFolder\USBSafeHaven Monitor.lnk"

if ($Uninstall) {
    Write-Host "`n=== Uninstalling USB Safe Haven ===" -ForegroundColor Yellow
    
    # Stop monitor if running
    Get-Process -Name "USBSafeHaven" -ErrorAction SilentlyContinue | Stop-Process -Force
    
    # Remove startup shortcut
    if (Test-Path $shortcutPath) {
        Remove-Item $shortcutPath -Force
        Write-Host "Removed startup shortcut" -ForegroundColor Green
    }
    
    # Remove installation directory
    if (Test-Path $installDir) {
        Remove-Item $installDir -Recurse -Force
        Write-Host "Removed installation directory" -ForegroundColor Green
    }
    
    Write-Host "`nUninstallation complete!" -ForegroundColor Green
    exit 0
}

Write-Host "`n=== USB Safe Haven Installation ===" -ForegroundColor Cyan
Write-Host ""

# Find the installer location (where this script is running from)
$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
$exePath = Join-Path $scriptPath "USBSafeHaven.exe"

if (-not (Test-Path $exePath)) {
    Write-Host "ERROR: USBSafeHaven.exe not found in: $scriptPath" -ForegroundColor Red
    Write-Host "Please run this installer from the same folder as USBSafeHaven.exe" -ForegroundColor Yellow
    exit 1
}

# Create installation directory
Write-Host "Creating installation directory..." -ForegroundColor Yellow
New-Item -ItemType Directory -Path $installDir -Force | Out-Null
New-Item -ItemType Directory -Path $configDir -Force | Out-Null

# Copy executable
Write-Host "Copying files..." -ForegroundColor Yellow
Copy-Item $exePath -Destination "$installDir\USBSafeHaven.exe" -Force

# Create startup shortcut
Write-Host "Creating startup shortcut..." -ForegroundColor Yellow
$WshShell = New-Object -ComObject WScript.Shell
$shortcut = $WshShell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = "$installDir\USBSafeHaven.exe"
$shortcut.Arguments = "--monitor"
$shortcut.WorkingDirectory = $installDir
$shortcut.WindowStyle = 7  # Minimized
$shortcut.Description = "USB Safe Haven Monitor - Watches for registered USB"
$shortcut.Save()

# Start monitor
Write-Host "Starting monitor..." -ForegroundColor Yellow
Start-Process "$installDir\USBSafeHaven.exe" -ArgumentList "--monitor" -WindowStyle Hidden

Write-Host "`n=== Installation Complete! ===" -ForegroundColor Green
Write-Host ""
Write-Host "Installation directory: $installDir" -ForegroundColor Cyan
Write-Host "Monitor will start automatically on Windows boot" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "1. Insert your USB drive" -ForegroundColor White
Write-Host "2. Copy the USBSafeHaven folder from this installer to your USB root" -ForegroundColor White
Write-Host "3. Run USBSafeHaven.exe from the USB to complete setup" -ForegroundColor White
Write-Host "4. Register your USB drive during setup" -ForegroundColor White
Write-Host "5. The monitor will auto-launch the app when you insert your USB!" -ForegroundColor White
Write-Host ""

