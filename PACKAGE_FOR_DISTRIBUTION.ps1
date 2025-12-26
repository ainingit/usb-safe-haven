# USB Safe Haven - Package for Distribution
# This script creates a ready-to-distribute package

$ErrorActionPreference = "Stop"

Write-Host "`n=== USB Safe Haven - Distribution Package Builder ===" -ForegroundColor Cyan
Write-Host ""

# Get version (you can modify this)
$version = "1.0"
$packageName = "USB_Safe_Haven_v$version"

# Create package directory
$packageDir = Join-Path $PSScriptRoot $packageName
if (Test-Path $packageDir) {
    Remove-Item $packageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $packageDir | Out-Null

Write-Host "Creating package directory: $packageDir" -ForegroundColor Yellow

# Copy USBSafeHaven folder (the app that goes on USB)
$usbAppDir = Join-Path $packageDir "USBSafeHaven"
Write-Host "Copying USB application folder..." -ForegroundColor Yellow
if (Test-Path "dist\USBSafeHaven") {
    Copy-Item "dist\USBSafeHaven" -Destination $usbAppDir -Recurse -Force
} else {
    Write-Host "WARNING: dist\USBSafeHaven not found. Building first..." -ForegroundColor Red
    Write-Host "Run: pyinstaller --clean --onedir --noconsole --name USBSafeHaven --collect-all Crypto --collect-all tkinter gui_main.py" -ForegroundColor Yellow
    exit 1
}

# Create folders on USB app
New-Item -ItemType Directory -Path "$usbAppDir\config" -Force | Out-Null
New-Item -ItemType Directory -Path "$usbAppDir\vault" -Force | Out-Null
New-Item -ItemType Directory -Path "$usbAppDir\decoy" -Force | Out-Null
New-Item -ItemType Directory -Path "$usbAppDir\logs" -Force | Out-Null

# Copy installer files
Write-Host "Copying installer files..." -ForegroundColor Yellow
Copy-Item "INSTALLER.bat" -Destination $packageDir -Force
Copy-Item "INSTALLER.ps1" -Destination $packageDir -Force
Copy-Item "README.txt" -Destination $packageDir -Force

# Copy documentation
if (Test-Path "DISTRIBUTION_GUIDE.md") {
    Copy-Item "DISTRIBUTION_GUIDE.md" -Destination $packageDir -Force
}

# Create a simple LICENSE.txt template
$licenseText = @"
USB Safe Haven - End User License Agreement

Copyright (c) 2025 [Your Company Name]

This software is provided "as is" without warranty of any kind.

[Add your license terms here]

For support, visit: [Your Website]
Email: support@yoursite.com
"@
$licenseText | Out-File -FilePath (Join-Path $packageDir "LICENSE.txt") -Encoding UTF8

# Create a quick start guide
$quickStart = @"
QUICK START GUIDE
=================

1. INSTALL ON PC:
   - Right-click INSTALLER.bat
   - Select "Run as Administrator"
   - Wait for "Installation Complete"

2. SETUP USB:
   - Insert your USB drive
   - Copy the "USBSafeHaven" folder to USB root
   - Run USBSafeHaven.exe from USB
   - Complete setup wizard
   - Register your USB drive

3. TEST:
   - Eject and re-insert USB
   - App should auto-launch!

For detailed instructions, see README.txt
"@
$quickStart | Out-File -FilePath (Join-Path $packageDir "QUICK_START.txt") -Encoding UTF8

Write-Host "`n=== Package Structure ===" -ForegroundColor Green
Get-ChildItem $packageDir -Recurse | Select-Object FullName | ForEach-Object {
    $relative = $_.FullName.Replace($packageDir, "").TrimStart("\")
    Write-Host "  $relative" -ForegroundColor Gray
}

# Create ZIP archive
$zipPath = "$packageDir.zip"
Write-Host "`nCreating ZIP archive..." -ForegroundColor Yellow
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($packageDir, $zipPath)

Write-Host "`n=== Package Created Successfully! ===" -ForegroundColor Green
Write-Host ""
Write-Host "Package location: $packageDir" -ForegroundColor Cyan
Write-Host "ZIP archive: $zipPath" -ForegroundColor Cyan
Write-Host ""
Write-Host "Ready for distribution!" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "1. Test the package on a clean PC" -ForegroundColor White
Write-Host "2. Upload ZIP to your website/cloud storage" -ForegroundColor White
Write-Host "3. Share download link with customers" -ForegroundColor White
Write-Host ""










