================================================================================
                    USB Safe Haven - User Guide
================================================================================

WHAT IS USB SAFE HAVEN?
------------------------
USB Safe Haven is a secure file encryption tool that protects your sensitive 
files on a USB drive. It features:

✓ AES-256 encryption for maximum security
✓ Decoy vault system to protect against coercion
✓ Auto-launch when you insert your registered USB
✓ Defense system that hides your real vault after failed attempts

INSTALLATION
------------
Step 1: Install Monitor on Your PC
-----------------------------------
1. Right-click "INSTALLER.bat"
2. Select "Run as Administrator"
3. Wait for "Installation Complete" message

Step 2: Setup Your USB Drive
-----------------------------
1. Insert your USB drive
2. Copy the entire "USBSafeHaven" folder to your USB root
   Example: If USB is D:\, copy to D:\USBSafeHaven\
3. Run USBSafeHaven.exe from your USB
4. Complete the setup wizard:
   - Set your Real Vault password (for your real files)
   - Set your Decoy Vault password (for fake files)
   - Set your Decryption Key (for encrypting/decrypting files)
   - Select your USB drive from the dropdown
   - Click "Done"

Step 3: Test It!
----------------
1. Eject your USB
2. Re-insert your USB
3. The app should launch automatically!

HOW TO USE
----------
Adding Files:
1. Login with your Real Vault password
2. Click "Encrypt New File"
3. Select file(s) to encrypt
4. Files are automatically encrypted and stored in the vault

Decrypting Files:
1. Check the files you want to decrypt
2. Click "Decrypt"
3. Enter your decryption key
4. Choose to save copies elsewhere (optional)

Encrypting Files:
1. Check the decrypted files you want to encrypt
2. Click "Encrypt"
3. Enter your decryption key

Opening Files:
- Double-click a file, or check it and click "Open"
- Only decrypted files can be opened

Deleting Files:
1. Check the files you want to delete
2. Click "Delete"
3. Confirm deletion

IMPORTANT SECURITY FEATURES
----------------------------
Decoy Vault:
- If someone forces you to reveal your password, give them the DECOY password
- They'll see fake files, not your real ones
- Your real vault remains hidden

Defense System:
- After 3 failed login attempts, your real vault is automatically hidden
- Decoy vault files are re-encrypted to look normal
- Use "Restore Hidden Vault" in Settings to recover your vault

TROUBLESHOOTING
---------------
Problem: App doesn't auto-launch when USB is inserted
Solution: 
- Make sure you completed setup and registered your USB
- Check if monitor is running (Task Manager → USBSafeHaven.exe)
- Restart your computer

Problem: "Vault folder already exists" error
Solution:
- Use "Restore Hidden Vault" button in Settings
- Or manually rename/delete the existing vault folder

Problem: Can't decrypt files
Solution:
- Make sure you're using the correct decryption key
- Check that files are encrypted (.enc extension)

Problem: Files are corrupted
Solution:
- Run chkdsk on your USB: chkdsk D: /f (replace D: with your USB drive)
- Make sure USB has enough free space

UNINSTALLATION
--------------
To remove USB Safe Haven from your PC:

1. Open PowerShell as Administrator
2. Run: .\INSTALLER.ps1 -Uninstall

Or manually:
1. Delete C:\USBSafeHaven folder
2. Delete startup shortcut from:
   %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\
   (File name: "USBSafeHaven Monitor.lnk")

SUPPORT
-------
For technical support, visit: [Your Website]
Email: support@yoursite.com

LICENSE
-------
See LICENSE.txt for license information.

================================================================================
Version 1.0 | © 2025 Your Company Name
================================================================================










