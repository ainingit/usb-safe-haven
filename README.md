# USB Safe Haven

A Python-based USB data protection tool for securing sensitive files with encryption, decoy vaults, and defense mechanisms against unauthorized access.

## Features

- **REAL Vault**: Store and encrypt your actual sensitive files with AES-256-CBC encryption
- **DECOY Vault**: Contains fake/harmless files to mislead attackers
- **Dual Password System**: 
  - REAL password grants access to the actual vault
  - DECOY password shows only the decoy vault
- **Defense Mode**: After 3 failed login attempts, the system automatically:
  - Hides the real vault (renames to hidden folder)
  - Opens the decoy vault as if access was granted
  - Attackers believe they succeeded, but only see decoy data
- **Portable Design**: Runs directly from USB drive with all paths relative to the project folder

## Security Architecture

```
USB Drive
├── usb_safe_haven/
│   ├── vault/          # REAL vault (encrypted sensitive files)
│   ├── decoy/          # DECOY vault (fake files)
│   ├── config/         # Password hashes and settings
│   ├── logs/           # Access attempt logs
│   └── *.py            # Application files
```

## Requirements

- Python 3.7 or higher
- Required packages: `pycryptodome`, `psutil`
- `tkinter` (usually included with Python)

## Installation

1. Copy the entire `usb_safe_haven` folder to your USB drive

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Direct Launch (GUI)
```bash
python gui_main.py
```

### Auto-Launch on USB Insert
Run the monitor script on your computer to automatically launch the GUI when the USB is inserted:
```bash
python usb_monitor.py
```

### First-Time Setup
On first launch, you'll be prompted to set up two passwords:
- **REAL Password**: Used to access your actual sensitive vault
- **DECOY Password**: Used to access the decoy vault (give this to attackers if coerced)

## How It Works

### Normal Operation

1. **Real Password Login**: 
   - Grants access to the REAL vault
   - Can encrypt/decrypt files with your personal key
   - Full control over your sensitive data

2. **Decoy Password Login**:
   - Shows the DECOY vault
   - Attacker thinks they have access
   - All "encrypted" files use a fixed decoy key

### Defense/Deception Mode

After **3 failed login attempts**:

1. The real vault is automatically hidden (renamed to `.locked_<timestamp>`)
2. The decoy vault is displayed as if login succeeded
3. Any encrypted decoy files are automatically decrypted
4. The attacker sees fake files and believes the attack worked

### Restoring Hidden Vault

If your vault was hidden due to defense mode:

1. Log in with your REAL password
2. Click "Restore Hidden Vault" button
3. The most recently hidden vault will be restored

## File Operations

### Encrypting Files
1. Click "Encrypt New File"
2. Select any file from your computer
3. The file is copied to the vault and encrypted
4. Original file is deleted (if possible)

### Decrypting Files
1. Select an `.enc` file in the list
2. Click "Decrypt Selected"
3. Optionally save the decrypted file to another location

### Opening Files
- Double-click or select and click "Open Selected"
- Only works on decrypted files (non-.enc)

## Technical Details

- **Encryption**: AES-256-CBC
- **Key Derivation**: SHA-256 hash of password
- **File Format**: IV (16 bytes) + Ciphertext
- **Padding**: PKCS#7

## Project Structure

```
usb_safe_haven/
├── paths.py          # Shared path definitions
├── auth.py           # Password authentication
├── crypto_utils.py   # AES encryption/decryption
├── defense.py        # Defense mechanisms
├── gui_main.py       # Main Tkinter GUI
├── usb_monitor.py    # USB detection script
├── requirements.txt  # Python dependencies
└── README.md         # This file
```

## Security Notes

**Important Considerations**:

- This tool is designed for educational purposes (final year project)
- For true security, consider additional measures:
  - Full disk encryption
  - Hardware encryption on USB drives
  - Multi-factor authentication
- The logging feature records entered passwords (for demo purposes) - disable in production
- Defense mode provides plausible deniability but may not withstand sophisticated attacks

## Troubleshooting

**"No module named 'Crypto'"**
```bash
pip install pycryptodome
```

**Tkinter not found (Linux)**
```bash
sudo apt-get install python3-tk
```

**USB detection not working**
- Ensure `psutil` is installed
- Run with administrator/root privileges if needed
- Check that the USB is mounted as a removable drive

## License

This project is created for educational purposes as a final year project.

## Author

USB Safe Haven - Final Year Project


