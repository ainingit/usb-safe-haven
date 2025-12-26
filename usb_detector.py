"""
usb_detector.py - USB Drive Detection and Registration for USB Safe Haven

This module handles:
- Detecting connected USB drives
- Registering a USB drive as the "owner" device
- Verifying if the current USB is the registered owner
- Auto-launching the app when the owner USB is detected
"""

import os
import json
import subprocess
import ctypes
import string
from paths import CONFIG_DIR

USB_CONFIG_FILE = os.path.join(CONFIG_DIR, "usb_registry.json")


def get_usb_drives():
    """
    Get all connected USB/removable drives with their details.
    
    Returns:
        List of dicts containing drive info: letter, label, serial
    """
    drives = []
    
    # Get all drive letters
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    
    for letter in string.ascii_uppercase:
        if bitmask & 1:
            drive_path = f"{letter}:\\"
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive_path)
            
            # Type 2 = Removable drive (USB)
            if drive_type == 2:
                try:
                    # Get volume information
                    volume_name = ctypes.create_unicode_buffer(1024)
                    serial_number = ctypes.c_ulong()
                    max_component_length = ctypes.c_ulong()
                    file_system_flags = ctypes.c_ulong()
                    file_system_name = ctypes.create_unicode_buffer(1024)
                    
                    result = ctypes.windll.kernel32.GetVolumeInformationW(
                        drive_path,
                        volume_name,
                        1024,
                        ctypes.byref(serial_number),
                        ctypes.byref(max_component_length),
                        ctypes.byref(file_system_flags),
                        file_system_name,
                        1024
                    )
                    
                    if result:
                        drives.append({
                            "letter": letter,
                            "path": drive_path,
                            "label": volume_name.value or "NO_LABEL",
                            "serial": format(serial_number.value, '08X'),
                            "filesystem": file_system_name.value
                        })
                except Exception:
                    pass
        
        bitmask >>= 1
    
    return drives


def register_usb_drive(drive_info: dict) -> bool:
    """
    Register a USB drive as the owner device.
    
    Args:
        drive_info: Dict with drive details (from get_usb_drives)
        
    Returns:
        True if registration successful
    """
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        
        registry_data = {
            "registered_serial": drive_info["serial"],
            "registered_label": drive_info["label"],
            "registered_at": str(__import__('datetime').datetime.now())
        }
        
        with open(USB_CONFIG_FILE, 'w') as f:
            json.dump(registry_data, f, indent=2)
        
        return True
    except Exception as e:
        print(f"Error registering USB: {e}")
        return False


def get_registered_usb() -> dict:
    """
    Get the registered USB drive info.
    
    Returns:
        Dict with registered USB info, or None if not registered
    """
    if not os.path.exists(USB_CONFIG_FILE):
        return None
    
    try:
        with open(USB_CONFIG_FILE, 'r') as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return None


def is_owner_usb_connected() -> tuple:
    """
    Check if the registered owner USB is currently connected.
    
    Returns:
        Tuple of (is_connected: bool, drive_letter: str or None)
    """
    registered = get_registered_usb()
    if not registered:
        return False, None
    
    connected_drives = get_usb_drives()
    
    for drive in connected_drives:
        if drive["serial"] == registered["registered_serial"]:
            return True, drive["letter"]
    
    return False, None


def check_if_running_from_usb() -> tuple:
    """
    Check if the application is running from a USB drive.
    
    Returns:
        Tuple of (is_on_usb: bool, drive_info: dict or None)
    """
    from paths import BASE_DIR
    
    current_drive = os.path.splitdrive(BASE_DIR)[0]
    if not current_drive:
        return False, None
    
    drive_letter = current_drive[0].upper()
    drive_path = f"{drive_letter}:\\"
    
    # Check if it's a removable drive
    drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive_path)
    
    if drive_type == 2:  # Removable
        usb_drives = get_usb_drives()
        for drive in usb_drives:
            if drive["letter"] == drive_letter:
                return True, drive
    
    return False, None


def unregister_usb() -> bool:
    """
    Remove USB registration.
    
    Returns:
        True if successful
    """
    try:
        if os.path.exists(USB_CONFIG_FILE):
            os.remove(USB_CONFIG_FILE)
        return True
    except Exception:
        return False


# For testing
if __name__ == "__main__":
    print("=== USB Drive Detector ===\n")
    
    print("Connected USB drives:")
    drives = get_usb_drives()
    if drives:
        for i, drive in enumerate(drives, 1):
            print(f"  {i}. {drive['letter']}: - {drive['label']} (Serial: {drive['serial']})")
    else:
        print("  No USB drives detected")
    
    print("\nRegistered USB:")
    registered = get_registered_usb()
    if registered:
        print(f"  Serial: {registered['registered_serial']}")
        print(f"  Label: {registered['registered_label']}")
        
        is_connected, letter = is_owner_usb_connected()
        if is_connected:
            print(f"  Status: CONNECTED on {letter}:")
        else:
            print("  Status: NOT CONNECTED")
    else:
        print("  No USB registered yet")
    
    print("\nRunning from USB:")
    on_usb, usb_info = check_if_running_from_usb()
    if on_usb:
        print(f"  Yes - {usb_info['letter']}: ({usb_info['label']})")
    else:
        print("  No - Running from fixed drive")












