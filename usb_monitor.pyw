"""
usb_monitor.pyw - Background USB Monitor for USB Safe Haven

This script runs silently in the background and monitors for USB insertion.
When the registered owner USB is detected, it automatically launches the app.

To enable auto-start:
1. Press Win+R, type "shell:startup", press Enter
2. Create a shortcut to this file in that folder

Or run: python usb_monitor.pyw
"""

import os
import sys
import time
import subprocess
import ctypes
from pathlib import Path

# Add the project directory to path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from usb_detector import is_owner_usb_connected, get_registered_usb

# Configuration
CHECK_INTERVAL = 3  # Check every 3 seconds
GUI_SCRIPT = os.path.join(SCRIPT_DIR, "gui_main.py")
GUI_EXE = os.path.join(SCRIPT_DIR, "dist", "USBSafeHaven", "USBSafeHaven.exe")
# Also check if exe is in same directory (deployed to USB)
GUI_EXE_LOCAL = os.path.join(SCRIPT_DIR, "USBSafeHaven.exe")

def is_app_running():
    """Check if the USB Safe Haven GUI is already running."""
    try:
        # Check for both Python script and compiled executable
        result = subprocess.run(
            ['tasklist', '/FO', 'CSV'],
            capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW
        )
        output_lower = result.stdout.lower()
        # Check for compiled exe or Python running gui_main
        return 'usbsafehaven.exe' in output_lower or ('python' in output_lower and 'gui_main' in output_lower)
    except Exception:
        return False

def launch_app():
    """Launch the USB Safe Haven GUI (exe or Python script)."""
    try:
        # Prefer compiled executable if it exists
        if os.path.exists(GUI_EXE_LOCAL):
            # Exe in same folder (deployed to USB)
            subprocess.Popen(
                [GUI_EXE_LOCAL],
                cwd=SCRIPT_DIR,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            return True
        elif os.path.exists(GUI_EXE):
            # Exe in dist folder (development)
            subprocess.Popen(
                [GUI_EXE],
                cwd=os.path.dirname(GUI_EXE),
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            return True
        elif os.path.exists(GUI_SCRIPT):
            # Fall back to Python script
            pythonw = sys.executable.replace('python.exe', 'pythonw.exe')
            if not os.path.exists(pythonw):
                pythonw = sys.executable
            
            subprocess.Popen(
                [pythonw, GUI_SCRIPT],
                cwd=SCRIPT_DIR,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            return True
        else:
            print("Error: Could not find USBSafeHaven.exe or gui_main.py")
            return False
    except Exception as e:
        print(f"Error launching app: {e}")
        return False

def show_notification(title, message):
    """Show a Windows notification (optional)."""
    try:
        from win10toast import ToastNotifier
        toaster = ToastNotifier()
        toaster.show_toast(title, message, duration=5, threaded=True)
    except ImportError:
        pass  # win10toast not installed, skip notification

def main():
    """Main monitoring loop."""
    # Check if we have a registered USB
    registered = get_registered_usb()
    if not registered:
        print("No USB registered. Please run the setup first.")
        return
    
    print(f"USB Safe Haven Monitor")
    print(f"Monitoring for USB: {registered['registered_label']} ({registered['registered_serial']})")
    print(f"Checking every {CHECK_INTERVAL} seconds...")
    print("Press Ctrl+C to stop.\n")
    
    last_state = False  # Track if USB was connected
    
    while True:
        try:
            is_connected, drive_letter = is_owner_usb_connected()
            
            # USB just connected
            if is_connected and not last_state:
                print(f"✓ Owner USB detected on {drive_letter}:")
                
                if not is_app_running():
                    print("  Launching USB Safe Haven...")
                    if launch_app():
                        show_notification(
                            "USB Safe Haven",
                            f"Owner USB detected on {drive_letter}:\nLaunching application..."
                        )
                else:
                    print("  App already running.")
            
            # USB just disconnected
            elif not is_connected and last_state:
                print("✗ Owner USB disconnected")
            
            last_state = is_connected
            time.sleep(CHECK_INTERVAL)
            
        except KeyboardInterrupt:
            print("\nMonitor stopped.")
            break
        except Exception as e:
            print(f"Error: {e}")
            time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    main()












