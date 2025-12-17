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

def is_app_running():
    """Check if the USB Safe Haven GUI is already running."""
    try:
        # Use tasklist to check for python running gui_main
        result = subprocess.run(
            ['tasklist', '/FI', 'IMAGENAME eq python.exe', '/FO', 'CSV'],
            capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW
        )
        # This is a simple check - could be improved
        return 'gui_main' in result.stdout.lower()
    except Exception:
        return False

def launch_app():
    """Launch the USB Safe Haven GUI."""
    try:
        # Use pythonw to run without console window
        pythonw = sys.executable.replace('python.exe', 'pythonw.exe')
        if not os.path.exists(pythonw):
            pythonw = sys.executable
        
        subprocess.Popen(
            [pythonw, GUI_SCRIPT],
            cwd=SCRIPT_DIR,
            creationflags=subprocess.CREATE_NO_WINDOW
        )
        return True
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



