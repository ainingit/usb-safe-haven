"""
usb_monitor.py - USB insertion monitor for USB Safe Haven

Monitors for USB drive insertions and automatically launches the GUI
when a new removable drive is detected.

Note: This script is intended to run on the host OS where the user wants
auto-popup behavior. It will not auto-run on an attacker's machine.
"""

import os
import sys
import time
import subprocess
import psutil
from datetime import datetime


# Polling interval in seconds
POLL_INTERVAL = 1.0

# Path to the GUI script (relative to this script)
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
GUI_SCRIPT = os.path.join(SCRIPT_DIR, "gui_main.py")


def get_removable_drives() -> set:
    """
    Get a set of currently mounted removable drive mount points.
    
    Returns:
        Set of mount point paths for removable drives
    """
    removable_drives = set()
    
    try:
        partitions = psutil.disk_partitions(all=False)
        
        for partition in partitions:
            # Check if the drive is removable
            # On Windows, removable drives have 'removable' in opts
            # On Linux/Mac, we check for specific mount patterns
            
            opts = partition.opts.lower() if partition.opts else ""
            mountpoint = partition.mountpoint
            
            is_removable = False
            
            # Windows: check for 'removable' option
            if 'removable' in opts:
                is_removable = True
            
            # Additional heuristics for USB detection on Windows
            if sys.platform == 'win32':
                # Check if it's a likely USB drive (not C:\ or typical fixed drives)
                if len(mountpoint) <= 3 and mountpoint[0].upper() not in ['C']:
                    # Could be USB, check further
                    try:
                        usage = psutil.disk_usage(mountpoint)
                        # Smaller drives (< 256GB) are more likely to be USB
                        if usage.total < 256 * 1024 * 1024 * 1024:
                            is_removable = True
                    except (PermissionError, OSError):
                        pass
            
            # Linux: check for /media/ or /run/media/ mount points
            elif sys.platform.startswith('linux'):
                if '/media/' in mountpoint or '/run/media/' in mountpoint:
                    is_removable = True
            
            # macOS: check for /Volumes/ (excluding main disk)
            elif sys.platform == 'darwin':
                if mountpoint.startswith('/Volumes/') and mountpoint != '/Volumes/Macintosh HD':
                    is_removable = True
            
            if is_removable:
                removable_drives.add(mountpoint)
    
    except Exception as e:
        print(f"[ERROR] Error detecting drives: {e}")
    
    return removable_drives


def log_message(message: str) -> None:
    """Print a timestamped log message."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


def launch_gui() -> None:
    """Launch the USB Safe Haven GUI."""
    if not os.path.exists(GUI_SCRIPT):
        log_message(f"ERROR: GUI script not found: {GUI_SCRIPT}")
        return
    
    log_message(f"Launching GUI: {GUI_SCRIPT}")
    
    try:
        # Launch GUI as a separate process
        if sys.platform == 'win32':
            subprocess.Popen(
                [sys.executable, GUI_SCRIPT],
                cwd=SCRIPT_DIR,
                creationflags=subprocess.CREATE_NEW_CONSOLE
            )
        else:
            subprocess.Popen(
                [sys.executable, GUI_SCRIPT],
                cwd=SCRIPT_DIR
            )
    except Exception as e:
        log_message(f"ERROR: Failed to launch GUI: {e}")


def monitor_usb() -> None:
    """
    Monitor for USB drive insertions.
    
    When a new removable drive is detected, launches the GUI and stops monitoring.
    """
    log_message("=" * 50)
    log_message("USB Safe Haven - USB Monitor Started")
    log_message("=" * 50)
    log_message("Watching for USB drive insertions...")
    log_message("Press Ctrl+C to stop")
    log_message("")
    
    # Get initial set of drives
    previous_drives = get_removable_drives()
    
    if previous_drives:
        log_message(f"Currently detected removable drives: {previous_drives}")
    else:
        log_message("No removable drives currently detected")
    
    try:
        while True:
            time.sleep(POLL_INTERVAL)
            
            current_drives = get_removable_drives()
            
            # Check for new drives
            new_drives = current_drives - previous_drives
            
            if new_drives:
                for drive in new_drives:
                    log_message(f"NEW USB DRIVE DETECTED: {drive}")
                
                # Launch GUI
                launch_gui()
                
                # Stop monitoring after first trigger
                log_message("Monitor stopping after USB detection")
                break
            
            # Check for removed drives (just for logging)
            removed_drives = previous_drives - current_drives
            for drive in removed_drives:
                log_message(f"USB drive removed: {drive}")
            
            previous_drives = current_drives
    
    except KeyboardInterrupt:
        log_message("\nMonitor stopped by user")


def main():
    """Main entry point for USB monitor."""
    print("""
    ============================================
         USB Safe Haven - USB Monitor
    ============================================
    
    This script monitors for USB drive insertions
    and auto-launches the GUI when detected.
    
    Keep this running in the background to
    automatically open USB Safe Haven when
    you plug in your USB drive.
    
    ============================================
    """)
    
    monitor_usb()


if __name__ == "__main__":
    main()
