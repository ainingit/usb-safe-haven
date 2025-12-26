"""
folder_security.py - Folder hiding utilities for USB Safe Haven

Hides sensitive folders (config, logs) from Windows File Explorer
to prevent attackers from easily discovering them.
"""

import os
import platform
import ctypes
from paths import CONFIG_DIR, LOGS_DIR

# Windows file attribute constants
FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_SYSTEM = 0x04


def hide_folder(folder_path: str) -> bool:
    """
    Hide a folder from Windows File Explorer using file attributes.
    
    Args:
        folder_path: Path to the folder to hide
        
    Returns:
        True if successful, False otherwise
    """
    if platform.system() != "Windows":
        # On non-Windows systems, we can't use Windows file attributes
        # Could use dot-prefix on Linux/Mac, but this tool is Windows-only
        return False
    
    if not os.path.exists(folder_path):
        return False
    
    try:
        # Convert to absolute path and ensure it's a string (not bytes)
        abs_path = os.path.abspath(folder_path)
        
        # Use SetFileAttributesW to set hidden + system attributes
        # This makes the folder hidden even when "Show hidden files" is enabled
        # (unless "Show protected operating system files" is also enabled)
        result = ctypes.windll.kernel32.SetFileAttributesW(
            abs_path,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
        )
        
        # Check Windows error code
        if result == 0:
            error_code = ctypes.get_last_error()
            # If error is "file not found" or "access denied", it might still work
            # but we'll return False to indicate potential issue
            return False
        
        return True
    except Exception as e:
        # Silently fail - don't want to break the app if hiding fails
        return False


def unhide_folder(folder_path: str) -> bool:
    """
    Unhide a folder (remove hidden/system attributes).
    
    Args:
        folder_path: Path to the folder to unhide
        
    Returns:
        True if successful, False otherwise
    """
    if platform.system() != "Windows":
        return False
    
    if not os.path.exists(folder_path):
        return False
    
    try:
        # Remove hidden and system attributes (set to normal)
        result = ctypes.windll.kernel32.SetFileAttributesW(folder_path, 0x80)  # FILE_ATTRIBUTE_NORMAL
        return result != 0
    except Exception:
        return False


def hide_sensitive_folders() -> None:
    """
    Hide all sensitive folders (config, logs, vault, dvault) from File Explorer.
    Should be called during application initialization.
    """
    from paths import VAULT_DECOY, VAULT_REAL
    hide_folder(CONFIG_DIR)
    hide_folder(LOGS_DIR)
    hide_folder(VAULT_DECOY)
    hide_folder(VAULT_REAL)


def is_folder_hidden(folder_path: str) -> bool:
    """
    Check if a folder is currently hidden.
    
    Args:
        folder_path: Path to the folder to check
        
    Returns:
        True if folder is hidden, False otherwise
    """
    if platform.system() != "Windows":
        return False
    
    if not os.path.exists(folder_path):
        return False
    
    try:
        # Get file attributes
        attributes = ctypes.windll.kernel32.GetFileAttributesW(folder_path)
        if attributes == 0xFFFFFFFF:  # INVALID_FILE_ATTRIBUTES
            return False
        # Check if hidden or system attribute is set
        return bool(attributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
    except Exception:
        return False

