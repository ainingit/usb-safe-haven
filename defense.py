"""
defense.py - Defense mechanisms for USB Safe Haven

Handles failed login attempts, logging, and vault hiding ("memory loss" mode).
After too many failed attempts, the real vault is hidden to protect sensitive data.
"""

import os
import json
from datetime import datetime
from paths import BASE_DIR, CONFIG_DIR, LOGS_DIR, VAULT_REAL, VAULT_DECOY


# Constants
ATTEMPTS_PATH = os.path.join(CONFIG_DIR, "attempts.json")
LOG_FILE = os.path.join(LOGS_DIR, "access.log")
MAX_FAILED_ATTEMPTS = 3


def init_defense() -> None:
    """
    Initialize the defense system.
    
    Creates necessary directories and initializes attempts.json if missing.
    Should be called at application startup.
    """
    # Ensure directories exist
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)
    
    # Initialize attempts file if it doesn't exist
    if not os.path.exists(ATTEMPTS_PATH):
        with open(ATTEMPTS_PATH, 'w') as f:
            json.dump({"failed_attempts": 0}, f, indent=2)


def log_attempt(status: str, password_entered: str = "N/A") -> None:
    """
    Log an access attempt to the access log file.
    
    Args:
        status: The result of the attempt ("real", "decoy", "invalid", "defense_triggered", etc.)
        password_entered: The password that was entered (for demo purposes)
    """
    # Ensure logs directory exists
    os.makedirs(LOGS_DIR, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] Status: {status} | Password: {password_entered}\n"
    
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(log_entry)
    except IOError as e:
        print(f"Warning: Could not write to log file: {e}")


def get_failed_attempts() -> int:
    """
    Get the current number of failed login attempts.
    
    Returns:
        Current failed attempt count
    """
    if not os.path.exists(ATTEMPTS_PATH):
        return 0
    
    try:
        with open(ATTEMPTS_PATH, 'r') as f:
            data = json.load(f)
        return data.get("failed_attempts", 0)
    except (json.JSONDecodeError, IOError):
        return 0


def increment_failed_attempts() -> int:
    """
    Increment the failed attempts counter.
    
    Returns:
        The new count after incrementing
    """
    init_defense()  # Ensure file exists
    
    try:
        with open(ATTEMPTS_PATH, 'r') as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError):
        data = {"failed_attempts": 0}
    
    data["failed_attempts"] = data.get("failed_attempts", 0) + 1
    
    with open(ATTEMPTS_PATH, 'w') as f:
        json.dump(data, f, indent=2)
    
    return data["failed_attempts"]


def reset_failed_attempts() -> None:
    """
    Reset the failed attempts counter to zero.
    Called after successful login (real or decoy).
    """
    init_defense()  # Ensure file exists
    
    with open(ATTEMPTS_PATH, 'w') as f:
        json.dump({"failed_attempts": 0}, f, indent=2)


def encrypt_decoy_vault_files() -> int:
    """
    Re-encrypt all decrypted files in the decoy vault.
    
    This ensures the decoy vault looks normal (all files encrypted)
    when an attacker accesses it after defense is triggered.
    
    Returns:
        Number of files encrypted
    """
    from crypto_utils import encrypt_file
    from auth import get_decoy_key
    
    if not os.path.exists(VAULT_DECOY):
        return 0
    
    decoy_key = get_decoy_key()
    encrypted_count = 0
    
    try:
        for filename in os.listdir(VAULT_DECOY):
            # Skip already encrypted files
            if filename.endswith('.enc'):
                continue
            
            file_path = os.path.join(VAULT_DECOY, filename)
            if os.path.isfile(file_path):
                try:
                    encrypt_file(file_path, decoy_key)
                    encrypted_count += 1
                except Exception:
                    pass  # Silently continue on errors
    except OSError:
        pass
    
    return encrypted_count


def trigger_defense() -> None:
    """
    Trigger the "memory loss" / self-defense mode.
    
    1. Hides the REAL vault by renaming it to a hidden folder
    2. Re-encrypts any decrypted files in the DECOY vault
    
    This protects sensitive data after too many failed login attempts.
    """
    # First, encrypt any decrypted files in decoy vault
    decoy_encrypted = encrypt_decoy_vault_files()
    if decoy_encrypted > 0:
        log_attempt("defense_decoy_encrypted", f"Encrypted {decoy_encrypted} decoy files")
        print(f"[DEFENSE] Encrypted {decoy_encrypted} decoy vault files")
    
    if not os.path.exists(VAULT_REAL):
        log_attempt("defense_triggered", "Vault already hidden or doesn't exist")
        return
    
    # Generate hidden folder name with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    hidden_name = f".locked_{timestamp}"
    hidden_path = os.path.join(BASE_DIR, hidden_name)
    
    try:
        os.rename(VAULT_REAL, hidden_path)
        log_attempt("defense_triggered", f"Vault hidden as {hidden_name}")
        print(f"[DEFENSE] Vault hidden as '{hidden_name}'")
    except OSError as e:
        log_attempt("defense_error", f"Failed to hide vault: {e}")
        print(f"Error: Could not hide vault: {e}")


def find_hidden_vaults() -> list:
    """
    Find all hidden vault folders in the base directory.
    
    Returns:
        List of paths to hidden vault folders, sorted by modification time (newest first)
    """
    hidden_vaults = []
    
    try:
        for item in os.listdir(BASE_DIR):
            if item.startswith(".locked_"):
                full_path = os.path.join(BASE_DIR, item)
                if os.path.isdir(full_path):
                    hidden_vaults.append(full_path)
    except OSError:
        pass
    
    # Sort by modification time, newest first
    hidden_vaults.sort(key=lambda x: os.path.getmtime(x), reverse=True)
    return hidden_vaults


def restore_hidden_vault() -> bool:
    """
    Restore the most recently hidden vault.
    
    CLI version of the restore function.
    
    Returns:
        True if restoration was successful, False otherwise
    """
    hidden_vaults = find_hidden_vaults()
    
    if not hidden_vaults:
        print("No hidden vaults found.")
        return False
    
    if os.path.exists(VAULT_REAL):
        print("Error: VAULT_REAL already exists. Cannot restore.")
        return False
    
    # Get the most recent hidden vault
    most_recent = hidden_vaults[0]
    
    try:
        os.rename(most_recent, VAULT_REAL)
        log_attempt("vault_restored", f"Restored from {os.path.basename(most_recent)}")
        print(f"[SUCCESS] Vault restored successfully")
        return True
    except OSError as e:
        print(f"Error: Could not restore vault: {e}")
        return False


if __name__ == "__main__":
    # Simple CLI for testing defense mechanisms
    print("USB Safe Haven - Defense Module")
    print("=" * 40)
    print(f"Failed attempts: {get_failed_attempts()}")
    print(f"Hidden vaults: {len(find_hidden_vaults())}")
    
    choice = input("\nOptions:\n1. Reset failed attempts\n2. Restore hidden vault\nChoice: ")
    
    if choice == "1":
        reset_failed_attempts()
        print("[SUCCESS] Failed attempts reset to 0")
    elif choice == "2":
        restore_hidden_vault()
