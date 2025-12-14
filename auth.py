"""
auth.py - Authentication module for USB Safe Haven

Handles password hashing, storage, and verification.
Supports two passwords: REAL (for actual sensitive data) and DECOY (for fake data).
"""

import os
import json
import hashlib
import re
from paths import CONFIG_DIR, PASSWORDS_FILE


def validate_strong_password(password: str) -> tuple:
    """
    Validate that a password meets strong password requirements.
    
    Requirements:
    - More than 8 characters
    - At least one lowercase letter
    - At least one uppercase letter
    - At least one number
    - At least one special symbol
    
    Args:
        password: The password to validate
        
    Returns:
        Tuple of (is_valid: bool, error_message: str)
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one number"
    
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?~`]', password):
        return False, "Password must contain at least one special symbol (!@#$%^&*...)"
    
    return True, ""


def hash_password(password: str) -> str:
    """
    Hash a password using SHA-256.
    
    Args:
        password: Plain text password to hash
        
    Returns:
        Hexadecimal digest of the SHA-256 hash
    """
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def setup_passwords() -> None:
    """
    Set up REAL and DECOY passwords via CLI prompts.
    Stores only the hashed passwords in config/passwords.json.
    """
    # Ensure config directory exists
    os.makedirs(CONFIG_DIR, exist_ok=True)
    
    print("\n" + "=" * 50)
    print("USB Safe Haven - Initial Password Setup")
    print("=" * 50)
    print("\nPassword requirements:")
    print("  • At least 8 characters")
    print("  • At least one lowercase letter")
    print("  • At least one uppercase letter")
    print("  • At least one number")
    print("  • At least one special symbol (!@#$%^&*...)")
    
    # Get REAL password
    while True:
        real_password = input("\nEnter your REAL vault password: ").strip()
        is_valid, error_msg = validate_strong_password(real_password)
        if not is_valid:
            print(f"Invalid password: {error_msg}. Try again.")
            continue
        real_confirm = input("Confirm REAL vault password: ").strip()
        if real_password != real_confirm:
            print("Passwords do not match. Try again.")
            continue
        break
    
    # Get DECOY password
    while True:
        decoy_password = input("\nEnter your DECOY vault password: ").strip()
        is_valid, error_msg = validate_strong_password(decoy_password)
        if not is_valid:
            print(f"Invalid password: {error_msg}. Try again.")
            continue
        if decoy_password == real_password:
            print("DECOY password must be different from REAL password. Try again.")
            continue
        decoy_confirm = input("Confirm DECOY vault password: ").strip()
        if decoy_password != decoy_confirm:
            print("Passwords do not match. Try again.")
            continue
        break
    
    # Store hashed passwords
    passwords_data = {
        "real": hash_password(real_password),
        "decoy": hash_password(decoy_password)
    }
    
    with open(PASSWORDS_FILE, 'w') as f:
        json.dump(passwords_data, f, indent=2)
    
    print("\n✓ Passwords saved successfully!")
    print("=" * 50 + "\n")


def check_password(entered_password: str) -> str:
    """
    Check if the entered password matches REAL, DECOY, or neither.
    
    Args:
        entered_password: The password entered by the user
        
    Returns:
        "real" if it matches the REAL password,
        "decoy" if it matches the DECOY password,
        "invalid" otherwise
    """
    if not os.path.exists(PASSWORDS_FILE):
        return "invalid"
    
    try:
        with open(PASSWORDS_FILE, 'r') as f:
            passwords_data = json.load(f)
    except (json.JSONDecodeError, IOError):
        return "invalid"
    
    entered_hash = hash_password(entered_password)
    
    if entered_hash == passwords_data.get("real"):
        return "real"
    elif entered_hash == passwords_data.get("decoy"):
        return "decoy"
    else:
        return "invalid"


def get_decoy_key() -> str:
    """
    Return the fixed encryption key used for decoy vault files.
    This is a simple, predictable key since decoy data is not truly sensitive.
    
    Returns:
        Fixed string used as decoy encryption password
    """
    return "decoyvault"


def passwords_exist() -> bool:
    """
    Check if passwords have been set up.
    
    Returns:
        True if passwords.json exists and contains both passwords
    """
    if not os.path.exists(PASSWORDS_FILE):
        return False
    
    try:
        with open(PASSWORDS_FILE, 'r') as f:
            data = json.load(f)
        return "real" in data and "decoy" in data
    except (json.JSONDecodeError, IOError):
        return False


if __name__ == "__main__":
    # Allow running this module directly to set up passwords
    setup_passwords()
