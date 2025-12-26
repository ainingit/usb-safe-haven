"""
auth.py - Authentication module for USB Safe Haven

Handles password hashing, storage, and verification.
Supports two passwords: REAL (for actual sensitive data) and DECOY (for fake data).
"""

import os
import json
import hashlib
import re
import base64
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from paths import CONFIG_DIR, PASSWORDS_FILE


def validate_strong_password(password: str) -> tuple:
    """
    Validate that a password meets strong password requirements.
    
    Requirements:
    - More than 12 characters
    - At least one lowercase letter
    - At least one uppercase letter
    - At least one number
    - At least one special symbol
    
    Args:
        password: The password to validate
        
    Returns:
        Tuple of (is_valid: bool, error_message: str)
    """
    if len(password) < 12:
        return False, "Password must be at least 12 characters long"
    
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one number"
    
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?~`]', password):
        return False, "Password must contain at least one special symbol (!@#$%^&*...)"
    
    return True, ""


def hash_password(password: str, salt: bytes = None) -> tuple[str, str]:
    """
    Hash a password using PBKDF2 with SHA-256.
    
    Args:
        password: Plain text password to hash
        salt: Optional salt (if None, generates random salt)
        
    Returns:
        Tuple of (hashed_password: str, salt: str) both base64 encoded
    """
    if salt is None:
        salt = get_random_bytes(16)  # 128-bit salt
    
    # PBKDF2 with 100k iterations (same as encryption key derivation)
    hashed = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=100000, hmac_hash_module=SHA256)
    
    # Return base64 encoded for JSON storage
    return base64.b64encode(hashed).decode('utf-8'), base64.b64encode(salt).decode('utf-8')


def verify_password(password: str, stored_hash: str, stored_salt: str) -> bool:
    """
    Verify a password against a stored hash and salt.
    
    Args:
        password: Plain text password to verify
        stored_hash: Base64 encoded stored hash
        stored_salt: Base64 encoded salt
        
    Returns:
        True if password matches, False otherwise
    """
    try:
        salt = base64.b64decode(stored_salt.encode('utf-8'))
        stored_hash_bytes = base64.b64decode(stored_hash.encode('utf-8'))
        
        # Compute hash with same salt
        computed_hash = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=100000, hmac_hash_module=SHA256)
        
        return computed_hash == stored_hash_bytes
    except Exception:
        return False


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
    print("  • At least 12 characters")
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
    
    # Store hashed passwords with salts
    real_hash, real_salt = hash_password(real_password)
    decoy_hash, decoy_salt = hash_password(decoy_password)
    
    passwords_data = {
        "real": real_hash,
        "real_salt": real_salt,
        "decoy": decoy_hash,
        "decoy_salt": decoy_salt,
        "version": 2  # Mark as new format
    }
    
    with open(PASSWORDS_FILE, 'w') as f:
        json.dump(passwords_data, f, indent=2)
    
    print("\n✓ Passwords saved successfully!")
    print("=" * 50 + "\n")


def check_password(entered_password: str) -> str:
    """
    Check if the entered password matches REAL, DECOY, or neither.
    Supports both new format (PBKDF2 with salt) and old format (SHA-256, backward compatibility).
    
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
    
    # Check if new format (has salts) or old format
    is_new_format = passwords_data.get("version") == 2 or "real_salt" in passwords_data
    
    if is_new_format:
        # New format: PBKDF2 with salt
        real_hash = passwords_data.get("real")
        real_salt = passwords_data.get("real_salt")
        decoy_hash = passwords_data.get("decoy")
        decoy_salt = passwords_data.get("decoy_salt")
        
        if real_hash and real_salt and verify_password(entered_password, real_hash, real_salt):
            return "real"
        elif decoy_hash and decoy_salt and verify_password(entered_password, decoy_hash, decoy_salt):
            return "decoy"
        else:
            return "invalid"
    else:
        # Old format: SHA-256 (backward compatibility)
        entered_hash = hashlib.sha256(entered_password.encode('utf-8')).hexdigest()
        
        if entered_hash == passwords_data.get("real"):
            return "real"
        elif entered_hash == passwords_data.get("decoy"):
            return "decoy"
        else:
            return "invalid"
    
    return "invalid"


def get_decoy_key() -> str:
    """
    Get the decoy encryption key. 
    
    Instead of hardcoding "decoyvault", we derive it from the stored decoy password hash.
    This makes it unique per installation while still being deterministic.
    The key is derived using PBKDF2 from the decoy password hash + a fixed salt.
    
    Returns:
        Decoy key string (used as password for encrypt_file/decrypt_file)
    """
    if not os.path.exists(PASSWORDS_FILE):
        # Fallback for backward compatibility
        return "decoyvault"
    
    try:
        with open(PASSWORDS_FILE, 'r') as f:
            passwords_data = json.load(f)
        
        # Derive decoy key from stored decoy hash (not the plaintext password)
        # This ensures it's unique per installation but deterministic
        decoy_hash = passwords_data.get("decoy", "")
        if not decoy_hash:
            return "decoyvault"
        
        # Use the decoy hash as input to PBKDF2 (with fixed salt for determinism)
        # This way the decoy key is unique per installation but not hardcoded
        from Crypto.Protocol.KDF import PBKDF2
        from Crypto.Hash import SHA256
        
        fixed_salt = b"decoy_key_salt_v1"
        # Use decoy hash as the "password" for PBKDF2
        decoy_key_bytes = PBKDF2(decoy_hash.encode('utf-8'), fixed_salt, dkLen=32, count=50000, hmac_hash_module=SHA256)
        
        # Convert to base64 string (first 32 chars for consistency)
        import base64
        key_str = base64.b64encode(decoy_key_bytes).decode('utf-8')[:32]
        return key_str
        
    except Exception:
        # Fallback for backward compatibility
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
