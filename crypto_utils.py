"""
crypto_utils.py - Cryptographic utilities for USB Safe Haven

Implements AES-256-CBC encryption and decryption for vault files.
Uses PBKDF2 for key derivation and HMAC-SHA256 for integrity/authentication.
"""

import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import HMAC, SHA256


# AES block size in bytes
BLOCK_SIZE = 16
# PBKDF2 parameters
PBKDF2_ITERATIONS = 100000  # OWASP recommended minimum
HMAC_SIZE = 32  # SHA-256 HMAC output size


def derive_key(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """
    Derive a 256-bit AES key from a password using PBKDF2.
    
    Args:
        password: The password string
        salt: Optional salt (if None, generates random salt)
        
    Returns:
        Tuple of (key: bytes, salt: bytes)
    """
    if salt is None:
        salt = get_random_bytes(16)  # 128-bit salt
    
    # PBKDF2 with SHA-256, 100k iterations
    key = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)
    return key, salt


def compute_hmac(key: bytes, data: bytes) -> bytes:
    """
    Compute HMAC-SHA256 for data integrity/authentication.
    
    Args:
        key: HMAC key
        data: Data to authenticate
        
    Returns:
        HMAC tag (32 bytes)
    """
    hmac = HMAC.new(key, digestmod=SHA256)
    hmac.update(data)
    return hmac.digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """
    Verify HMAC-SHA256 tag.
    
    Args:
        key: HMAC key
        data: Data to verify
        tag: Expected HMAC tag
        
    Returns:
        True if tag is valid, False otherwise
    """
    try:
        hmac = HMAC.new(key, digestmod=SHA256)
        hmac.update(data)
        hmac.verify(tag)
        return True
    except ValueError:
        return False


def pad(data: bytes) -> bytes:
    """
    Apply PKCS#7 padding to make data length a multiple of BLOCK_SIZE.
    
    Args:
        data: Raw bytes to pad
        
    Returns:
        Padded bytes
    """
    padding_length = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    padding = bytes([padding_length] * padding_length)
    return data + padding


def unpad(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding from decrypted data.
    
    Args:
        data: Padded bytes
        
    Returns:
        Original unpadded bytes
        
    Raises:
        ValueError: If padding is invalid
    """
    if len(data) == 0:
        raise ValueError("Cannot unpad empty data")
    
    padding_length = data[-1]
    
    # Validate padding
    if padding_length < 1 or padding_length > BLOCK_SIZE:
        raise ValueError("Invalid padding length")
    
    # Check all padding bytes are correct
    for i in range(1, padding_length + 1):
        if data[-i] != padding_length:
            raise ValueError("Invalid padding bytes")
    
    return data[:-padding_length]


def encrypt_file(file_path: str, password: str) -> None:
    """
    Encrypt a file using AES-256-CBC with HMAC authentication.
    
    The encrypted file is saved with '.enc' extension.
    The original plaintext file is deleted after successful encryption.
    The encrypted file format: Salt (16) + IV (16) + Ciphertext + HMAC (32)
    
    Args:
        file_path: Path to the file to encrypt
        password: Password used to derive the encryption key
        
    Raises:
        ValueError: If the file already has .enc extension (already encrypted)
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    
    # Prevent double-encryption: don't encrypt files that already have .enc extension
    if file_path.endswith('.enc'):
        raise ValueError(f"File {file_path} is already encrypted (has .enc extension)")
    
    # Read the original file
    with open(file_path, 'rb') as f:
        plaintext = f.read()
    
    # Derive key with random salt and generate random IV
    key, salt = derive_key(password)
    iv = get_random_bytes(BLOCK_SIZE)
    
    # Pad and encrypt
    padded_data = pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded_data)
    
    # Compute HMAC over IV + ciphertext (authenticates both)
    hmac_key = hashlib.sha256(key + b"hmac").digest()  # Separate HMAC key
    hmac_tag = compute_hmac(hmac_key, iv + ciphertext)
    
    # Write encrypted file (Salt + IV + Ciphertext + HMAC)
    encrypted_path = file_path + ".enc"
    with open(encrypted_path, 'wb') as f:
        f.write(salt + iv + ciphertext + hmac_tag)
    
    # Delete original file
    try:
        os.remove(file_path)
    except OSError as e:
        print(f"Warning: Could not delete original file: {e}")
    
    print(f"[INFO] Encrypted: {os.path.basename(encrypted_path)}")


def decrypt_file(file_path: str, password: str) -> str:
    """
    Decrypt a .enc file using AES-256-CBC with HMAC verification.
    Supports both new format (with HMAC) and old format (backward compatibility).
    
    The decrypted file is saved without the '.enc' extension.
    The encrypted file is deleted after successful decryption.
    
    Args:
        file_path: Path to the .enc file to decrypt
        password: Password used to derive the decryption key
        
    Returns:
        Path to the decrypted file
        
    Raises:
        ValueError: If the file is not a .enc file or decryption fails
    """
    if not file_path.endswith('.enc'):
        raise ValueError("File must have .enc extension")
    
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    
    # Read encrypted file
    try:
        with open(file_path, 'rb') as f:
            encrypted_data = f.read()
    except IOError as e:
        raise ValueError(f"Failed to read file: {e} - file may be corrupted")
    
    if len(encrypted_data) < BLOCK_SIZE * 2:
        raise ValueError(f"Encrypted file is too small ({len(encrypted_data)} bytes) - file may be corrupted")
    
    # Detect format: new format has salt (16) + IV (16) + ciphertext + HMAC (32)
    # Minimum new format size: 16 + 16 + 0 + 32 = 64 bytes
    # Old format: IV (16) + ciphertext (minimum 16 for padding)
    is_new_format = len(encrypted_data) >= 64
    
    if is_new_format:
        # New secure format: Salt + IV + Ciphertext + HMAC
        if len(encrypted_data) < 64:
            raise ValueError(f"File too small for new format: {len(encrypted_data)} bytes (minimum 64)")
        
        salt = encrypted_data[:16]
        iv = encrypted_data[16:32]
        hmac_tag = encrypted_data[-32:]
        ciphertext = encrypted_data[32:-32]
        
        if len(ciphertext) < BLOCK_SIZE:
            raise ValueError(f"Ciphertext too small: {len(ciphertext)} bytes - file may be corrupted")
        
        # Derive key using salt
        try:
            key, _ = derive_key(password, salt)
        except Exception as e:
            raise ValueError(f"Key derivation failed: {e} - wrong password or corrupted file")
        
        # Verify HMAC before decrypting
        hmac_key = hashlib.sha256(key + b"hmac").digest()
        if not verify_hmac(hmac_key, iv + ciphertext, hmac_tag):
            # Provide more diagnostic information
            file_size = len(encrypted_data)
            raise ValueError(
                f"HMAC verification failed - file may be corrupted or tampered with.\n"
                f"File: {os.path.basename(file_path)}\n"
                f"Size: {file_size} bytes\n"
                f"This could indicate:\n"
                f"  - File corruption on storage device\n"
                f"  - Wrong decryption password/key\n"
                f"  - File was modified or tampered with"
            )
        
        # Decrypt
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_plaintext = cipher.decrypt(ciphertext)
    else:
        # Old format (backward compatibility): IV + Ciphertext
        # Use old SHA-256 key derivation for compatibility
        iv = encrypted_data[:BLOCK_SIZE]
        ciphertext = encrypted_data[BLOCK_SIZE:]
        
        # Old key derivation (SHA-256, no salt)
        key = hashlib.sha256(password.encode('utf-8')).digest()
        
        # Decrypt
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_plaintext = cipher.decrypt(ciphertext)
    
    # Remove padding
    try:
        plaintext = unpad(padded_plaintext)
    except ValueError as e:
        raise ValueError(f"Decryption failed (wrong password?): {e}")
    
    # Write decrypted file
    decrypted_path = file_path[:-4]  # Remove '.enc'
    with open(decrypted_path, 'wb') as f:
        f.write(plaintext)
    
    # Delete encrypted file
    try:
        os.remove(file_path)
    except OSError as e:
        print(f"Warning: Could not delete encrypted file: {e}")
    
    print(f"[INFO] Decrypted: {os.path.basename(decrypted_path)}")
    return decrypted_path


if __name__ == "__main__":
    # Simple test
    print("crypto_utils.py - AES-256-CBC encryption module")
    print("Import this module to use encrypt_file() and decrypt_file()")






