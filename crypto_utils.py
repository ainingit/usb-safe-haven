"""
crypto_utils.py - Cryptographic utilities for USB Safe Haven

Implements AES-256-CBC encryption and decryption for vault files.
Key derivation uses SHA-256 hash of the password.
"""

import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


# AES block size in bytes
BLOCK_SIZE = 16


def derive_key(password: str) -> bytes:
    """
    Derive a 256-bit AES key from a password using SHA-256.
    
    Args:
        password: The password string
        
    Returns:
        32-byte key suitable for AES-256
    """
    return hashlib.sha256(password.encode('utf-8')).digest()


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
    Encrypt a file using AES-256-CBC.
    
    The encrypted file is saved with '.enc' extension.
    The original plaintext file is deleted after successful encryption.
    The encrypted file format: IV (16 bytes) + Ciphertext
    
    Args:
        file_path: Path to the file to encrypt
        password: Password used to derive the encryption key
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    
    # Read the original file
    with open(file_path, 'rb') as f:
        plaintext = f.read()
    
    # Derive key and generate random IV
    key = derive_key(password)
    iv = get_random_bytes(BLOCK_SIZE)
    
    # Pad and encrypt
    padded_data = pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded_data)
    
    # Write encrypted file (IV + ciphertext)
    encrypted_path = file_path + ".enc"
    with open(encrypted_path, 'wb') as f:
        f.write(iv + ciphertext)
    
    # Delete original file
    try:
        os.remove(file_path)
    except OSError as e:
        print(f"Warning: Could not delete original file: {e}")
    
    print(f"[INFO] Encrypted: {os.path.basename(encrypted_path)}")


def decrypt_file(file_path: str, password: str) -> str:
    """
    Decrypt a .enc file using AES-256-CBC.
    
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
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    
    if len(encrypted_data) < BLOCK_SIZE + BLOCK_SIZE:
        raise ValueError("Encrypted file is too small (corrupted?)")
    
    # Extract IV and ciphertext
    iv = encrypted_data[:BLOCK_SIZE]
    ciphertext = encrypted_data[BLOCK_SIZE:]
    
    # Derive key and decrypt
    key = derive_key(password)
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
