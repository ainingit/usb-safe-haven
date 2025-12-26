"""
defense.py - Defense mechanisms for USB Safe Haven

Handles failed login attempts, logging, and vault hiding ("memory loss" mode).
After too many failed attempts, the real vault is hidden to protect sensitive data.
"""

import os
import json
import hashlib
import base64
from datetime import datetime
from paths import BASE_DIR, CONFIG_DIR, LOGS_DIR, VAULT_REAL, VAULT_DECOY, PASSWORDS_FILE


# Constants
ATTEMPTS_PATH = os.path.join(CONFIG_DIR, "attempts.json")
LOG_FILE = os.path.join(LOGS_DIR, "access.log")
LOG_FILE_ENCRYPTED = os.path.join(LOGS_DIR, "access.log.enc")
MAX_FAILED_ATTEMPTS = 3


def _migrate_old_logs() -> None:
    """
    Migrate old plain text logs to encrypted format.
    This is called once during initialization if old logs exist.
    """
    if not os.path.exists(LOG_FILE):
        return  # No old logs to migrate
    
    log_key = _get_log_encryption_key()
    if not log_key:
        return  # Can't encrypt without key
    
    try:
        # Read old log content
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            old_content = f.read()
        
        # Hash any plain text passwords in old logs
        lines = old_content.split('\n')
        migrated_lines = []
        for line in lines:
            if 'Password:' in line and 'Password Hash:' not in line:
                # Extract password if present
                if '| Password: ' in line:
                    parts = line.split('| Password: ')
                    if len(parts) == 2:
                        password = parts[1].strip()
                        password_hash = _hash_password_for_logging(password)
                        line = parts[0] + f"| Password Hash: {password_hash}"
            migrated_lines.append(line)
        
        migrated_content = '\n'.join(migrated_lines)
        
        # Write to buffer and encrypt
        buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
        with open(buffer_file, 'w', encoding='utf-8') as f:
            f.write(migrated_content)
        
        # Encrypt buffer
        _encrypt_log_buffer(log_key)
        
        # Delete old plain text log
        try:
            os.remove(LOG_FILE)
        except:
            pass
    except Exception:
        # If migration fails, keep old log (better than losing data)
        pass


def init_defense() -> None:
    """
    Initialize the defense system.
    
    Creates necessary directories and initializes attempts.json if missing.
    Should be called at application startup.
    """
    # Ensure directories exist
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)
    
    # Migrate old plain text logs to encrypted format
    _migrate_old_logs()
    
    # Hide sensitive folders from File Explorer
    try:
        from folder_security import hide_sensitive_folders, hide_folder
        hide_sensitive_folders()
        
        # Also hide the log buffer file if it exists
        buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
        if os.path.exists(buffer_file):
            hide_folder(buffer_file)
    except (ImportError, Exception):
        # Silently continue if hiding fails - don't break the app
        pass
    
    # Initialize attempts file if it doesn't exist
    if not os.path.exists(ATTEMPTS_PATH):
        with open(ATTEMPTS_PATH, 'w') as f:
            json.dump({"failed_attempts": 0}, f, indent=2)


def _get_log_encryption_key() -> bytes:
    """
    Get the encryption key for logs, derived from the real password hash.
    This allows logs to be encrypted without needing the actual password.
    
    Returns:
        Encryption key bytes (32 bytes), or None if passwords.json doesn't exist
    """
    if not os.path.exists(PASSWORDS_FILE):
        return None
    
    try:
        with open(PASSWORDS_FILE, 'r') as f:
            passwords_data = json.load(f)
        
        # Use the real password hash to derive a log encryption key
        real_hash = passwords_data.get("real", "")
        if not real_hash:
            return None
        
        # Derive a key from the hash (using SHA-256)
        # This ensures logs are encrypted even when user is not logged in
        key_bytes = hashlib.sha256((real_hash + "log_encryption_key").encode('utf-8')).digest()
        return key_bytes  # Return 32 bytes directly
    except (json.JSONDecodeError, IOError):
        return None


def _encrypt_log_file_direct(file_path: str, key: bytes) -> None:
    """
    Encrypt a log file directly using a key (not password).
    Uses fixed salt for consistency.
    
    Args:
        file_path: Path to the file to encrypt
        key: 32-byte encryption key
    """
    from crypto_utils import pad, compute_hmac, BLOCK_SIZE
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
    import hashlib
    
    if not os.path.exists(file_path):
        return
    
    # Read the file
    with open(file_path, 'rb') as f:
        plaintext = f.read()
    
    if not plaintext.strip():
        return  # Empty file, nothing to encrypt
    
    # Use fixed salt for log encryption (derived from key for consistency)
    salt = hashlib.sha256(key + b"log_salt").digest()[:16]
    iv = get_random_bytes(BLOCK_SIZE)
    
    # Pad and encrypt
    padded_data = pad(plaintext)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded_data)
    
    # Compute HMAC
    hmac_key = hashlib.sha256(key + b"hmac").digest()
    hmac_tag = compute_hmac(hmac_key, iv + ciphertext)
    
    # Write encrypted file (Salt + IV + Ciphertext + HMAC)
    encrypted_path = file_path + ".enc"
    with open(encrypted_path, 'wb') as f:
        f.write(salt + iv + ciphertext + hmac_tag)
    
    # Delete original file
    try:
        os.remove(file_path)
    except:
        pass


def _decrypt_log_file_direct(file_path: str, key: bytes) -> str:
    """
    Decrypt a log file directly using a key (not password).
    
    Args:
        file_path: Path to the .enc file to decrypt
        key: 32-byte decryption key
        
    Returns:
        Path to decrypted file
    """
    from crypto_utils import unpad, verify_hmac, BLOCK_SIZE
    from Crypto.Cipher import AES
    import hashlib
    
    if not file_path.endswith('.enc'):
        raise ValueError("File must have .enc extension")
    
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    
    # Read encrypted file
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
    
    if len(encrypted_data) < 64:
        raise ValueError(f"File too small: {len(encrypted_data)} bytes")
    
    # Extract components
    salt = encrypted_data[:16]
    iv = encrypted_data[16:32]
    hmac_tag = encrypted_data[-32:]
    ciphertext = encrypted_data[32:-32]
    
    # Verify HMAC
    hmac_key = hashlib.sha256(key + b"hmac").digest()
    if not verify_hmac(hmac_key, iv + ciphertext, hmac_tag):
        raise ValueError(
            f"HMAC verification failed - file may be corrupted or tampered with.\n"
            f"File: {os.path.basename(file_path)}\n"
            f"Size: {len(encrypted_data)} bytes"
        )
    
    # Decrypt
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_plaintext = cipher.decrypt(ciphertext)
    
    # Remove padding
    plaintext = unpad(padded_plaintext)
    
    # Write decrypted file
    decrypted_path = file_path[:-4]  # Remove '.enc'
    with open(decrypted_path, 'wb') as f:
        f.write(plaintext)
    
    return decrypted_path


def _hash_password_for_logging(password: str) -> str:
    """
    Hash a password for logging purposes to avoid storing plain text.
    
    Args:
        password: The password to hash
        
    Returns:
        First 8 characters of SHA-256 hash (for identification without revealing password)
    """
    if password == "N/A" or not password:
        return "N/A"
    
    # Hash the password and return first 8 chars for identification
    # This allows detecting if same password was tried multiple times
    # without revealing the actual password
    hash_obj = hashlib.sha256(password.encode('utf-8'))
    return hash_obj.hexdigest()[:8] + "..."


def log_attempt(status: str, password_entered: str = "N/A") -> None:
    """
    Log an access attempt to an encrypted log file.
    
    Passwords are hashed before logging to prevent plain text storage.
    Uses a buffer file that gets encrypted periodically for efficiency.
    
    Args:
        status: The result of the attempt ("real", "decoy", "invalid", "defense_triggered", etc.)
        password_entered: The password that was entered (will be hashed before logging)
    """
    # Ensure logs directory exists
    os.makedirs(LOGS_DIR, exist_ok=True)
    
    # Hide sensitive folders (in case they were just created)
    try:
        from folder_security import hide_sensitive_folders
        hide_sensitive_folders()
    except ImportError:
        pass
    
    # Hash password for logging (don't store plain text)
    password_hash = _hash_password_for_logging(password_entered)
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"[{timestamp}] Status: {status} | Password Hash: {password_hash}\n"
    
    # Get encryption key for logs (returns bytes)
    log_key = _get_log_encryption_key()
    
    if log_key:
        # Use a buffer file approach: append to plain text buffer, encrypt periodically
        buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
        
        try:
            # Append to buffer file (plain text, but hidden)
            with open(buffer_file, 'a', encoding='utf-8') as f:
                f.write(log_entry)
            
            # Encrypt buffer periodically (every 10 entries or if buffer is large)
            # Check buffer size
            buffer_size = os.path.getsize(buffer_file) if os.path.exists(buffer_file) else 0
            
            # Encrypt if buffer is large enough (> 1KB) or if encrypted log doesn't exist
            if buffer_size > 1024 or not os.path.exists(LOG_FILE_ENCRYPTED):
                _encrypt_log_buffer(log_key)
        except IOError:
            # If writing fails, silently continue (don't break the app)
            pass
    else:
        # No encryption key available - don't log to prevent plain text storage
        # This happens if passwords.json doesn't exist yet
        pass


def _encrypt_log_buffer(log_key: bytes) -> None:
    """
    Encrypt the log buffer and append to the encrypted log file.
    
    Args:
        log_key: The encryption key for logs
    """
    buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
    
    if not os.path.exists(buffer_file):
        return
    
    try:
        # Read buffer content
        with open(buffer_file, 'r', encoding='utf-8') as f:
            buffer_content = f.read()
        
        if not buffer_content.strip():
            return  # Empty buffer, nothing to encrypt
        
        # If encrypted log exists, decrypt it, append buffer, re-encrypt
        if os.path.exists(LOG_FILE_ENCRYPTED):
            try:
                # Decrypt existing log
                decrypted_log = _decrypt_log_file_direct(LOG_FILE_ENCRYPTED, log_key)
                
                # Append buffer content
                with open(decrypted_log, 'a', encoding='utf-8') as f:
                    f.write(buffer_content)
                
                # Re-encrypt
                _encrypt_log_file_direct(decrypted_log, log_key)
                
                # Clear buffer
                with open(buffer_file, 'w', encoding='utf-8') as f:
                    f.write('')
            except Exception as e:
                # If decryption fails, encrypt buffer separately
                # This shouldn't happen, but handle gracefully
                temp_buffer = os.path.join(LOGS_DIR, ".temp_buffer.txt")
                with open(temp_buffer, 'w', encoding='utf-8') as f:
                    f.write(buffer_content)
                _encrypt_log_file_direct(temp_buffer, log_key)
                
                # For now, just keep the new encrypted buffer
                # In future, could merge encrypted logs, but that's complex
                if os.path.exists(temp_buffer + ".enc"):
                    # Backup old log and use new one
                    backup_path = LOG_FILE_ENCRYPTED + ".backup"
                    if os.path.exists(LOG_FILE_ENCRYPTED):
                        try:
                            os.rename(LOG_FILE_ENCRYPTED, backup_path)
                        except:
                            pass
                    os.rename(temp_buffer + ".enc", LOG_FILE_ENCRYPTED)
                
                # Clear buffer
                with open(buffer_file, 'w', encoding='utf-8') as f:
                    f.write('')
        else:
            # First time - encrypt buffer directly
            _encrypt_log_file_direct(buffer_file, log_key)
            
            # Rename to encrypted log file
            if os.path.exists(buffer_file + ".enc"):
                os.rename(buffer_file + ".enc", LOG_FILE_ENCRYPTED)
            
            # Clear buffer
            with open(buffer_file, 'w', encoding='utf-8') as f:
                f.write('')
    except Exception:
        # If encryption fails, keep buffer for next attempt
        # Don't raise exception to avoid breaking the app
        pass


def decrypt_logs(real_password: str = None) -> str:
    """
    Decrypt and return the access logs for viewing.
    The log encryption key is derived from the stored real password hash,
    so the actual password is not required (but can be provided for verification).
    
    Args:
        real_password: Optional - not used, kept for API compatibility
        
    Returns:
        Decrypted log contents as string, or error message
    """
    # First, encrypt any remaining buffer
    log_key = _get_log_encryption_key()
    if log_key:
        _encrypt_log_buffer(log_key)
    
    if not os.path.exists(LOG_FILE_ENCRYPTED):
        # Check if there's a buffer file
        buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
        if os.path.exists(buffer_file):
            with open(buffer_file, 'r', encoding='utf-8') as f:
                return f.read()
        return "No encrypted logs found."
    
    try:
        if not log_key:
            return "Error: Could not derive log encryption key. Logs may not be encrypted yet."
        
        # Decrypt the log file
        decrypted_path = _decrypt_log_file_direct(LOG_FILE_ENCRYPTED, log_key)
        
        # Read decrypted content
        with open(decrypted_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Also check buffer file
        buffer_file = os.path.join(LOGS_DIR, ".log_buffer.txt")
        if os.path.exists(buffer_file):
            with open(buffer_file, 'r', encoding='utf-8') as f:
                buffer_content = f.read()
            if buffer_content:
                content += buffer_content
        
        # Re-encrypt the log file immediately after reading
        _encrypt_log_file_direct(decrypted_path, log_key)
        
        return content
    except Exception as e:
        return f"Error decrypting logs: {str(e)}"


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
    
    current_count = data.get("failed_attempts", 0)
    data["failed_attempts"] = current_count + 1
    
    try:
        with open(ATTEMPTS_PATH, 'w') as f:
            json.dump(data, f, indent=2)
    except IOError as e:
        # If write fails, log it but don't crash
        print(f"Warning: Could not write attempts file: {e}")
    
    return data["failed_attempts"]


def reset_failed_attempts() -> None:
    """
    Reset the failed attempts counter to zero.
    Called after successful login (real or decoy).
    """
    init_defense()  # Ensure file exists
    
    with open(ATTEMPTS_PATH, 'w') as f:
        json.dump({"failed_attempts": 0}, f, indent=2)


def encrypt_decoy_vault_files(vault_path: str = None) -> int:
    """
    Re-encrypt all decrypted files in the decoy vault.
    
    This ensures the decoy vault looks normal (all files encrypted)
    when an attacker accesses it after defense is triggered.
    
    IMPORTANT: This function ensures ALL files in the decoy vault are encrypted
    (have .enc extension) after defense mode is triggered.
    
    Args:
        vault_path: Optional explicit path to the decoy vault. If not provided,
                    automatically determines the path (decoy vault might be renamed
                    to "vault" after defense mode).
    
    Returns:
        Number of files encrypted
    """
    from crypto_utils import encrypt_file
    from auth import get_decoy_key
    
    # If no explicit path provided, determine which vault path to use
    if vault_path is None:
        # Decoy vault might be renamed to "vault" after defense mode
        vault_path = VAULT_DECOY if os.path.exists(VAULT_DECOY) else (VAULT_REAL if os.path.exists(VAULT_REAL) else None)
    
    if not vault_path or not os.path.exists(vault_path):
        return 0
    
    decoy_key = get_decoy_key()
    encrypted_count = 0
    
    try:
        files = os.listdir(vault_path)
        log_attempt("defense_list_files", f"Found {len(files)} files in '{vault_path}': {files}")
        
        if not files:
            return 0  # Empty vault, nothing to encrypt
        
        for filename in files:
            file_path = os.path.join(vault_path, filename)
            
            # Only process files (not directories)
            if not os.path.isfile(file_path):
                continue
            
            # Skip already encrypted files - these should be preserved as-is
            if filename.endswith('.enc'):
                log_attempt("defense_skip_encrypted", f"Preserving encrypted file: {filename}")
                continue
            
            # Encrypt all non-encrypted files to ensure everything appears encrypted
            try:
                encrypt_file(file_path, decoy_key)
                encrypted_count += 1
                log_attempt("defense_file_encrypted", f"Encrypted {filename}")
            except ValueError as e:
                # File is already encrypted (shouldn't happen due to check above, but handle it)
                log_attempt("defense_skip_encrypted", f"Skipped already encrypted {filename}")
                continue
            except Exception as e:
                # Log the error but continue with other files
                log_attempt("defense_encrypt_error", f"Failed to encrypt {filename}: {str(e)}")
                continue  # Continue with other files
    except OSError as e:
        log_attempt("defense_list_error", f"Failed to list decoy vault '{vault_path}': {str(e)}")
        return 0
    
    return encrypted_count


def trigger_defense() -> None:
    """
    Trigger the "memory loss" / self-defense mode.
    
    1. Hides the REAL vault by renaming it to a hidden folder
    2. Re-encrypts any decrypted files in the DECOY vault (skips already-encrypted .enc files)
    3. Renames the DECOY vault to "vault" so it appears as the real vault
    
    This protects sensitive data after too many failed login attempts.
    
    IMPORTANT: This function preserves all existing encrypted files (.enc) in the decoy vault.
    """
    # First, encrypt any decrypted files in decoy vault
    # This will skip files that already have .enc extension
    log_attempt("defense_trigger_start", "Defense mode triggered")
    decoy_encrypted = encrypt_decoy_vault_files(VAULT_DECOY)
    if decoy_encrypted > 0:
        log_attempt("defense_decoy_encrypted", f"Encrypted {decoy_encrypted} decoy files")
        print(f"[DEFENSE] Encrypted {decoy_encrypted} decoy vault files")
    else:
        log_attempt("defense_decoy_no_encrypt", "No files needed encryption (all already encrypted)")
    
    # Hide the real vault
    if os.path.exists(VAULT_REAL):
        # Generate hidden folder name with timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        hidden_name = f".locked_{timestamp}"
        hidden_path = os.path.join(BASE_DIR, hidden_name)
        
        try:
            os.rename(VAULT_REAL, hidden_path)
            
            # Set Windows file attributes to hide the folder
            try:
                from folder_security import hide_folder
                hide_folder(hidden_path)
            except (ImportError, Exception):
                # If hiding fails, continue anyway - at least it's renamed
                pass
            
            log_attempt("defense_triggered", f"Vault hidden as {hidden_name}")
            print(f"[DEFENSE] Vault hidden as '{hidden_name}'")
        except OSError as e:
            log_attempt("defense_error", f"Failed to hide vault: {e}")
            print(f"Error: Could not hide vault: {e}")
    
    # Rename decoy vault to "vault" so it appears as the real vault
    if os.path.exists(VAULT_DECOY) and not os.path.exists(VAULT_REAL):
        try:
            # Log files before rename to verify they exist
            files_before = os.listdir(VAULT_DECOY) if os.path.exists(VAULT_DECOY) else []
            log_attempt("defense_before_rename", f"Files in decoy vault before rename: {files_before}")
            
            # Use shutil.move instead of os.rename for better cross-platform compatibility
            # This ensures files are preserved during the rename operation
            import shutil
            shutil.move(VAULT_DECOY, VAULT_REAL)
            
            # Verify files after rename - they should all be preserved
            if os.path.exists(VAULT_REAL):
                files_after = os.listdir(VAULT_REAL)
                log_attempt("defense_after_rename", f"Files in vault after rename: {files_after}")
                
                # Verify file count matches (files should be preserved)
                if len(files_before) != len(files_after):
                    log_attempt("defense_rename_warning", 
                              f"File count mismatch! Before: {len(files_before)}, After: {len(files_after)}")
                    print(f"[WARNING] File count changed during rename: {len(files_before)} -> {len(files_after)}")
                else:
                    log_attempt("defense_rename_success", f"All {len(files_before)} files preserved during rename")
            else:
                log_attempt("defense_rename_error", "VAULT_REAL does not exist after rename!")
                print("[ERROR] Vault rename failed - target does not exist")
            
            log_attempt("defense_decoy_renamed", "Decoy vault renamed to 'vault'")
            print(f"[DEFENSE] Decoy vault renamed to 'vault'")
        except (OSError, shutil.Error) as e:
            log_attempt("defense_rename_error", f"Failed to rename decoy vault: {e}")
            print(f"Error: Could not rename decoy vault: {e}")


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
    
    If VAULT_REAL exists (decoy vault renamed to "vault"), it will be renamed back to VAULT_DECOY
    before restoring the real vault.
    
    Returns:
        True if restoration was successful, False otherwise
    """
    hidden_vaults = find_hidden_vaults()
    
    if not hidden_vaults:
        print("No hidden vaults found.")
        return False
    
    # If VAULT_REAL exists, it's actually the decoy vault (renamed during defense mode)
    # Rename it back to VAULT_DECOY first
    if os.path.exists(VAULT_REAL):
        if os.path.exists(VAULT_DECOY):
            print("Error: Both VAULT_REAL and VAULT_DECOY exist. Cannot restore.")
            return False
        try:
            os.rename(VAULT_REAL, VAULT_DECOY)
            log_attempt("vault_decoy_restored", "Decoy vault renamed back to 'dvault'")
            print("[INFO] Decoy vault renamed back to 'dvault'")
        except OSError as e:
            print(f"Error: Could not rename decoy vault back: {e}")
            return False
    
    # Get the most recent hidden vault
    most_recent = hidden_vaults[0]
    
    try:
        # Unhide the folder before renaming (to ensure it's visible after restore)
        try:
            from folder_security import unhide_folder
            unhide_folder(most_recent)
        except (ImportError, Exception):
            # If unhiding fails, continue anyway
            pass
        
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
