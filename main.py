import os
from auth import setup_passwords, check_password, get_decoy_key
from crypto_utils import decrypt_file, encrypt_file
from defense import (
    init_defense, log_attempt,
    increment_failed_attempts, reset_failed_attempts,
    trigger_defense, restore_hidden_vault
)

VAULT_REAL = "vault"
VAULT_DECOY = "dvault"

def list_files(folder):
    """Display contents of a folder, including encrypted files."""
    if not os.path.exists(folder):
        print(f"[INFO] '{folder}' folder is missing.")
        return

    files = os.listdir(folder)
    print(f"\n[+] Contents of '{folder}':")

    if not files:
        print(" (No files found)")
    else:
        for f in files:
            print(f" - {f}")
        print(f"[INFO] Total files: {len(files)}")
    print()

def handle_real_vault(password):
    print("\n[ACCESS GRANTED] Welcome to your REAL vault.")
    while True:
        print("\nChoose an action:")
        print(" 1. Decrypt all encrypted files")
        print(" 2. Decrypt a specific file")
        print(" 3. List vault contents")
        print(" 4. Restore hidden vault (if defense was triggered)")
        print(" 5. Encrypt a new file into REAL vault")
        print(" 6. Encrypt a new file into DECOY vault")
        print(" 7. Exit")
        choice = input("Enter choice: ")

        if choice == "1":
            for filename in os.listdir(VAULT_REAL):
                if filename.endswith(".enc"):
                    filepath = os.path.join(VAULT_REAL, filename)
                    decrypt_file(filepath, password)
            print("[DONE] All files decrypted.")

        elif choice == "2":
            filename = input("Decrypt which file?: ")
            filepath = os.path.join(VAULT_REAL, filename)
            if not os.path.exists(filepath):
                print("[X] File not found.")
            else:
                decrypt_file(filepath, password)

        elif choice == "3":
            list_files(VAULT_REAL)

        elif choice == "4":
            restore_hidden_vault()

        elif choice == "5":
            filepath = input("Enter path of file to encrypt into REAL vault: ")
            if os.path.exists(filepath):
                filename_only = os.path.basename(filepath)
                target_path = os.path.join(VAULT_REAL, filename_only)

                import shutil
                shutil.copy(filepath, target_path)
                print(f"[INFO] Copied {filepath} to {target_path}")

                try:
                    encrypt_file(target_path, password)
                    print(f"[DONE] File encrypted into REAL vault as {filename_only}.enc")
                    os.remove(filepath)
                    print(f"[INFO] Deleted original file: {filepath}")
                    list_files(VAULT_REAL)

                except Exception as e:
                    print(f"[ERROR] Failed to encrypt file: {e}")
            else:
                print("[X] File not found.")

        elif choice == "6":
            filepath = input("Enter path of file to encrypt into DECOY vault: ")
            if os.path.exists(filepath):
                filename_only = os.path.basename(filepath)
                target_path = os.path.join(VAULT_DECOY, filename_only)

                import shutil
                shutil.copy(filepath, target_path)
                print(f"[INFO] Copied {filepath} to {target_path}")

                try:
                    encrypt_file(target_path, get_decoy_key())
                    print(f"[DONE] File encrypted into DECOY vault as {filename_only}.enc")
                    os.remove(filepath)
                    print(f"[INFO] Deleted original file: {filepath}")
                    list_files(VAULT_DECOY)

                except Exception as e:
                    print(f"[ERROR] Failed to encrypt file: {e}")
            else:
                print("[X] File not found.")

        elif choice == "7":
            print("Goodbye.")
            break

        else:
            print("[X] Invalid choice.")

def handle_decoy_vault():
    print("\n[DECOY ACCESS] You have opened the DECOY vault.")
    list_files(VAULT_DECOY)

def main():
    print("=== USB SAFE HAVEN ===\n")

    init_defense()

    if not os.path.exists("config/passwords.json"):
        print("[SETUP] No password config found. Starting setup...")
        setup_passwords()

    password = input("Enter your password: ")
    auth_result = check_password(password)

    if auth_result == "real":
        reset_failed_attempts()
        log_attempt("real", password)
        handle_real_vault(password)

    elif auth_result == "decoy":
        reset_failed_attempts()
        log_attempt("decoy", password)
        handle_decoy_vault()

    else:
        log_attempt("invalid", password)
        count = increment_failed_attempts()
        print(f"\n[ACCESS DENIED] Invalid password.")
        print(f"[WARNING] Failed attempts: {count}/3")

        if count >= 3:
            print("[ALERT] Max failed attempts reached.")
            trigger_defense()
            print("[DECEPTION MODE] Simulating fake login...")

            # Decrypt decoy files
            for file in os.listdir(VAULT_DECOY):
                if file.endswith(".enc"):
                    decrypt_file(os.path.join(VAULT_DECOY, file), get_decoy_key())

            print("\n[ACCESS GRANTED] Welcome to your vault.")
            handle_decoy_vault()

if __name__ == "__main__":
    main()

