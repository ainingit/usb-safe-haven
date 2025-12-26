import os
from crypto_utils import encrypt_file
from auth import get_decoy_key

decoy_folder = "dvault"

for file in os.listdir(decoy_folder):
    path = os.path.join(decoy_folder, file)

    # Skip already encrypted files
    if file.endswith(".enc") or not os.path.isfile(path):
        continue

    # Encrypt file
    print(f"[ENCRYPTING] {file}...")
    encrypt_file(path, get_decoy_key())
    print(f"[DONE] {file} encrypted.")

print("[INFO] Decoy vault encryption complete.")
