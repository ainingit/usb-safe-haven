"""
gui_main.py - Main GUI for USB Safe Haven

Provides Tkinter-based graphical interface for:
- Setup window (first-time password registration)
- Login window (password authentication)
- Real Vault window (sensitive data management)
- Decoy Vault window (fake data for deception)
"""

import os
import sys
import shutil
import platform
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# Import project modules
from paths import BASE_DIR, VAULT_REAL, VAULT_DECOY, CONFIG_DIR, PASSWORDS_FILE
from auth import check_password, passwords_exist, get_decoy_key, hash_password
from crypto_utils import encrypt_file, decrypt_file, derive_key, pad, unpad
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64
from defense import (
    init_defense, log_attempt, increment_failed_attempts,
    reset_failed_attempts, trigger_defense, find_hidden_vaults,
    MAX_FAILED_ATTEMPTS
)
from usb_detector import (
    get_usb_drives, register_usb_drive, get_registered_usb,
    is_owner_usb_connected, check_if_running_from_usb
)
import json
import re


def encrypt_decryption_key(decryption_key: str, login_password: str) -> str:
    """
    Encrypt the decryption key using the login password with PBKDF2.
    
    Args:
        decryption_key: The decryption key to encrypt
        login_password: The login password used to encrypt the key
        
    Returns:
        Base64-encoded encrypted key (Salt + IV + ciphertext)
    """
    # Derive key using PBKDF2 (generates random salt)
    key, salt = derive_key(login_password)
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Pad the decryption key
    padded_key = pad(decryption_key.encode('utf-8'))
    ciphertext = cipher.encrypt(padded_key)
    
    # Return Salt + IV + ciphertext as base64
    return base64.b64encode(salt + iv + ciphertext).decode('utf-8')


def decrypt_decryption_key(encrypted_key: str, login_password: str) -> str:
    """
    Decrypt the decryption key using the login password with PBKDF2.
    Supports both new format (with salt) and old format (backward compatibility).
    
    Args:
        encrypted_key: Base64-encoded encrypted key
        login_password: The login password used to decrypt the key
        
    Returns:
        The decrypted decryption key
        
    Raises:
        ValueError: If decryption fails (wrong password)
    """
    try:
        encrypted_data = base64.b64decode(encrypted_key.encode('utf-8'))
        
        # Check format: new format has salt (16) + IV (16) + ciphertext
        # Old format has IV (16) + ciphertext
        if len(encrypted_data) >= 32:
            # New format: Salt + IV + Ciphertext
            salt = encrypted_data[:16]
            iv = encrypted_data[16:32]
            ciphertext = encrypted_data[32:]
            
            # Derive key using stored salt
            key, _ = derive_key(login_password, salt)
        else:
            # Old format: IV + Ciphertext (backward compatibility)
            iv = encrypted_data[:16]
            ciphertext = encrypted_data[16:]
            
            # Old key derivation (SHA-256, no salt)
            import hashlib
            key = hashlib.sha256(login_password.encode('utf-8')).digest()
        
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_key = cipher.decrypt(ciphertext)
        
        # Unpad
        decryption_key = unpad(padded_key).decode('utf-8')
        return decryption_key
    except Exception as e:
        raise ValueError(f"Failed to decrypt decryption key: {e}")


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


# Global variable to store the current decryption key (for encryption/decryption)
current_decryption_key = None


def prompt_for_decryption_key(parent, title="Enter Decryption Key"):
    """
    Prompt user to enter the decryption key.
    Returns the key if entered, None if cancelled.
    """
    dialog = tk.Toplevel(parent)
    dialog.title(title)
    dialog.geometry("350x150")
    dialog.resizable(False, False)
    dialog.transient(parent)
    dialog.grab_set()
    
    # Center on parent
    dialog.update_idletasks()
    x = parent.winfo_x() + (parent.winfo_width() // 2) - 175
    y = parent.winfo_y() + (parent.winfo_height() // 2) - 75
    dialog.geometry(f"+{x}+{y}")
    
    result = {"key": None}
    
    ttk.Label(dialog, text="Enter your decryption key:", font=("Segoe UI", 10)).pack(pady=(20, 5))
    
    key_entry = ttk.Entry(dialog, show="*", width=35, font=("Segoe UI", 10))
    key_entry.pack(pady=5)
    key_entry.focus_set()
    
    def on_submit():
        result["key"] = key_entry.get()
        dialog.destroy()
    
    def on_cancel():
        dialog.destroy()
    
    key_entry.bind("<Return>", lambda e: on_submit())
    key_entry.bind("<Escape>", lambda e: on_cancel())
    
    btn_frame = ttk.Frame(dialog)
    btn_frame.pack(pady=15)
    
    ttk.Button(btn_frame, text="OK", command=on_submit, width=10).pack(side=tk.LEFT, padx=5)
    ttk.Button(btn_frame, text="Cancel", command=on_cancel, width=10).pack(side=tk.LEFT, padx=5)
    
    dialog.wait_window()
    return result["key"]


def open_with_default_app(file_path: str) -> bool:
    """
    Open a file with the system's default application.
    
    Args:
        file_path: Path to the file to open
        
    Returns:
        True if successful, False otherwise
    """
    try:
        system = platform.system()
        if system == "Windows":
            os.startfile(file_path)
        elif system == "Darwin":  # macOS
            subprocess.Popen(["open", file_path])
        else:  # Linux and others
            subprocess.Popen(["xdg-open", file_path])
        return True
    except Exception as e:
        messagebox.showerror("Error", f"Could not open file:\n{e}")
        return False


def ensure_vault_exists(vault_path: str) -> None:
    """Create vault directory if it doesn't exist."""
    os.makedirs(vault_path, exist_ok=True)


class SetupWindow:
    """
    First-time setup window for registering REAL and DECOY passwords.
    
    This window appears on first launch when no passwords have been configured.
    The user must set up both passwords before they can use the application.
    """
    
    def __init__(self, root: tk.Tk, on_complete_callback):
        self.root = root
        self.on_complete = on_complete_callback
        
        self.root.title("USB Safe Haven - First Time Setup")
        self.root.geometry("500x600")
        self.root.resizable(True, True)
        self.root.minsize(500, 400)
        
        
        # Center the window
        self.center_window()
        
        # Configure style
        self.setup_styles()
        
        # Build UI
        self.create_widgets()
    
    def center_window(self):
        """Center the window on screen."""
        self.root.update_idletasks()
        width = 500
        height = 600
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")
    
    def setup_styles(self):
        """Configure ttk styles."""
        style = ttk.Style()
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10))
        style.configure("Section.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Info.TLabel", font=("Segoe UI", 9), foreground="gray")
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 5))
    
    def create_widgets(self):
        """Create and layout all widgets."""
        # Create scrollable canvas
        canvas = tk.Canvas(self.root, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.root, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)
        
        def configure_scroll_region(event):
            canvas.configure(scrollregion=canvas.bbox("all"))
        
        scrollable_frame.bind("<Configure>", configure_scroll_region)
        
        canvas_window = canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        
        def configure_canvas_width(event):
            canvas_width = event.width
            canvas.itemconfig(canvas_window, width=canvas_width)
        
        canvas.bind('<Configure>', configure_canvas_width)
        canvas.configure(yscrollcommand=scrollbar.set)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Bind mousewheel to canvas
        def _on_mousewheel(event):
            canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        canvas.bind_all("<MouseWheel>", _on_mousewheel)
        
        # Main frame with padding
        main_frame = ttk.Frame(scrollable_frame, padding=30)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        title_label = ttk.Label(
            main_frame,
            text="USB Safe Haven",
            style="Title.TLabel"
        )
        title_label.pack(pady=(0, 5))
        
        # Subtitle
        subtitle_label = ttk.Label(
            main_frame,
            text="First Time Setup - Create Your Passwords",
            style="Subtitle.TLabel"
        )
        subtitle_label.pack(pady=(0, 20))
        
        # Info box
        info_frame = ttk.LabelFrame(main_frame, text="How It Works", padding=10)
        info_frame.pack(fill=tk.X, pady=(0, 15))
        
        info_text = (
            "• REAL Password: Login to access your vault\n"
            "• Decryption Key: Used to encrypt/decrypt your files\n"
            "• DECOY Password: Shows fake files (use if forced to reveal)\n"
            "• All must be different from each other\n"
            "• Password requirements: 12+ chars, uppercase, lowercase,\n"
            "  number, and special symbol (!@#$%^&*...)"
        )
        info_label = ttk.Label(info_frame, text=info_text, style="Info.TLabel")
        info_label.pack(anchor=tk.W)
        
        # === REAL Password Section ===
        real_section = ttk.LabelFrame(main_frame, text="REAL Vault Password", padding=10)
        real_section.pack(fill=tk.X, pady=(0, 10))
        
        # Real password entry with eye icon
        real_pwd_frame = ttk.Frame(real_section)
        real_pwd_frame.pack(fill=tk.X, pady=2)
        ttk.Label(real_pwd_frame, text="Password:", width=15).pack(side=tk.LEFT)
        real_pwd_container = tk.Frame(real_pwd_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        real_pwd_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.real_password = tk.Entry(real_pwd_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.real_password.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.real_pwd_eye = tk.Label(real_pwd_container, text="👁", bg="white", cursor="hand2")
        self.real_pwd_eye.pack(side=tk.RIGHT, padx=5)
        self.real_pwd_eye.bind("<Enter>", lambda e: self.real_password.config(show=""))
        self.real_pwd_eye.bind("<Leave>", lambda e: self.real_password.config(show="*"))
        
        # Real password confirm with eye icon
        real_confirm_frame = ttk.Frame(real_section)
        real_confirm_frame.pack(fill=tk.X, pady=2)
        ttk.Label(real_confirm_frame, text="Confirm:", width=15).pack(side=tk.LEFT)
        real_confirm_container = tk.Frame(real_confirm_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        real_confirm_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.real_confirm = tk.Entry(real_confirm_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.real_confirm.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.real_confirm_eye = tk.Label(real_confirm_container, text="👁", bg="white", cursor="hand2")
        self.real_confirm_eye.pack(side=tk.RIGHT, padx=5)
        self.real_confirm_eye.bind("<Enter>", lambda e: self.real_confirm.config(show=""))
        self.real_confirm_eye.bind("<Leave>", lambda e: self.real_confirm.config(show="*"))
        
        # Real decryption key entry with eye icon
        decryption_key_frame = ttk.Frame(real_section)
        decryption_key_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decryption_key_frame, text="Decryption Key:", width=15).pack(side=tk.LEFT)
        decryption_key_container = tk.Frame(decryption_key_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        decryption_key_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.decryption_key = tk.Entry(decryption_key_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.decryption_key.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.decryption_key_eye = tk.Label(decryption_key_container, text="👁", bg="white", cursor="hand2")
        self.decryption_key_eye.pack(side=tk.RIGHT, padx=5)
        self.decryption_key_eye.bind("<Enter>", lambda e: self.decryption_key.config(show=""))
        self.decryption_key_eye.bind("<Leave>", lambda e: self.decryption_key.config(show="*"))
        
        # Decryption key confirm with eye icon
        decryption_key_confirm_frame = ttk.Frame(real_section)
        decryption_key_confirm_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decryption_key_confirm_frame, text="Confirm Key:", width=15).pack(side=tk.LEFT)
        decryption_key_confirm_container = tk.Frame(decryption_key_confirm_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        decryption_key_confirm_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.decryption_key_confirm = tk.Entry(decryption_key_confirm_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.decryption_key_confirm.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.decryption_key_confirm_eye = tk.Label(decryption_key_confirm_container, text="👁", bg="white", cursor="hand2")
        self.decryption_key_confirm_eye.pack(side=tk.RIGHT, padx=5)
        self.decryption_key_confirm_eye.bind("<Enter>", lambda e: self.decryption_key_confirm.config(show=""))
        self.decryption_key_confirm_eye.bind("<Leave>", lambda e: self.decryption_key_confirm.config(show="*"))
        
        # === DECOY Password Section ===
        decoy_section = ttk.LabelFrame(main_frame, text="DECOY Vault Password", padding=10)
        decoy_section.pack(fill=tk.X, pady=(0, 10))
        
        # Decoy password entry with eye icon
        decoy_pwd_frame = ttk.Frame(decoy_section)
        decoy_pwd_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decoy_pwd_frame, text="Password:", width=15).pack(side=tk.LEFT)
        decoy_pwd_container = tk.Frame(decoy_pwd_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        decoy_pwd_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.decoy_password = tk.Entry(decoy_pwd_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.decoy_password.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.decoy_pwd_eye = tk.Label(decoy_pwd_container, text="👁", bg="white", cursor="hand2")
        self.decoy_pwd_eye.pack(side=tk.RIGHT, padx=5)
        self.decoy_pwd_eye.bind("<Enter>", lambda e: self.decoy_password.config(show=""))
        self.decoy_pwd_eye.bind("<Leave>", lambda e: self.decoy_password.config(show="*"))
        
        # Decoy password confirm with eye icon
        decoy_confirm_frame = ttk.Frame(decoy_section)
        decoy_confirm_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decoy_confirm_frame, text="Confirm:", width=15).pack(side=tk.LEFT)
        decoy_confirm_container = tk.Frame(decoy_confirm_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        decoy_confirm_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.decoy_confirm = tk.Entry(decoy_confirm_container, show="*", font=("Segoe UI", 10), bd=0, highlightthickness=0)
        self.decoy_confirm.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=3)
        self.decoy_confirm_eye = tk.Label(decoy_confirm_container, text="👁", bg="white", cursor="hand2")
        self.decoy_confirm_eye.pack(side=tk.RIGHT, padx=5)
        self.decoy_confirm_eye.bind("<Enter>", lambda e: self.decoy_confirm.config(show=""))
        self.decoy_confirm_eye.bind("<Leave>", lambda e: self.decoy_confirm.config(show="*"))
        
        # === USB Registration Section ===
        usb_section = ttk.LabelFrame(main_frame, text="USB Drive Registration (Optional)", padding=10)
        usb_section.pack(fill=tk.X, pady=(10, 5))
        
        usb_info_frame = ttk.Frame(usb_section)
        usb_info_frame.pack(fill=tk.X)
        
        # USB dropdown
        ttk.Label(usb_info_frame, text="Select USB:", width=12).pack(side=tk.LEFT)
        self.usb_combo = ttk.Combobox(usb_info_frame, state="readonly", width=30)
        self.usb_combo.pack(side=tk.LEFT, padx=(0, 10))
        
        # Refresh button
        refresh_btn = tk.Label(usb_info_frame, text="🔄", font=("Segoe UI", 12), cursor="hand2")
        refresh_btn.pack(side=tk.LEFT)
        refresh_btn.bind("<Button-1>", lambda e: self.refresh_usb_list())
        
        # USB status
        self.usb_status = ttk.Label(usb_section, text="", font=("Segoe UI", 9), foreground="gray")
        self.usb_status.pack(anchor=tk.W, pady=(5, 0))
        
        # Load USB drives
        self.refresh_usb_list()
        
        # Status label
        self.status_label = ttk.Label(main_frame, text="", foreground="red")
        self.status_label.pack(pady=5)
        
        # Spacer to push buttons down
        ttk.Label(main_frame, text="").pack(pady=10)
        
        # Button frame for Done and Cancel - positioned on lower right
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(anchor=tk.E, pady=(10, 20), padx=(0, 10))
        
        # Cancel button - styled as clickable text
        self.cancel_btn = tk.Label(
            button_frame,
            text="Cancel",
            font=("Segoe UI", 10, "underline"),
            fg="blue",
            cursor="hand2"
        )
        self.cancel_btn.pack(side=tk.LEFT, padx=(0, 15))
        self.cancel_btn.bind("<Button-1>", lambda e: self.cancel_setup())
        self.cancel_btn.bind("<Enter>", lambda e: self.cancel_btn.config(fg="darkblue"))
        self.cancel_btn.bind("<Leave>", lambda e: self.cancel_btn.config(fg="blue"))
        
        # Done button - with box
        self.done_btn = tk.Button(
            button_frame,
            text="Done",
            command=self.create_account,
            font=("Segoe UI", 10),
            fg="white",
            bg="#4a90d9",
            activebackground="#3a7bc8",
            activeforeground="white",
            width=8,
            cursor="hand2",
            relief="flat"
        )
        self.done_btn.pack(side=tk.LEFT)
        
        # Focus on first field
        self.real_password.focus()
        
        # Bind Enter key
        self.root.bind('<Return>', lambda e: self.create_account())
    
    def refresh_usb_list(self):
        """Refresh the list of connected USB drives."""
        self.usb_drives = get_usb_drives()
        
        if self.usb_drives:
            drive_labels = [f"{d['letter']}: - {d['label']} ({d['serial']})" for d in self.usb_drives]
            self.usb_combo['values'] = ["(None - Skip USB registration)"] + drive_labels
            self.usb_combo.current(0)
            self.usb_status.config(text=f"Found {len(self.usb_drives)} USB drive(s)")
        else:
            self.usb_combo['values'] = ["(No USB drives detected)"]
            self.usb_combo.current(0)
            self.usb_status.config(text="Plug in your USB drive and click 🔄 to refresh")
    
    def cancel_setup(self):
        """Handle cancel button - close the application."""
        if messagebox.askyesno("Cancel Setup", "Are you sure you want to cancel?\nThe application will close."):
            self.root.destroy()
    
    def validate_passwords(self) -> tuple:
        """
        Validate all password fields.
        
        Returns:
            Tuple of (is_valid: bool, error_message: str)
        """
        real_pwd = self.real_password.get().strip()
        real_conf = self.real_confirm.get().strip()
        decryption_key = self.decryption_key.get().strip()
        decryption_key_conf = self.decryption_key_confirm.get().strip()
        decoy_pwd = self.decoy_password.get().strip()
        decoy_conf = self.decoy_confirm.get().strip()
        
        # Check REAL password strength
        is_valid, error_msg = validate_strong_password(real_pwd)
        if not is_valid:
            return False, f"REAL password: {error_msg}"
        
        # Check decryption key strength
        is_valid, error_msg = validate_strong_password(decryption_key)
        if not is_valid:
            return False, f"Decryption key: {error_msg}"
        
        # Check DECOY password strength
        is_valid, error_msg = validate_strong_password(decoy_pwd)
        if not is_valid:
            return False, f"DECOY password: {error_msg}"
        
        # Check confirmations match
        if real_pwd != real_conf:
            return False, "REAL passwords do not match"
        
        if decryption_key != decryption_key_conf:
            return False, "Decryption keys do not match"
        
        if decoy_pwd != decoy_conf:
            return False, "DECOY passwords do not match"
        
        # Check real != decoy
        if real_pwd == decoy_pwd:
            return False, "REAL and DECOY passwords must be different"
        
        if real_pwd == decryption_key:
            return False, "REAL password and decryption key must be different"
        
        if decoy_pwd == decryption_key:
            return False, "DECOY password and decryption key must be different"
        
        return True, ""
    
    def create_account(self):
        """Handle account creation."""
        is_valid, error_msg = self.validate_passwords()
        
        if not is_valid:
            self.status_label.config(text=error_msg)
            messagebox.showwarning("Validation Error", error_msg)
            return
        
        # Get passwords
        real_pwd = self.real_password.get().strip()
        decryption_key = self.decryption_key.get().strip()
        decoy_pwd = self.decoy_password.get().strip()
        
        try:
            # Ensure config directory exists
            os.makedirs(CONFIG_DIR, exist_ok=True)
            
            # Hide sensitive folders from File Explorer
            try:
                from folder_security import hide_sensitive_folders
                hide_sensitive_folders()
            except ImportError:
                pass
            
            # Encrypt the decryption key with the login password
            encrypted_decryption_key = encrypt_decryption_key(decryption_key, real_pwd)
            
            # Store hashed passwords (with salts) and encrypted decryption key
            real_hash, real_salt = hash_password(real_pwd)
            decoy_hash, decoy_salt = hash_password(decoy_pwd)
            
            passwords_data = {
                "real": real_hash,
                "real_salt": real_salt,
                "decoy": decoy_hash,
                "decoy_salt": decoy_salt,
                "encrypted_decryption_key": encrypted_decryption_key,
                "version": 2  # Mark as new secure format
            }
            
            with open(PASSWORDS_FILE, 'w') as f:
                json.dump(passwords_data, f, indent=2)
            
            # Create vault directories
            ensure_vault_exists(VAULT_REAL)
            ensure_vault_exists(VAULT_DECOY)
            
            # Register USB drive if selected
            usb_message = ""
            selected_idx = self.usb_combo.current()
            if selected_idx > 0 and hasattr(self, 'usb_drives') and len(self.usb_drives) >= selected_idx:
                selected_drive = self.usb_drives[selected_idx - 1]
                if register_usb_drive(selected_drive):
                    usb_message = f"\n\n✓ USB Drive Registered:\n   {selected_drive['letter']}: - {selected_drive['label']}"
                    log_attempt("usb_registered", f"USB {selected_drive['serial']} registered")
            
            # Log the setup
            log_attempt("account_created", "New account setup completed")
            
            messagebox.showinfo(
                "Setup Complete",
                "Your account has been created successfully!\n\n"
                "Remember:\n"
                "• Use your REAL password for sensitive files\n"
                "• Use your DECOY password if forced to reveal access"
                + usb_message
            )
            
            # Transition to login window
            self.on_complete()
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to create account:\n{e}")
            self.status_label.config(text="Account creation failed")


class LoginWindow:
    """Login window for USB Safe Haven."""
    
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("USB Safe Haven - Login")
        self.root.geometry("400x250")
        self.root.resizable(False, False)
        
        # Clear any existing widgets
        for widget in self.root.winfo_children():
            widget.destroy()
        
        # Center the window
        self.center_window()
        
        # Configure style
        self.setup_styles()
        
        # Build UI
        self.create_widgets()
        
        # Bind Enter key to login
        self.root.bind('<Return>', lambda e: self.login())
    
    def center_window(self):
        """Center the window on screen."""
        self.root.update_idletasks()
        width = 400
        height = 250
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")
    
    def setup_styles(self):
        """Configure ttk styles."""
        style = ttk.Style()
        style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=(10, 5))
        style.configure("TEntry", font=("Segoe UI", 11))
    
    def create_widgets(self):
        """Create and layout all widgets."""
        # Main frame with padding
        main_frame = ttk.Frame(self.root, padding=30)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        title_label = ttk.Label(
            main_frame, 
            text="USB Safe Haven",
            style="Title.TLabel"
        )
        title_label.pack(pady=(0, 5))
        
        # Subtitle
        subtitle_label = ttk.Label(
            main_frame,
            text="Enter your password to access the vault",
            style="Subtitle.TLabel"
        )
        subtitle_label.pack(pady=(0, 20))
        
        # Password frame
        password_frame = ttk.Frame(main_frame)
        password_frame.pack(fill=tk.X, pady=10)
        
        password_label = ttk.Label(password_frame, text="Password:")
        password_label.pack(side=tk.LEFT, padx=(0, 10))
        
        # Password entry container with eye icon inside
        pwd_container = tk.Frame(password_frame, bg="white", highlightbackground="gray", highlightthickness=1)
        pwd_container.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.password_entry = tk.Entry(pwd_container, show="*", font=("Segoe UI", 11), bd=0, highlightthickness=0)
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=4)
        self.pwd_eye = tk.Label(pwd_container, text="👁", bg="white", cursor="hand2", font=("Segoe UI", 11))
        self.pwd_eye.pack(side=tk.RIGHT, padx=5)
        self.pwd_eye.bind("<Enter>", lambda e: self.password_entry.config(show=""))
        self.pwd_eye.bind("<Leave>", lambda e: self.password_entry.config(show="*"))
        self.password_entry.focus()
        
        # Login button - with box
        self.login_btn = tk.Button(
            main_frame,
            text="Login",
            command=self.login,
            font=("Segoe UI", 10),
            fg="white",
            bg="#4a90d9",
            activebackground="#3a7bc8",
            activeforeground="white",
            width=12,
            cursor="hand2",
            relief="flat"
        )
        self.login_btn.pack(pady=20)
        
        # Status label
        self.status_label = ttk.Label(main_frame, text="", foreground="red")
        self.status_label.pack()
    
    def login(self):
        """Handle login attempt."""
        password = self.password_entry.get()
        
        if not password:
            self.status_label.config(text="Please enter a password")
            return
        
        result = check_password(password)
        
        if result == "real":
            self.handle_real_login(password)
        elif result == "decoy":
            self.handle_decoy_login()
        else:
            self.handle_invalid_login(password)
    
    def handle_real_login(self, password: str):
        """Handle successful REAL vault login."""
        global current_decryption_key
        
        # Check if defense mode was triggered (hidden vault exists)
        from defense import find_hidden_vaults
        hidden_vaults = find_hidden_vaults()
        
        if hidden_vaults:
            # Defense mode is active - real vault is hidden
            # Ask user if they want to restore it
            response = messagebox.askyesno(
                "Vault Locked",
                "Your vault was locked due to previous failed login attempts.\n\n"
                "Would you like to restore your real vault?\n\n"
                "Click 'Yes' to restore, or 'No' to cancel."
            )
            
            if response:
                # Restore the hidden vault
                from defense import restore_hidden_vault
                if restore_hidden_vault():
                    messagebox.showinfo("Restored", "Your vault has been restored successfully!")
                else:
                    messagebox.showerror("Error", "Failed to restore vault.")
                    return
            else:
                return
        
        # Decrypt the decryption key using the login password
        try:
            with open(PASSWORDS_FILE, 'r') as f:
                passwords_data = json.load(f)
            
            encrypted_key = passwords_data.get("encrypted_decryption_key")
            if not encrypted_key:
                # Legacy support: if no encrypted key, use password as decryption key
                current_decryption_key = password
            else:
                current_decryption_key = decrypt_decryption_key(encrypted_key, password)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load decryption key:\n{e}")
            return
        
        reset_failed_attempts()
        log_attempt("real", password)
        
        messagebox.showinfo("Access Granted", "Welcome to your REAL vault!")
        
        self.root.withdraw()  # Hide login window
        self.open_real_vault()
    
    def handle_decoy_login(self):
        """Handle DECOY vault login."""
        reset_failed_attempts()
        log_attempt("decoy", "[decoy password]")
        
        # Check if defense mode was triggered (hidden vault exists)
        # If so, we need to use deception mode (files are in "vault" folder, not "dvault")
        from defense import find_hidden_vaults
        hidden_vaults = find_hidden_vaults()
        is_deception = len(hidden_vaults) > 0
        
        if is_deception:
            # In deception mode, show as if it's the real vault
            messagebox.showinfo("Access Granted", "Welcome to your vault!")
        else:
            messagebox.showinfo("Decoy Access", "Welcome to your DECOY vault!")
        
        self.root.withdraw()
        self.open_decoy_vault(is_deception=is_deception)
    
    def handle_invalid_login(self, password: str):
        """Handle invalid login attempt."""
        log_attempt("invalid", password)
        failed_count = increment_failed_attempts()
        
        if failed_count < MAX_FAILED_ATTEMPTS:
            remaining = MAX_FAILED_ATTEMPTS - failed_count
            self.status_label.config(
                text=f"Access denied. Failed attempts: {failed_count}/{MAX_FAILED_ATTEMPTS}"
            )
            policy_reminder = (
                "\n\nPassword Policy Reminder:\n"
                "• At least 12 characters\n"
                "• At least one lowercase letter\n"
                "• At least one uppercase letter\n"
                "• At least one number\n"
                "• At least one special symbol (!@#$%^&*...)"
            )
            messagebox.showwarning(
                "Access Denied",
                f"Invalid password.\n{remaining} attempt(s) remaining.{policy_reminder}"
            )
        else:
            # Trigger DECEPTION MODE
            self.trigger_deception_mode()
    
    def trigger_deception_mode(self):
        """
        Activate deception mode after too many failed attempts.
        
        - Hide the real vault
        - Encrypt decoy files (so they appear normal/encrypted)
        - Show decoy vault as if it were the real vault
        """
        log_attempt("deception_mode_triggered", "Too many failed attempts")
        
        # Hide the real vault and encrypt decoy files
        # This renames: vault -> .locked_xxx (hidden), dvault -> vault (visible)
        trigger_defense()
        
        # Don't create dvault folder - it was renamed to "vault" by trigger_defense()
        # The decoy files are now in VAULT_REAL (vault folder)
        ensure_vault_exists(VAULT_REAL)
        
        # Don't decrypt decoy files - let attacker see encrypted files (looks authentic)
        
        # Show fake success message
        messagebox.showinfo("Access Granted", "Welcome to your vault!")
        
        self.root.withdraw()
        self.open_decoy_vault(is_deception=True)
    
    def decrypt_decoy_files(self, decoy_key: str):
        """Decrypt all .enc files in decoy vault (ignore errors)."""
        if not os.path.exists(VAULT_DECOY):
            return
        
        for filename in os.listdir(VAULT_DECOY):
            if filename.endswith('.enc'):
                file_path = os.path.join(VAULT_DECOY, filename)
                try:
                    decrypt_file(file_path, decoy_key)
                except Exception:
                    pass  # Ignore errors during deception mode decryption
    
    def open_real_vault(self):
        """Open the REAL vault window."""
        ensure_vault_exists(VAULT_REAL)
        RealVaultWindow(self.root, self)
    
    def open_decoy_vault(self, is_deception: bool = False):
        """Open the DECOY vault window."""
        # In deception mode, decoy vault was renamed to "vault" by trigger_defense()
        # So we must use VAULT_REAL, NOT VAULT_DECOY (which would create empty folder)
        if is_deception:
            ensure_vault_exists(VAULT_REAL)
        else:
            ensure_vault_exists(VAULT_DECOY)
        DecoyVaultWindow(self.root, self, is_deception)
    
    def show_login(self):
        """Show the login window again."""
        global current_decryption_key
        current_decryption_key = None
        self.password_entry.delete(0, tk.END)
        self.status_label.config(text="")
        self.root.deiconify()


class RealVaultWindow:
    """Window for managing the REAL vault."""
    
    def __init__(self, parent: tk.Tk, login_window: LoginWindow):
        self.parent = parent
        self.login_window = login_window
        
        self.window = tk.Toplevel(parent)
        self.window.title("USB Safe Haven - REAL Vault")
        self.window.geometry("650x480")
        self.window.protocol("WM_DELETE_WINDOW", self.on_close)
        
        self.create_widgets()
        self.refresh_file_list()
    
    def create_widgets(self):
        """Create and layout all widgets."""
        # Main frame
        main_frame = ttk.Frame(self.window, padding=15)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        title_label = ttk.Label(
            header_frame,
            text="REAL Vault",
            font=("Segoe UI", 14, "bold")
        )
        title_label.pack(side=tk.LEFT)
        
        path_label = ttk.Label(
            header_frame,
            text=f"({VAULT_REAL})",
            font=("Segoe UI", 9),
            foreground="gray"
        )
        path_label.pack(side=tk.LEFT, padx=(10, 0))
        
        # File list with checkboxes (scrollable)
        list_frame = ttk.Frame(main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Create canvas for scrollable checkbox list
        self.file_canvas = tk.Canvas(list_frame, bg="white", highlightthickness=1, highlightbackground="gray")
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.file_canvas.yview)
        self.file_inner_frame = ttk.Frame(self.file_canvas, style="White.TFrame")
        
        self.file_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.file_canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas_window = self.file_canvas.create_window((0, 0), window=self.file_inner_frame, anchor="nw")
        
        # Store checkbox variables
        self.file_checkboxes = {}  # {filename: BooleanVar}
        
        # Bind resize
        self.file_inner_frame.bind("<Configure>", lambda e: self.file_canvas.configure(scrollregion=self.file_canvas.bbox("all")))
        self.file_canvas.bind("<Configure>", lambda e: self.file_canvas.itemconfig(self.canvas_window, width=e.width))
        
        # Mouse wheel scrolling
        self.file_canvas.bind("<MouseWheel>", lambda e: self.file_canvas.yview_scroll(int(-1*(e.delta/120)), "units"))
        
        # Button frame - Row 1
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            btn_frame, text="Refresh", command=self.refresh_file_list, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Encrypt New File", command=self.encrypt_new_file, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Decrypt", command=self.decrypt_selected, width=12
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Encrypt", command=self.encrypt_selected, width=12
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Open", command=self.open_selected, width=10
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Delete", command=self.delete_selected, width=10
        ).pack(side=tk.LEFT, padx=2)
        
        # Button frame - Row 2
        btn_frame2 = ttk.Frame(main_frame)
        btn_frame2.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            btn_frame2, text="📋 View Logs", command=self.view_logs, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame2, text="⚙ Settings", command=self.show_settings, width=12
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame2, text="Close Vault", command=self.on_close, width=15
        ).pack(side=tk.RIGHT, padx=2)
    
    def refresh_file_list(self):
        """Refresh the file list display with checkboxes."""
        # Clear existing checkboxes
        for widget in self.file_inner_frame.winfo_children():
            widget.destroy()
        self.file_checkboxes.clear()
        
        if not os.path.exists(VAULT_REAL):
            ttk.Label(self.file_inner_frame, text="(Vault folder not found)", 
                     font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
            return
        
        try:
            files = sorted(os.listdir(VAULT_REAL))
            if not files:
                ttk.Label(self.file_inner_frame, text="(Empty vault)", 
                         font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
            else:
                for f in files:
                    # Create checkbox for each file
                    var = tk.BooleanVar(value=False)
                    self.file_checkboxes[f] = var
                    
                    # Add indicator based on encryption status
                    indicator = "🔒 " if f.endswith('.enc') else "📄 "
                    
                    cb = tk.Checkbutton(
                        self.file_inner_frame,
                        text=indicator + f,
                        variable=var,
                        font=("Consolas", 10),
                        bg="white",
                        activebackground="white",
                        anchor="w"
                    )
                    cb.pack(fill=tk.X, padx=5, pady=1)
                    
                    # Double-click to open
                    cb.bind('<Double-Button-1>', lambda e, filename=f: self.open_file(filename))
        except OSError as e:
            ttk.Label(self.file_inner_frame, text=f"(Error: {e})", 
                     font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
    
    def get_selected_files(self):
        """Get list of selected (checked) filenames."""
        return [f for f, var in self.file_checkboxes.items() if var.get()]
    
    def open_file(self, filename):
        """Open a specific file."""
        if filename.endswith('.enc'):
            messagebox.showwarning("Encrypted File", "Cannot open encrypted files directly.\nDecrypt it first.")
            return
        file_path = os.path.join(VAULT_REAL, filename)
        open_with_default_app(file_path)
    
    def encrypt_new_file(self):
        """Encrypt new file(s) and add to vault - uses stored decryption key."""
        global current_decryption_key
        
        if not current_decryption_key:
            messagebox.showerror("Error", "No encryption key available. Please re-login.")
            return
        
        # Choose file(s) to encrypt (allow multiple selection)
        source_paths = filedialog.askopenfilenames(
            title="Select file(s) to encrypt and add to vault"
        )
        
        if not source_paths:
            return
        
        success_count = 0
        failed_files = []
        
        for source_path in source_paths:
            try:
                # Copy file to vault
                filename = os.path.basename(source_path)
                dest_path = os.path.join(VAULT_REAL, filename)
                
                # Handle duplicate names
                if os.path.exists(dest_path) or os.path.exists(dest_path + ".enc"):
                    if not messagebox.askyesno(
                        "File Exists",
                        f"A file named '{filename}' already exists.\nOverwrite?"
                    ):
                        continue
                
                shutil.copy(source_path, dest_path)
                
                # Encrypt the file using stored key
                encrypt_file(dest_path, current_decryption_key)
                
                # Try to delete original (optional, ignore errors)
                try:
                    os.remove(source_path)
                except OSError:
                    pass
                
                success_count += 1
                
            except Exception as e:
                failed_files.append(f"{os.path.basename(source_path)}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully encrypted {success_count} file(s) and added to vault!"
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Success", msg)
        elif failed_files:
            messagebox.showerror("Encryption Failed", "All files failed:\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def decrypt_selected(self):
        """Decrypt the selected file(s) - prompts for decryption key."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to decrypt.")
            return
        
        # Get list of encrypted files to decrypt
        files_to_decrypt = [f for f in selected if f.endswith('.enc')]
        
        if not files_to_decrypt:
            messagebox.showwarning("Warning", "No encrypted (.enc) files selected.")
            return
        
        # Prompt for decryption key
        decryption_key = prompt_for_decryption_key(self.window, "Enter Decryption Key")
        if not decryption_key:
            return  # User cancelled
        
        # Decrypt all selected files
        success_count = 0
        failed_files = []
        decrypted_paths = []
        
        for filename in files_to_decrypt:
            file_path = os.path.join(VAULT_REAL, filename)
            try:
                decrypted_path = decrypt_file(file_path, decryption_key)
                decrypted_paths.append(decrypted_path)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results and ask about saving elsewhere
        if success_count > 0:
            msg = f"Successfully decrypted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            
            # Ask if user wants to save copies elsewhere
            save_elsewhere = messagebox.askyesno(
                "Decryption Complete",
                msg + "\n\nSave copies to another location?"
            )
            
            if save_elsewhere:
                # Let user choose destination folder
                dest_folder = filedialog.askdirectory(title="Select destination folder")
                if dest_folder:
                    copied = 0
                    for path in decrypted_paths:
                        try:
                            dest_path = os.path.join(dest_folder, os.path.basename(path))
                            shutil.copy(path, dest_path)
                            copied += 1
                        except Exception:
                            pass
                    if copied > 0:
                        messagebox.showinfo("Success", f"Copied {copied} file(s) to:\n{dest_folder}")
        elif failed_files:
            messagebox.showerror("Decryption Failed", "All files failed to decrypt.\n\n" + "\n".join(failed_files[:5]))
            
            self.refresh_file_list()
            
    def encrypt_selected(self):
        """Re-encrypt the selected decrypted file(s) - prompts for encryption key."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to encrypt.")
            return
        
        # Get list of decrypted files to encrypt
        files_to_encrypt = [f for f in selected if not f.endswith('.enc')]
        
        if not files_to_encrypt:
            messagebox.showwarning("Warning", "No decrypted files selected.\nOnly non-.enc files can be encrypted.")
            return
        
        # Prompt for decryption key (used for encryption too)
        encryption_key = prompt_for_decryption_key(self.window, "Enter Encryption Key")
        if not encryption_key:
            return  # User cancelled
        
        # Encrypt all selected files
        success_count = 0
        failed_files = []
        
        for filename in files_to_encrypt:
            file_path = os.path.join(VAULT_REAL, filename)
            try:
                encrypt_file(file_path, encryption_key)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully encrypted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Encryption Complete", msg)
        elif failed_files:
            messagebox.showerror("Encryption Failed", "All files failed to encrypt.\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def open_selected(self):
        """Open the selected file(s) with default application."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check a file to open.")
            return
        
        # Filter out encrypted files
        openable = [f for f in selected if not f.endswith('.enc')]
        encrypted = [f for f in selected if f.endswith('.enc')]
        
        if encrypted and not openable:
            messagebox.showwarning("Encrypted Files", "Cannot open encrypted files directly.\nDecrypt them first.")
            return
        
        if not openable:
            return
        
        # Open all selected decrypted files
        for filename in openable:
            file_path = os.path.join(VAULT_REAL, filename)
            open_with_default_app(file_path)
        
        if encrypted:
            messagebox.showinfo("Note", f"Opened {len(openable)} file(s).\n{len(encrypted)} encrypted file(s) skipped.")
    
    def delete_selected(self):
        """Delete the selected file(s) from the vault."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to delete.")
            return
        
        # Confirm deletion
        file_list = "\n".join(selected[:10])
        if len(selected) > 10:
            file_list += f"\n...and {len(selected) - 10} more"
        
        if not messagebox.askyesno(
            "Confirm Delete",
            f"Are you sure you want to delete {len(selected)} file(s)?\n\n{file_list}\n\nThis cannot be undone!"
        ):
            return
        
        # Delete files
        success_count = 0
        failed_files = []
        
        for filename in selected:
            file_path = os.path.join(VAULT_REAL, filename)
            try:
                os.remove(file_path)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully deleted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Delete Complete", msg)
        elif failed_files:
            messagebox.showerror("Delete Failed", "All files failed to delete.\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def view_logs(self):
        """View encrypted access logs (authorized users only)."""
        from defense import decrypt_logs
        
        # Decrypt and get log content
        log_content = decrypt_logs()
        
        # Create log viewer window
        log_win = tk.Toplevel(self.window)
        log_win.title("Access Logs")
        log_win.geometry("800x500")
        log_win.transient(self.window)
        
        # Center the window
        log_win.update_idletasks()
        x = self.window.winfo_x() + (self.window.winfo_width() // 2) - 400
        y = self.window.winfo_y() + (self.window.winfo_height() // 2) - 250
        log_win.geometry(f"+{x}+{y}")
        
        # Main frame
        main_frame = ttk.Frame(log_win, padding=10)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        ttk.Label(main_frame, text="Access Logs", font=("Segoe UI", 12, "bold")).pack(pady=(0, 10))
        
        # Text widget with scrollbar
        text_frame = ttk.Frame(main_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)
        
        scrollbar = ttk.Scrollbar(text_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        log_text = tk.Text(text_frame, wrap=tk.WORD, font=("Consolas", 9), 
                          yscrollcommand=scrollbar.set, bg="white", fg="black")
        log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=log_text.yview)
        
        # Insert log content
        if log_content and not log_content.startswith("Error") and not log_content.startswith("No"):
            log_text.insert(tk.END, log_content)
        else:
            log_text.insert(tk.END, log_content if log_content else "No logs available.")
        
        log_text.config(state=tk.DISABLED)  # Make read-only
        
        # Info label
        info_label = ttk.Label(main_frame, 
                              text="Note: Passwords are hashed for security. Only first 8 characters of hash are shown.",
                              font=("Segoe UI", 8), foreground="gray")
        info_label.pack(pady=(10, 0))
        
        # Close button
        ttk.Button(main_frame, text="Close", command=log_win.destroy, width=15).pack(pady=10)
    
    def show_settings(self):
        """Show settings dialog for auto-launch configuration."""
        settings_win = tk.Toplevel(self.window)
        settings_win.title("Settings")
        settings_win.geometry("400x250")
        settings_win.resizable(False, False)
        settings_win.transient(self.window)
        settings_win.grab_set()
        
        # Center the window
        settings_win.update_idletasks()
        x = self.window.winfo_x() + (self.window.winfo_width() // 2) - 200
        y = self.window.winfo_y() + (self.window.winfo_height() // 2) - 125
        settings_win.geometry(f"+{x}+{y}")
        
        frame = ttk.Frame(settings_win, padding=20)
        frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(frame, text="Auto-Launch Settings", font=("Segoe UI", 12, "bold")).pack(pady=(0, 15))
        
        # Check current status
        is_installed = is_autolaunch_installed()
        status_text = "✅ Enabled" if is_installed else "❌ Disabled"
        status_label = ttk.Label(frame, text=f"Status: {status_text}", font=("Segoe UI", 10))
        status_label.pack(pady=5)
        
        ttk.Label(frame, text="Auto-launch opens the app when your\nregistered USB is plugged in.", 
                  font=("Segoe UI", 9), foreground="gray").pack(pady=10)
        
        btn_frame = ttk.Frame(frame)
        btn_frame.pack(pady=20)
        
        def enable_autolaunch():
            if install_autolaunch():
                messagebox.showinfo("Success", "Auto-launch enabled!\n\nUSB Safe Haven will now start automatically when Windows boots and launch when your USB is detected.")
                status_label.config(text="Status: ✅ Enabled")
            else:
                messagebox.showerror("Error", "Failed to enable auto-launch.\nMake sure you're running the .exe version.")
        
        def disable_autolaunch():
            if uninstall_autolaunch():
                messagebox.showinfo("Success", "Auto-launch disabled.\n\nYou can still run the app manually from your USB.")
                status_label.config(text="Status: ❌ Disabled")
            else:
                messagebox.showerror("Error", "Failed to disable auto-launch.")
        
        tk.Button(btn_frame, text="Enable", command=enable_autolaunch, width=10, 
                  font=("Segoe UI", 10), fg="white", bg="#4a90d9").pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Disable", command=disable_autolaunch, width=10,
                  font=("Segoe UI", 10)).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Close", command=settings_win.destroy, width=10,
                  font=("Segoe UI", 10)).pack(side=tk.LEFT, padx=5)
    
    def on_close(self):
        """Handle window close."""
        global current_decryption_key
        current_decryption_key = None
        self.window.destroy()
        self.login_window.show_login()


class DecoyVaultWindow:
    """Window for managing the DECOY vault."""
    
    def __init__(self, parent: tk.Tk, login_window: LoginWindow, is_deception: bool = False):
        self.parent = parent
        self.login_window = login_window
        self.is_deception = is_deception
        self.decoy_key = get_decoy_key()
        
        # In deception mode, decoy vault was renamed to "vault" by trigger_defense()
        # So we must use VAULT_REAL path (the "vault" folder) which contains the decoy files
        if is_deception:
            self.vault_path = VAULT_REAL
        else:
            self.vault_path = VAULT_DECOY
        
        self.window = tk.Toplevel(parent)
        
        # In deception mode, don't reveal it's a decoy
        if is_deception:
            self.window.title("USB Safe Haven - Vault")
        else:
            self.window.title("USB Safe Haven - DECOY Vault")
        
        self.window.geometry("600x420")
        self.window.protocol("WM_DELETE_WINDOW", self.on_close)
        
        # In deception mode, files should already be encrypted by trigger_defense()
        # We don't need to call encrypt_decoy_vault_files() again here as it might cause issues
        # Just verify files exist for logging purposes
        if is_deception:
            from defense import log_attempt
            log_attempt("deception_window_init", f"DecoyVaultWindow initialized with vault_path: {self.vault_path}")
            if os.path.exists(self.vault_path):
                files = os.listdir(self.vault_path)
                log_attempt("deception_files_list", f"Files in vault: {files}")
        
        self.create_widgets()
        self.refresh_file_list()
    
    def create_widgets(self):
        """Create and layout all widgets."""
        main_frame = ttk.Frame(self.window, padding=15)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        # In deception mode, show as "Vault" not "DECOY Vault"
        if self.is_deception:
            title_text = "Vault"
        else:
            title_text = "DECOY Vault"
        
        title_label = ttk.Label(
            header_frame,
            text=title_text,
            font=("Segoe UI", 14, "bold")
        )
        title_label.pack(side=tk.LEFT)
        
        # File list with checkboxes (scrollable)
        list_frame = ttk.Frame(main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Create canvas for scrollable checkbox list
        self.file_canvas = tk.Canvas(list_frame, bg="white", highlightthickness=1, highlightbackground="gray")
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.file_canvas.yview)
        self.file_inner_frame = ttk.Frame(self.file_canvas, style="White.TFrame")
        
        self.file_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.file_canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas_window = self.file_canvas.create_window((0, 0), window=self.file_inner_frame, anchor="nw")
        
        # Store checkbox variables
        self.file_checkboxes = {}  # {filename: BooleanVar}
        
        # Bind resize
        self.file_inner_frame.bind("<Configure>", lambda e: self.file_canvas.configure(scrollregion=self.file_canvas.bbox("all")))
        self.file_canvas.bind("<Configure>", lambda e: self.file_canvas.itemconfig(self.canvas_window, width=e.width))
        
        # Mouse wheel scrolling
        self.file_canvas.bind("<MouseWheel>", lambda e: self.file_canvas.yview_scroll(int(-1*(e.delta/120)), "units"))
        
        # Button frame
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(
            btn_frame, text="Refresh", command=self.refresh_file_list, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        # In deception mode, label as "Encrypt New File" instead of "Encrypt New Decoy File"
        encrypt_text = "Encrypt New File" if self.is_deception else "Encrypt New Decoy File"
        ttk.Button(
            btn_frame, text=encrypt_text, command=self.encrypt_new_file, width=22
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Decrypt", command=self.decrypt_selected, width=9
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Encrypt", command=self.encrypt_selected, width=9
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Open", command=self.open_selected, width=7
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Delete", command=self.delete_selected, width=8
        ).pack(side=tk.LEFT, padx=2)
        
        close_text = "Close Vault" if self.is_deception else "Close Decoy Vault"
        ttk.Button(
            btn_frame, text=close_text, command=self.on_close, width=17
        ).pack(side=tk.RIGHT, padx=2)
    
    def refresh_file_list(self):
        """Refresh the file list display with checkboxes."""
        # Clear existing checkboxes
        for widget in self.file_inner_frame.winfo_children():
            widget.destroy()
        self.file_checkboxes.clear()
        
        if not os.path.exists(self.vault_path):
            ttk.Label(self.file_inner_frame, text="(Vault folder not found)", 
                     font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
            return
        
        try:
            files = sorted(os.listdir(self.vault_path))
            if not files:
                ttk.Label(self.file_inner_frame, text="(Empty vault)", 
                         font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
            else:
                for f in files:
                    # Create checkbox for each file
                    var = tk.BooleanVar(value=False)
                    self.file_checkboxes[f] = var
                    
                    # Add indicator based on encryption status
                    indicator = "🔒 " if f.endswith('.enc') else "📄 "
                    
                    cb = tk.Checkbutton(
                        self.file_inner_frame,
                        text=indicator + f,
                        variable=var,
                        font=("Consolas", 10),
                        bg="white",
                        activebackground="white",
                        anchor="w"
                    )
                    cb.pack(fill=tk.X, padx=5, pady=1)
                    
                    # Double-click to open
                    cb.bind('<Double-Button-1>', lambda e, filename=f: self.open_file(filename))
        except OSError as e:
            ttk.Label(self.file_inner_frame, text=f"(Error: {e})", 
                     font=("Consolas", 10), background="white").pack(anchor="w", padx=5, pady=2)
    
    def get_selected_files(self):
        """Get list of selected (checked) filenames."""
        return [f for f, var in self.file_checkboxes.items() if var.get()]
    
    def open_file(self, filename):
        """Open a specific file."""
        if filename.endswith('.enc'):
            messagebox.showwarning("Encrypted File", "Cannot open encrypted files directly.")
            return
        file_path = os.path.join(self.vault_path, filename)
        open_with_default_app(file_path)
    
    def encrypt_new_file(self):
        """Encrypt new file(s) and add to the decoy vault."""
        source_paths = filedialog.askopenfilenames(
            title="Select file(s) to add to vault"
        )
        
        if not source_paths:
            return
        
        success_count = 0
        failed_files = []
        
        for source_path in source_paths:
            try:
                filename = os.path.basename(source_path)
                dest_path = os.path.join(self.vault_path, filename)
                
                if os.path.exists(dest_path) or os.path.exists(dest_path + ".enc"):
                    if not messagebox.askyesno(
                        "File Exists",
                        f"A file named '{filename}' already exists.\nOverwrite?"
                    ):
                        continue
                
                shutil.copy(source_path, dest_path)
                encrypt_file(dest_path, self.decoy_key)
                
                try:
                    os.remove(source_path)
                except OSError:
                    pass
                
                success_count += 1
                
            except Exception as e:
                failed_files.append(f"{os.path.basename(source_path)}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully encrypted {success_count} file(s) and added to vault!"
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Success", msg)
        elif failed_files:
            messagebox.showerror("Failed", "All files failed:\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def open_selected(self):
        """Open the selected file(s) with default application."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check a file to open.")
            return
        
        # Filter out encrypted files
        openable = [f for f in selected if not f.endswith('.enc')]
        encrypted = [f for f in selected if f.endswith('.enc')]
        
        if encrypted and not openable:
            messagebox.showwarning("Encrypted Files", "Cannot open encrypted files directly.")
            return
        
        if not openable:
            return
        
        # Open all selected decrypted files
        for filename in openable:
            file_path = os.path.join(self.vault_path, filename)
        open_with_default_app(file_path)
        
        if encrypted:
            messagebox.showinfo("Note", f"Opened {len(openable)} file(s).\n{len(encrypted)} encrypted file(s) skipped.")
    
    def decrypt_selected(self):
        """Decrypt the selected file(s) using internal decoy key."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to decrypt.")
            return
        
        # Get list of encrypted files to decrypt
        files_to_decrypt = [f for f in selected if f.endswith('.enc')]
        
        if not files_to_decrypt:
            messagebox.showwarning("Warning", "No encrypted (.enc) files selected.")
            return
        
        # Decrypt all selected files using decoy key
        success_count = 0
        failed_files = []
        decrypted_paths = []
        
        for filename in files_to_decrypt:
            file_path = os.path.join(self.vault_path, filename)
            try:
                decrypted_path = decrypt_file(file_path, self.decoy_key)
                decrypted_paths.append(decrypted_path)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results and ask about saving elsewhere
        if success_count > 0:
            msg = f"Successfully decrypted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            
            # Ask if user wants to save copies elsewhere
            save_elsewhere = messagebox.askyesno(
                "Decryption Complete",
                msg + "\n\nSave copies to another location?"
            )
            
            if save_elsewhere:
                # Let user choose destination folder
                dest_folder = filedialog.askdirectory(title="Select destination folder")
                if dest_folder:
                    copied = 0
                    for path in decrypted_paths:
                        try:
                            dest_path = os.path.join(dest_folder, os.path.basename(path))
                            shutil.copy(path, dest_path)
                            copied += 1
                        except Exception:
                            pass
                    if copied > 0:
                        messagebox.showinfo("Success", f"Copied {copied} file(s) to:\n{dest_folder}")
        elif failed_files:
            messagebox.showerror("Decryption Failed", "All files failed to decrypt.\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def encrypt_selected(self):
        """Re-encrypt the selected decrypted file(s) using internal decoy key."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to encrypt.")
            return
        
        # Get list of decrypted files to encrypt
        files_to_encrypt = [f for f in selected if not f.endswith('.enc')]
        
        if not files_to_encrypt:
            messagebox.showwarning("Warning", "No decrypted files selected.\nOnly non-.enc files can be encrypted.")
            return
        
        # Encrypt all selected files using decoy key
        success_count = 0
        failed_files = []
        
        for filename in files_to_encrypt:
            file_path = os.path.join(self.vault_path, filename)
            try:
                encrypt_file(file_path, self.decoy_key)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully encrypted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Encryption Complete", msg)
        elif failed_files:
            messagebox.showerror("Encryption Failed", "All files failed to encrypt.\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def delete_selected(self):
        """Delete the selected file(s) from the vault."""
        selected = self.get_selected_files()
        if not selected:
            messagebox.showwarning("Warning", "Please check file(s) to delete.")
            return
        
        # Confirm deletion
        file_list = "\n".join(selected[:10])
        if len(selected) > 10:
            file_list += f"\n...and {len(selected) - 10} more"
        
        if not messagebox.askyesno(
            "Confirm Delete",
            f"Are you sure you want to delete {len(selected)} file(s)?\n\n{file_list}\n\nThis cannot be undone!"
        ):
            return
        
        # Delete files
        success_count = 0
        failed_files = []
        
        for filename in selected:
            file_path = os.path.join(self.vault_path, filename)
            try:
                os.remove(file_path)
                success_count += 1
            except Exception as e:
                failed_files.append(f"{filename}: {str(e)}")
        
        # Show results
        if success_count > 0:
            msg = f"Successfully deleted {success_count} file(s)."
            if failed_files:
                msg += f"\n\nFailed ({len(failed_files)}):\n" + "\n".join(failed_files[:5])
            messagebox.showinfo("Delete Complete", msg)
        elif failed_files:
            messagebox.showerror("Delete Failed", "All files failed to delete.\n\n" + "\n".join(failed_files[:5]))
        
        self.refresh_file_list()
    
    def on_close(self):
        """Handle window close."""
        self.window.destroy()
        self.login_window.show_login()


def run_monitor_mode():
    """Run in background monitor mode - watches for registered USB."""
    import time
    import subprocess
    from datetime import datetime
    
    # Create log file for debugging
    log_file = os.path.join(BASE_DIR, "monitor.log")
    
    def log(msg):
        """Log message to file and console."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_msg = f"[{timestamp}] {msg}"
        print(log_msg)
        try:
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(log_msg + "\n")
        except:
            pass
    
    log("USB Safe Haven - Monitor Mode Started")
    
    # Check if we have a registered USB - REQUIRED for auto-launch
    registered = get_registered_usb()
    if not registered:
        log("ERROR: No USB registered. Auto-launch disabled.")
        return
    
    log(f"Monitoring for registered USB: {registered.get('registered_label', 'Unknown')} ({registered.get('registered_serial', 'Unknown')})")
    
    # Initialize last_state by checking current state
    is_connected, drive_letter = is_owner_usb_connected()
    last_state = is_connected
    last_drive_letter = drive_letter
    startup_launch_done = False  # Track if we've tried to launch on startup
    
    if is_connected:
        log(f"USB already connected on startup: {drive_letter}")
        # Will try to launch in first loop iteration
    
    launched_processes = {}  # Track launched processes: {drive_letter: process}
    
    def is_app_running_from_usb(drive_letter):
        """Check if app is already running from this USB drive."""
        try:
            # Check if we have a tracked process that's still alive
            if drive_letter in launched_processes:
                proc = launched_processes[drive_letter]
                if proc.poll() is None:  # Process still running
                    return True
                else:
                    # Process died, remove from tracking
                    del launched_processes[drive_letter]
            
            # Check using wmic to get actual executable path
            result = subprocess.run(
                ['wmic', 'process', 'where', 'name="USBSafeHaven.exe"', 'get', 'ExecutablePath'],
                capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW
            )
            # Look for processes running from the USB drive
            usb_path_pattern = f"{drive_letter}:\\"
            for line in result.stdout.split('\n'):
                if usb_path_pattern in line.upper():
                    return True
        except Exception as e:
            log(f"Error checking running processes: {e}")
        return False
    
    while True:
        try:
            # Only check for registered USB - no fallback to other USBs
            is_connected, drive_letter = is_owner_usb_connected()
            
            # Check if we should launch
            should_launch = False
            if is_connected and not last_state:
                # USB just connected (state change)
                log(f"Registered USB detected on {drive_letter}:")
                should_launch = True
            elif is_connected and not startup_launch_done:
                # USB already connected on startup (first check)
                log(f"Launching on startup - USB already connected: {drive_letter}")
                startup_launch_done = True
                should_launch = True
            
            if should_launch:
                # Check if app is already running from this USB
                if not is_app_running_from_usb(drive_letter):
                    # Launch exe FROM THE USB so it uses USB's config
                    # Try both root and subfolder locations
                    usb_exe_path = f"{drive_letter}:\\USBSafeHaven\\USBSafeHaven.exe"
                    if not os.path.exists(usb_exe_path):
                        usb_exe_path = f"{drive_letter}:\\USBSafeHaven.exe"
                    
                    if os.path.exists(usb_exe_path):
                        log(f"Launching from USB: {usb_exe_path}")
                        exe_dir = os.path.dirname(usb_exe_path) or f"{drive_letter}:\\"
                        # Remove CREATE_NO_WINDOW so window appears
                        proc = subprocess.Popen([usb_exe_path], cwd=exe_dir)
                        launched_processes[drive_letter] = proc
                        log(f"Launched process PID: {proc.pid}")
                    else:
                        log(f"ERROR: Exe not found on USB. Tried:")
                        log(f"  - {drive_letter}:\\USBSafeHaven\\USBSafeHaven.exe")
                        log(f"  - {drive_letter}:\\USBSafeHaven.exe")
                else:
                    log(f"App already running from {drive_letter}:")
            
            # USB disconnected
            if not is_connected and last_state:
                log(f"USB disconnected from {last_drive_letter}:")
                # Clean up tracking
                if last_drive_letter in launched_processes:
                    del launched_processes[last_drive_letter]
            
            last_state = is_connected
            last_drive_letter = drive_letter if is_connected else None
            time.sleep(3)
            
        except KeyboardInterrupt:
            log("Monitor stopped by user.")
            break
        except Exception as e:
            log(f"ERROR: {e}")
            import traceback
            log(traceback.format_exc())
            time.sleep(3)


def install_autolaunch():
    """Install auto-launch on this PC."""
    try:
        install_dir = r"C:\USBSafeHaven"
        config_dir = os.path.join(install_dir, "config")
        os.makedirs(install_dir, exist_ok=True)
        os.makedirs(config_dir, exist_ok=True)
        
        # Get current exe path
        if getattr(sys, 'frozen', False):
            exe_path = sys.executable
        else:
            messagebox.showwarning("Warning", "Auto-launch only works with the .exe version")
            return False
        
        # Copy exe to install directory
        dest_path = os.path.join(install_dir, "USBSafeHaven.exe")
        if exe_path != dest_path:
            import shutil
            shutil.copy2(exe_path, dest_path)
        
        # Copy USB registry to PC so monitor knows which USB to watch for
        from paths import CONFIG_DIR
        usb_reg_source = os.path.join(CONFIG_DIR, "usb_registry.json")
        usb_reg_dest = os.path.join(config_dir, "usb_registry.json")
        if os.path.exists(usb_reg_source):
            import shutil
            shutil.copy2(usb_reg_source, usb_reg_dest)
        
        # Create startup shortcut
        startup_folder = os.path.join(os.environ['APPDATA'], 
            r"Microsoft\Windows\Start Menu\Programs\Startup")
        shortcut_path = os.path.join(startup_folder, "USBSafeHaven Monitor.lnk")
        
        # Use PowerShell to create shortcut
        ps_command = f'''
        $WshShell = New-Object -ComObject WScript.Shell
        $Shortcut = $WshShell.CreateShortcut("{shortcut_path}")
        $Shortcut.TargetPath = "{dest_path}"
        $Shortcut.Arguments = "--monitor"
        $Shortcut.WorkingDirectory = "{install_dir}"
        $Shortcut.Save()
        '''
        subprocess.run(["powershell", "-Command", ps_command], 
                      capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        
        return True
    except Exception as e:
        print(f"Error installing auto-launch: {e}")
        return False


def uninstall_autolaunch():
    """Remove auto-launch from this PC."""
    try:
        # Remove startup shortcut
        startup_folder = os.path.join(os.environ['APPDATA'], 
            r"Microsoft\Windows\Start Menu\Programs\Startup")
        shortcut_path = os.path.join(startup_folder, "USBSafeHaven Monitor.lnk")
        
        if os.path.exists(shortcut_path):
            os.remove(shortcut_path)
        
        return True
    except Exception as e:
        print(f"Error removing auto-launch: {e}")
        return False


def is_autolaunch_installed():
    """Check if auto-launch is installed on this PC."""
    startup_folder = os.path.join(os.environ['APPDATA'], 
        r"Microsoft\Windows\Start Menu\Programs\Startup")
    shortcut_path = os.path.join(startup_folder, "USBSafeHaven Monitor.lnk")
    return os.path.exists(shortcut_path)


def main():
    """Main entry point for USB Safe Haven GUI."""
    # Check for --monitor flag (background mode)
    if len(sys.argv) > 1 and sys.argv[1] == "--monitor":
        run_monitor_mode()
        return
    
    # Initialize defense system
    init_defense()
    
    # Create main window
    root = tk.Tk()
    
    # Set app icon (if available)
    try:
        icon_path = os.path.join(BASE_DIR, "icon.ico")
        if os.path.exists(icon_path):
            root.iconbitmap(icon_path)
    except Exception:
        pass
    
    # Check if passwords are set up
    if not passwords_exist():
        # Show setup window for first-time users
        def on_setup_complete():
            # Clear setup window and show login
            for widget in root.winfo_children():
                widget.destroy()
            LoginWindow(root)
        
        SetupWindow(root, on_setup_complete)
    else:
        # Show login window for returning users
        LoginWindow(root)
    
    root.mainloop()


if __name__ == "__main__":
    main()
