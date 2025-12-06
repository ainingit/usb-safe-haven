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
from crypto_utils import encrypt_file, decrypt_file
from defense import (
    init_defense, log_attempt, increment_failed_attempts,
    reset_failed_attempts, trigger_defense, find_hidden_vaults,
    MAX_FAILED_ATTEMPTS
)
import json


# Global variable to store the current real password (for encryption/decryption)
current_real_password = None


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
        self.root.geometry("500x480")
        self.root.resizable(False, False)
        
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
        height = 480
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
        style.configure("TButton", font=("Segoe UI", 10), padding=5)
    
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
            text="First Time Setup - Create Your Passwords",
            style="Subtitle.TLabel"
        )
        subtitle_label.pack(pady=(0, 20))
        
        # Info box
        info_frame = ttk.LabelFrame(main_frame, text="How It Works", padding=10)
        info_frame.pack(fill=tk.X, pady=(0, 15))
        
        info_text = (
            "• REAL Password: Access your actual sensitive files\n"
            "• DECOY Password: Shows fake files (use if forced to reveal)\n"
            "• Both passwords must be different and at least 4 characters"
        )
        info_label = ttk.Label(info_frame, text=info_text, style="Info.TLabel")
        info_label.pack(anchor=tk.W)
        
        # === REAL Password Section ===
        real_section = ttk.LabelFrame(main_frame, text="REAL Vault Password", padding=10)
        real_section.pack(fill=tk.X, pady=(0, 10))
        
        # Real password entry
        real_pwd_frame = ttk.Frame(real_section)
        real_pwd_frame.pack(fill=tk.X, pady=2)
        ttk.Label(real_pwd_frame, text="Password:", width=15).pack(side=tk.LEFT)
        self.real_password = ttk.Entry(real_pwd_frame, show="*", width=30)
        self.real_password.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Real password confirm
        real_confirm_frame = ttk.Frame(real_section)
        real_confirm_frame.pack(fill=tk.X, pady=2)
        ttk.Label(real_confirm_frame, text="Confirm:", width=15).pack(side=tk.LEFT)
        self.real_confirm = ttk.Entry(real_confirm_frame, show="*", width=30)
        self.real_confirm.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # === DECOY Password Section ===
        decoy_section = ttk.LabelFrame(main_frame, text="DECOY Vault Password", padding=10)
        decoy_section.pack(fill=tk.X, pady=(0, 10))
        
        # Decoy password entry
        decoy_pwd_frame = ttk.Frame(decoy_section)
        decoy_pwd_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decoy_pwd_frame, text="Password:", width=15).pack(side=tk.LEFT)
        self.decoy_password = ttk.Entry(decoy_pwd_frame, show="*", width=30)
        self.decoy_password.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Decoy password confirm
        decoy_confirm_frame = ttk.Frame(decoy_section)
        decoy_confirm_frame.pack(fill=tk.X, pady=2)
        ttk.Label(decoy_confirm_frame, text="Confirm:", width=15).pack(side=tk.LEFT)
        self.decoy_confirm = ttk.Entry(decoy_confirm_frame, show="*", width=30)
        self.decoy_confirm.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Status label
        self.status_label = ttk.Label(main_frame, text="", foreground="red")
        self.status_label.pack(pady=10)
        
        # Create Account button
        self.create_btn = ttk.Button(
            main_frame,
            text="Create Account",
            command=self.create_account,
            width=25
        )
        self.create_btn.pack(pady=10)
        
        # Focus on first field
        self.real_password.focus()
        
        # Bind Enter key
        self.root.bind('<Return>', lambda e: self.create_account())
    
    def validate_passwords(self) -> tuple:
        """
        Validate all password fields.
        
        Returns:
            Tuple of (is_valid: bool, error_message: str)
        """
        real_pwd = self.real_password.get().strip()
        real_conf = self.real_confirm.get().strip()
        decoy_pwd = self.decoy_password.get().strip()
        decoy_conf = self.decoy_confirm.get().strip()
        
        # Check minimum length
        if len(real_pwd) < 4:
            return False, "REAL password must be at least 4 characters"
        
        if len(decoy_pwd) < 4:
            return False, "DECOY password must be at least 4 characters"
        
        # Check confirmations match
        if real_pwd != real_conf:
            return False, "REAL passwords do not match"
        
        if decoy_pwd != decoy_conf:
            return False, "DECOY passwords do not match"
        
        # Check real != decoy
        if real_pwd == decoy_pwd:
            return False, "REAL and DECOY passwords must be different"
        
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
        decoy_pwd = self.decoy_password.get().strip()
        
        try:
            # Ensure config directory exists
            os.makedirs(CONFIG_DIR, exist_ok=True)
            
            # Store hashed passwords
            passwords_data = {
                "real": hash_password(real_pwd),
                "decoy": hash_password(decoy_pwd)
            }
            
            with open(PASSWORDS_FILE, 'w') as f:
                json.dump(passwords_data, f, indent=2)
            
            # Create vault directories
            ensure_vault_exists(VAULT_REAL)
            ensure_vault_exists(VAULT_DECOY)
            
            # Log the setup
            log_attempt("account_created", "New account setup completed")
            
            messagebox.showinfo(
                "Setup Complete",
                "Your account has been created successfully!\n\n"
                "Remember:\n"
                "• Use your REAL password for sensitive files\n"
                "• Use your DECOY password if forced to reveal access"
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
        style.configure("TButton", font=("Segoe UI", 10), padding=5)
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
        
        self.password_entry = ttk.Entry(password_frame, show="*", width=30)
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.password_entry.focus()
        
        # Login button
        self.login_btn = ttk.Button(
            main_frame,
            text="Login",
            command=self.login,
            width=20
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
        global current_real_password
        current_real_password = password
        
        reset_failed_attempts()
        log_attempt("real", password)
        
        messagebox.showinfo("Access Granted", "Welcome to your REAL vault!")
        
        self.root.withdraw()  # Hide login window
        self.open_real_vault()
    
    def handle_decoy_login(self):
        """Handle DECOY vault login."""
        reset_failed_attempts()
        log_attempt("decoy", "[decoy password]")
        
        messagebox.showinfo("Decoy Access", "Welcome to your DECOY vault!")
        
        self.root.withdraw()
        self.open_decoy_vault()
    
    def handle_invalid_login(self, password: str):
        """Handle invalid login attempt."""
        log_attempt("invalid", password)
        failed_count = increment_failed_attempts()
        
        if failed_count < MAX_FAILED_ATTEMPTS:
            remaining = MAX_FAILED_ATTEMPTS - failed_count
            self.status_label.config(
                text=f"Access denied. Failed attempts: {failed_count}/{MAX_FAILED_ATTEMPTS}"
            )
            messagebox.showwarning(
                "Access Denied",
                f"Invalid password.\n{remaining} attempt(s) remaining."
            )
        else:
            # Trigger DECEPTION MODE
            self.trigger_deception_mode()
    
    def trigger_deception_mode(self):
        """
        Activate deception mode after too many failed attempts.
        
        - Hide the real vault
        - Decrypt decoy files
        - Show decoy vault as if it were the real vault
        """
        log_attempt("deception_mode_triggered", "Too many failed attempts")
        
        # Hide the real vault
        trigger_defense()
        
        # Ensure decoy vault exists
        ensure_vault_exists(VAULT_DECOY)
        
        # Decrypt any encrypted files in decoy vault using decoy key
        decoy_key = get_decoy_key()
        self.decrypt_decoy_files(decoy_key)
        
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
        ensure_vault_exists(VAULT_DECOY)
        DecoyVaultWindow(self.root, self, is_deception)
    
    def show_login(self):
        """Show the login window again."""
        global current_real_password
        current_real_password = None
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
        
        # File list with scrollbar
        list_frame = ttk.Frame(main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.file_listbox = tk.Listbox(
            list_frame,
            font=("Consolas", 10),
            selectmode=tk.SINGLE,
            yscrollcommand=scrollbar.set
        )
        self.file_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.file_listbox.yview)
        
        # Double-click to open
        self.file_listbox.bind('<Double-Button-1>', lambda e: self.open_selected())
        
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
            btn_frame, text="Decrypt Selected", command=self.decrypt_selected, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Open Selected", command=self.open_selected, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        # Button frame - Row 2
        btn_frame2 = ttk.Frame(main_frame)
        btn_frame2.pack(fill=tk.X, pady=5)
        
        ttk.Button(
            btn_frame2, text="Restore Hidden Vault", command=self.restore_vault, width=20
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame2, text="Close Vault", command=self.on_close, width=15
        ).pack(side=tk.RIGHT, padx=2)
    
    def refresh_file_list(self):
        """Refresh the file list display."""
        self.file_listbox.delete(0, tk.END)
        
        if not os.path.exists(VAULT_REAL):
            self.file_listbox.insert(tk.END, "(Vault folder not found)")
            return
        
        try:
            files = sorted(os.listdir(VAULT_REAL))
            if not files:
                self.file_listbox.insert(tk.END, "(Empty vault)")
            else:
                for f in files:
                    # Add indicator based on encryption status
                    indicator = "[ENC] " if f.endswith('.enc') else "[DEC] "
                    self.file_listbox.insert(tk.END, indicator + f)
        except OSError as e:
            self.file_listbox.insert(tk.END, f"(Error: {e})")
    
    def encrypt_new_file(self):
        """Encrypt a new file and add it to the vault."""
        global current_real_password
        
        if not current_real_password:
            messagebox.showerror("Error", "No encryption key available.")
            return
        
        # Choose file to encrypt
        source_path = filedialog.askopenfilename(
            title="Select file to encrypt and add to vault"
        )
        
        if not source_path:
            return
        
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
                    return
            
            shutil.copy(source_path, dest_path)
            
            # Encrypt the file
            encrypt_file(dest_path, current_real_password)
            
            # Try to delete original (optional, ignore errors)
            try:
                os.remove(source_path)
            except OSError:
                pass
            
            self.refresh_file_list()
            messagebox.showinfo("Success", f"File encrypted and added to vault!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Encryption failed:\n{e}")
    
    def decrypt_selected(self):
        """Decrypt the selected file."""
        global current_real_password
        
        selection = self.file_listbox.curselection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a file to decrypt.")
            return
        
        # Get filename (remove indicator prefix)
        raw_text = self.file_listbox.get(selection[0])
        filename = raw_text.replace("[ENC] ", "").replace("[DEC] ", "")
        
        if filename.startswith("("):
            return  # Placeholder text
        
        if not filename.endswith('.enc'):
            messagebox.showwarning("Warning", "Only .enc files can be decrypted.")
            return
        
        if not current_real_password:
            messagebox.showerror("Error", "No decryption key available.")
            return
        
        file_path = os.path.join(VAULT_REAL, filename)
        
        try:
            decrypted_path = decrypt_file(file_path, current_real_password)
            
            # Ask user where to save
            save_elsewhere = messagebox.askyesno(
                "Save Location",
                "File decrypted successfully!\n\nSave a copy to another location?"
            )
            
            if save_elsewhere:
                decrypted_filename = os.path.basename(decrypted_path)
                save_path = filedialog.asksaveasfilename(
                    title="Save decrypted file as",
                    initialfile=decrypted_filename
                )
                if save_path:
                    shutil.move(decrypted_path, save_path)
                    messagebox.showinfo("Success", f"File saved to:\n{save_path}")
            
            self.refresh_file_list()
            
        except Exception as e:
            messagebox.showerror("Error", f"Decryption failed:\n{e}")
    
    def open_selected(self):
        """Open the selected file with default application."""
        selection = self.file_listbox.curselection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a file to open.")
            return
        
        raw_text = self.file_listbox.get(selection[0])
        filename = raw_text.replace("[ENC] ", "").replace("[DEC] ", "")
        
        if filename.startswith("("):
            return  # Placeholder text
        
        if filename.endswith('.enc'):
            messagebox.showwarning(
                "Encrypted File",
                "Cannot open encrypted files directly.\nDecrypt it first."
            )
            return
        
        file_path = os.path.join(VAULT_REAL, filename)
        open_with_default_app(file_path)
    
    def restore_vault(self):
        """Restore a hidden vault."""
        hidden_vaults = find_hidden_vaults()
        
        if not hidden_vaults:
            messagebox.showinfo("Info", "No hidden vaults found.")
            return
        
        if os.path.exists(VAULT_REAL):
            messagebox.showerror(
                "Error",
                "Cannot restore: vault folder already exists.\n"
                "Rename or remove the existing vault first."
            )
            return
        
        # Get most recent hidden vault
        most_recent = hidden_vaults[0]
        vault_name = os.path.basename(most_recent)
        
        confirm = messagebox.askyesno(
            "Restore Vault",
            f"Found hidden vault: {vault_name}\n\n"
            f"Restore this vault?"
        )
        
        if confirm:
            try:
                os.rename(most_recent, VAULT_REAL)
                log_attempt("vault_restored", f"Restored from {vault_name}")
                self.refresh_file_list()
                messagebox.showinfo("Success", "Vault restored successfully!")
            except OSError as e:
                messagebox.showerror("Error", f"Could not restore vault:\n{e}")
    
    def on_close(self):
        """Handle window close."""
        global current_real_password
        current_real_password = None
        self.window.destroy()
        self.login_window.show_login()


class DecoyVaultWindow:
    """Window for managing the DECOY vault."""
    
    def __init__(self, parent: tk.Tk, login_window: LoginWindow, is_deception: bool = False):
        self.parent = parent
        self.login_window = login_window
        self.is_deception = is_deception
        self.decoy_key = get_decoy_key()
        
        self.window = tk.Toplevel(parent)
        
        # In deception mode, don't reveal it's a decoy
        if is_deception:
            self.window.title("USB Safe Haven - Vault")
        else:
            self.window.title("USB Safe Haven - DECOY Vault")
        
        self.window.geometry("600x420")
        self.window.protocol("WM_DELETE_WINDOW", self.on_close)
        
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
        
        # File list with scrollbar
        list_frame = ttk.Frame(main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.file_listbox = tk.Listbox(
            list_frame,
            font=("Consolas", 10),
            selectmode=tk.SINGLE,
            yscrollcommand=scrollbar.set
        )
        self.file_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.file_listbox.yview)
        
        # Double-click to open
        self.file_listbox.bind('<Double-Button-1>', lambda e: self.open_selected())
        
        # Button frame
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(
            btn_frame, text="Refresh", command=self.refresh_file_list, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        # In deception mode, label as "Encrypt New File" instead of "Encrypt New Decoy File"
        encrypt_text = "Encrypt New File" if self.is_deception else "Encrypt New Decoy File"
        ttk.Button(
            btn_frame, text=encrypt_text, command=self.encrypt_new_file, width=18
        ).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(
            btn_frame, text="Open Selected", command=self.open_selected, width=15
        ).pack(side=tk.LEFT, padx=2)
        
        close_text = "Close Vault" if self.is_deception else "Close Decoy Vault"
        ttk.Button(
            btn_frame, text=close_text, command=self.on_close, width=15
        ).pack(side=tk.RIGHT, padx=2)
    
    def refresh_file_list(self):
        """Refresh the file list display."""
        self.file_listbox.delete(0, tk.END)
        
        if not os.path.exists(VAULT_DECOY):
            self.file_listbox.insert(tk.END, "(Vault folder not found)")
            return
        
        try:
            files = sorted(os.listdir(VAULT_DECOY))
            if not files:
                self.file_listbox.insert(tk.END, "(Empty vault)")
            else:
                for f in files:
                    indicator = "[ENC] " if f.endswith('.enc') else "[DEC] "
                    self.file_listbox.insert(tk.END, indicator + f)
        except OSError as e:
            self.file_listbox.insert(tk.END, f"(Error: {e})")
    
    def encrypt_new_file(self):
        """Encrypt a new file and add it to the decoy vault."""
        source_path = filedialog.askopenfilename(
            title="Select file to add to vault"
        )
        
        if not source_path:
            return
        
        try:
            filename = os.path.basename(source_path)
            dest_path = os.path.join(VAULT_DECOY, filename)
            
            if os.path.exists(dest_path) or os.path.exists(dest_path + ".enc"):
                if not messagebox.askyesno(
                    "File Exists",
                    f"A file named '{filename}' already exists.\nOverwrite?"
                ):
                    return
            
            shutil.copy(source_path, dest_path)
            encrypt_file(dest_path, self.decoy_key)
            
            try:
                os.remove(source_path)
            except OSError:
                pass
            
            self.refresh_file_list()
            messagebox.showinfo("Success", "File encrypted and added to vault!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Operation failed:\n{e}")
    
    def open_selected(self):
        """Open the selected file with default application."""
        selection = self.file_listbox.curselection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a file to open.")
            return
        
        raw_text = self.file_listbox.get(selection[0])
        filename = raw_text.replace("[ENC] ", "").replace("[DEC] ", "")
        
        if filename.startswith("("):
            return  # Placeholder text
        
        if filename.endswith('.enc'):
            messagebox.showwarning(
                "Encrypted File",
                "Cannot open encrypted files directly."
            )
            return
        
        file_path = os.path.join(VAULT_DECOY, filename)
        open_with_default_app(file_path)
    
    def on_close(self):
        """Handle window close."""
        self.window.destroy()
        self.login_window.show_login()


def main():
    """Main entry point for USB Safe Haven GUI."""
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
