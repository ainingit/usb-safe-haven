"""
paths.py - Shared path definitions for USB Safe Haven

This module defines all base paths used throughout the application.
All paths are relative to the project folder, making it portable for USB drives.
"""

import os
import sys

# Base directory - handle both script and frozen exe
if getattr(sys, 'frozen', False):
    # Running as compiled exe - use exe's directory
    BASE_DIR = os.path.dirname(sys.executable)
else:
    # Running as script - use script's directory
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Vault directories
VAULT_REAL = os.path.join(BASE_DIR, "vault")
VAULT_DECOY = os.path.join(BASE_DIR, "decoy")

# Configuration and logs directories
CONFIG_DIR = os.path.join(BASE_DIR, "config")
LOGS_DIR = os.path.join(BASE_DIR, "logs")

# Individual config files
PASSWORDS_FILE = os.path.join(CONFIG_DIR, "passwords.json")
ATTEMPTS_FILE = os.path.join(CONFIG_DIR, "attempts.json")
LOG_FILE = os.path.join(LOGS_DIR, "access.log")


