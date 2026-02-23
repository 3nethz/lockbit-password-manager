# Lockbit Password Manager

A secure, local password manager built with Python.

## Features
- AES-256 encrypted database via SQLCipher
- Argon2 master password hashing and key derivation
- Multiple vault support
- Password generator with strength checking
- Auto-lock after inactivity
- Export and import vaults
- Change master password

## Security
- Master password is never stored — only an Argon2 hash
- Encryption key derived from master password + salt using Argon2
- All data encrypted at rest with SQLCipher (AES-256)
- Clipboard auto-clears after 30 seconds
- Vault locks and wipes key from memory on inactivity

## Requirements
- Python 3.10+
- See requirements.txt

## Installation
```bash
git clone https://github.com/yourname/password-manager
cd password-manager
pip install -r requirements.txt
python app.py
```

## Building the executable
```bash
pyinstaller password_manager.spec
```
Output will be in `dist/PasswordManager/`

## Running Tests
```bash
pytest
```

## Tech Stack
- CustomTkinter — UI
- SQLCipher — encrypted database
- Argon2 — password hashing and key derivation
- PyInstaller — packaging
