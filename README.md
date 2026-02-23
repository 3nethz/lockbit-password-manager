<div align="center">
  <img src="icon.ico" width="128" alt="Lockbit Password Manager Icon">
  <h1>Lockbit Password Manager</h1>
  <p>A secure, local, and modern password manager built with Python and CustomTkinter.</p>
</div>

---

## 🛡️ Overview

Lockbit is a robust, offline-first password manager designed to keep your credentials secure without relying on cloud services. It uses industry-standard encryption (AES-256 via SQLCipher) and key derivation (Argon2) to ensure your data remains private and protected.

## ✨ Features

- **Local & Secure**: Your data never leaves your device. All vaults are stored locally and encrypted at rest.
- **Strong Encryption**: Utilizes AES-256 encrypted databases via SQLCipher.
- **Advanced Key Derivation**: Master passwords are never stored. Encryption keys are derived using Argon2 with unique salts.
- **Multiple Vaults**: Create and manage multiple separate password vaults.
- **Modern UI**: A clean, dark-themed graphical interface built with CustomTkinter.
- **Password Generator**: Built-in tool to generate strong, secure passwords with strength checking.
- **Auto-Lock**: Automatically locks the vault and wipes the key from memory after a period of inactivity.
- **Clipboard Protection**: Automatically clears copied passwords from the clipboard after 30 seconds.
- **Import/Export**: Easily backup and transfer your encrypted vaults.
- **Master Password Management**: Securely change your master password when needed.

## 🔒 Security Architecture

- **Zero-Knowledge**: The master password is never saved to disk—only an Argon2 hash is stored for verification.
- **Encryption at Rest**: All vault data (titles, usernames, passwords, URLs, notes) is encrypted using SQLCipher (AES-256).
- **Memory Safety**: The encryption key is wiped from memory when the vault is locked or the application is closed.
- **Clipboard Security**: Sensitive data copied to the clipboard is automatically purged to prevent unauthorized access.

## 🛠️ Tech Stack

- **UI Framework**: [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter)
- **Database**: [SQLCipher](https://www.zetetic.net/sqlcipher/) (via `sqlcipher3`)
- **Cryptography**: [Argon2](https://en.wikipedia.org/wiki/Argon2) (via `argon2-cffi`)
- **Packaging**: [PyInstaller](https://pyinstaller.org/)

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or higher
- Git

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/yourname/password-manager.git
   cd password-manager
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application:**
   ```bash
   python app.py
   ```

## 📦 Building the Executable

You can build a standalone executable for Windows using PyInstaller. The project includes a `.spec` file for easy building.

```bash
pyinstaller password_manager.spec --clean
```

The compiled executable will be located in the `dist/PasswordManager/` directory.

## 🧪 Running Tests

The project includes a comprehensive test suite using `pytest`.

```bash
pytest -v
```

## 🗺️ Roadmap

- URL validation before saving
- Duplicate entry detection
- Configurable vault directory
