"""
Secure Password Vault Implementation using SQLCipher.

This module provides a secure vault system for storing password records
with AES-256 encryption, Argon2 key derivation, and comprehensive
metadata management.

Example:
    >>> vault = Vault("my_vault")
    >>> vault.create("strong_master_password")
    >>> vault.unlock("strong_master_password")
    >>> # Vault is now ready for password operations
"""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Generator, Optional, Union

from argon2 import PasswordHasher, low_level
from argon2.exceptions import HashingError, VerifyMismatchError
from sqlcipher3 import dbapi2 as sqlite3

from password_utils import check_password_strength

__all__ = ["Vault", "VaultError", "VaultMetadata"]

# Constants
VAULT_NAME_PATTERN: str = r'^[a-zA-Z0-9_-]+$'
VAULT_NAME_REGEX = re.compile(VAULT_NAME_PATTERN)
SALT_SIZE: int = 32
ENCRYPTION_KEY_SIZE: int = 32
MIN_PASSWORD_SCORE: int = 3

# Argon2 Configuration
ARGON2_TIME_COST: int = 3
ARGON2_MEMORY_COST: int = 65536
ARGON2_PARALLELISM: int = 4
ARGON2_HASH_LENGTH: int = 32
ARGON2_TYPE = low_level.Type.ID

# File Extensions
DB_EXTENSION: str = ".db"
METADATA_EXTENSION: str = ".json"


class VaultError(Exception):
    """Base exception for vault-related errors."""
    pass


class VaultMetadataError(VaultError):
    """Raised when vault metadata is invalid or corrupted."""
    pass


class VaultAuthenticationError(VaultError):
    """Raised when authentication fails."""
    pass


@dataclass
class VaultMetadata:
    """Vault metadata structure for serialization."""
    name: str
    salt: str
    master_hash: str
    db: str
    
    def to_dict(self) -> Dict[str, str]:
        """Convert metadata to dictionary format."""
        return {
            "name": self.name,
            "salt": self.salt,
            "master_hash": self.master_hash,
            "db": self.db,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, str]) -> VaultMetadata:
        """Create metadata instance from dictionary."""
        return cls(
            name=data["name"],
            salt=data["salt"],
            master_hash=data["master_hash"],
            db=data["db"],
        )


def _validate_vault_name(name: str) -> None:
    """Validate vault name for safe filesystem usage.
    
    Args:
        name: The vault name to validate.
        
    Raises:
        ValueError: If name is empty or contains unsafe characters.
    """
    if not name:
        raise ValueError("Vault name cannot be empty.")
    
    if not VAULT_NAME_REGEX.match(name):
        raise ValueError(
            "Vault name may only contain letters, numbers, hyphens, and underscores."
        )


def _get_vault_base_dir() -> Path:
    """Get the base directory for vault storage.
    
    Returns:
        Path to the vaults directory.
    """
    return Path(__file__).resolve().parent / "vaults"


def _get_metadata_path(name: str) -> Path:
    """Get the metadata file path for a vault.
    
    Args:
        name: Name of the vault.
        
    Returns:
        Path to the metadata JSON file.
    """
    return _get_vault_base_dir() / f"{name}{METADATA_EXTENSION}"


def _get_db_path(name: str) -> Path:
    """Get the database file path for a vault.
    
    Args:
        name: Name of the vault.
        
    Returns:
        Path to the database file.
    """
    return _get_vault_base_dir() / f"{name}{DB_EXTENSION}"


def _generate_salt(size: int = SALT_SIZE) -> bytes:
    """Generate a cryptographically secure random salt.
    
    Args:
        size: Size of the salt in bytes.
        
    Returns:
        Random salt bytes.
    """
    return os.urandom(size)


def _derive_encryption_key(master_key: str, salt: bytes) -> bytes:
    """Derive encryption key from master password using Argon2.
    
    Args:
        master_key: The master password.
        salt: Cryptographic salt.
        
    Returns:
        Derived encryption key bytes.
    """
    return low_level.hash_secret_raw(
        secret=master_key.encode(),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LENGTH,
        type=ARGON2_TYPE,
    )


def _hash_master_password(master_key: str) -> str:
    """Hash master password using Argon2.
    
    Args:
        master_key: The master password to hash.
        
    Returns:
        Argon2 hash string.
        
    Raises:
        VaultError: If hashing fails.
    """
    hasher = PasswordHasher()
    try:
        return hasher.hash(master_key)
    except HashingError as e:
        raise VaultError(f"Password hashing failed: {e}") from e


def _verify_master_password(hash_string: str, master_key: str) -> bool:
    """Verify master password against stored hash.
    
    Args:
        hash_string: Stored Argon2 hash.
        master_key: Password to verify.
        
    Returns:
        True if password matches, False otherwise.
    """
    ph = PasswordHasher()
    try:
        ph.verify(hash_string, master_key)
        return True
    except VerifyMismatchError:
        return False


def _check_password_strength(password: str) -> None:
    """Validate password strength requirements.
    
    Args:
        password: Password to check.
        
    Raises:
        ValueError: If password is too weak.
    """
    result = check_password_strength(password)
    if result["score"] < MIN_PASSWORD_SCORE:
        suggestions = ", ".join(result["feedback"])
        raise ValueError(
            f"Master password is too weak ({result['strength']}). "
            f"Suggestions: {suggestions}"
        )


class Vault:
    """Secure password vault with SQLCipher encryption.
    
    This class manages encrypted storage of password records using
    AES-256 encryption via SQLCipher, with Argon2-based key derivation
    and master password authentication.
    
    Attributes:
        name: Unique identifier for the vault.
        is_locked: Current lock state of the vault.
        master_hash: Argon2 hash of the master password.
        db_path: Path to the encrypted database file.
        salt: Cryptographic salt for key derivation.
        encryption_key: Current encryption key (cleared when locked).
    """
    
    def __init__(self, name: str) -> None:
        """Initialize a Vault instance.
        
        Args:
            name: Unique name for the vault.
        """
        self.name: str = name
        self.is_locked: bool = True
        self.master_hash: Optional[str] = None
        self.db_path: Optional[Path] = None
        self.salt: Optional[bytes] = None
        self._encryption_key: Optional[bytes] = None
    
    @property
    def encryption_key(self) -> Optional[bytes]:
        """Get the current encryption key if available."""
        return self._encryption_key
    
    @encryption_key.setter
    def encryption_key(self, value: Optional[bytes]) -> None:
        """Set encryption key with secure clearing of old value."""
        if self._encryption_key is not None:
            self._secure_clear_key()
        self._encryption_key = value
    
    def _secure_clear_key(self) -> None:
        """Securely clear encryption key from memory."""
        if self._encryption_key is not None:
            # Convert to mutable bytearray for secure wiping
            mutable_key = bytearray(self._encryption_key)
            for i in range(len(mutable_key)):
                mutable_key[i] = 0
            self._encryption_key = None
    
    def _get_connection(self, path: Optional[Path] = None) -> sqlite3.Connection:
        """Open encrypted database connection.
        
        Args:
            path: Optional database path (defaults to self.db_path).
            
        Returns:
            SQLCipher database connection.
            
        Raises:
            RuntimeError: If encryption key is not set.
        """
        if not self.encryption_key:
            raise RuntimeError("Encryption key not set")
        
        db_file = path if path is not None else self.db_path
        if db_file is None:
            raise RuntimeError("Database path not set")
            
        conn = sqlite3.connect(str(db_file))
        key_hex = self.encryption_key.hex()
        conn.execute(f'PRAGMA key = "x\'{key_hex}\'"')
        return conn
    
    @contextmanager
    def _connection(self, path: Optional[Path] = None) -> Generator[sqlite3.Connection, None, None]:
        """Context manager for database connections.
        
        Args:
            path: Optional database path.
            
        Yields:
            SQLCipher database connection.
        """
        conn = self._get_connection(path)
        try:
            yield conn
        finally:
            conn.close()
    
    def initialize_database(self, db_path: Path) -> None:
        """Create password records table in encrypted database.
        
        Args:
            db_path: Path where database will be created.
            
        Raises:
            VaultError: If database initialization fails.
        """
        schema = """
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                username TEXT,
                password TEXT,
                url TEXT,
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_modified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """
        
        try:
            with self._connection(db_path) as conn:
                conn.execute(schema)
                conn.commit()
        except sqlite3.Error as e:
            raise VaultError(f"Database initialization failed: {e}") from e
    
    def create(self, master_key: str) -> None:
        """Create a new vault with the given master password.
        
        Generates encryption salt, hashes the master password, initializes
        the database and saves vault metadata to disk.
        
        Args:
            master_key: The master password for this vault.
            
        Raises:
            ValueError: If vault name is invalid or password is too weak.
            VaultError: If vault already exists or creation fails.
        """
        _validate_vault_name(self.name)
        _check_password_strength(master_key)
        
        base_dir = _get_vault_base_dir()
        db_path = _get_db_path(self.name)
        metadata_path = _get_metadata_path(self.name)
        
        if metadata_path.exists():
            raise VaultError(
                f"Vault '{self.name}' already exists! Use load() instead."
            )
        
        # Ensure vault directory exists
        base_dir.mkdir(parents=True, exist_ok=True)
        
        # Generate cryptographic materials
        self.salt = _generate_salt()
        self.encryption_key = _derive_encryption_key(master_key, self.salt)
        
        # Initialize database
        self.initialize_database(db_path)
        self.db_path = db_path
        
        # Hash master password
        self.master_hash = _hash_master_password(master_key)
        
        # Persist metadata
        metadata = VaultMetadata(
            name=self.name,
            salt=self.salt.hex(),
            master_hash=self.master_hash,
            db=db_path.name,
        )
        
        self._save_metadata(metadata_path, metadata)
    
    def _save_metadata(self, path: Path, metadata: VaultMetadata) -> None:
        """Save vault metadata to JSON file.
        
        Args:
            path: Destination file path.
            metadata: Metadata to save.
        """
        with open(path, "w", encoding="utf-8") as f:
            json.dump(metadata.to_dict(), f, indent=4)
    
    def load(self, metadata_path: Union[str, Path]) -> None:
        """Load existing vault metadata from disk.
        
        Args:
            metadata_path: Path to the vault metadata JSON file.
            
        Raises:
            ValueError: If vault name mismatch occurs.
            VaultMetadataError: If metadata is invalid.
        """
        _validate_vault_name(self.name)
        path = Path(metadata_path)
        
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            raise VaultMetadataError(f"Failed to load metadata: {e}") from e
        
        metadata = VaultMetadata.from_dict(data)
        
        if metadata.name != self.name:
            raise ValueError(
                f"Vault name mismatch: expected '{self.name}', got '{metadata.name}'"
            )
        
        self.salt = bytes.fromhex(metadata.salt)
        self.master_hash = metadata.master_hash
        self.db_path = path.parent / metadata.db
    
    def unlock(self, master_key: str) -> bool:
        """Unlock the vault with the master password.
        
        Args:
            master_key: The master password.
            
        Returns:
            True if unlocked successfully, False otherwise.
        """
        if not self.master_hash:
            raise VaultError("Vault metadata not loaded")
        
        if not _verify_master_password(self.master_hash, master_key):
            self.lock()
            return False
        
        try:
            self.encryption_key = _derive_encryption_key(master_key, self.salt)
            
            # Verify key works by querying database
            with self._connection() as conn:
                conn.execute("SELECT count(*) FROM sqlite_master")
            
            self.is_locked = False
            return True
            
        except Exception as e:
            self.lock()
            raise VaultAuthenticationError(f"Unlock failed: {e}") from e
    
    def lock(self) -> None:
        """Lock the vault and securely clear encryption keys."""
        if self.encryption_key:
            for i in range(len(self.encryption_key)):
                self.encryption_key[i] = 0
        self.encryption_key = None
        self.master_hash = None
        self.is_locked = True
    
    def change_master_password(self, old_password: str, new_password: str) -> bool:
        """Change the vault's master password.
        
        Performs atomic password change with rollback capability.
        
        Args:
            old_password: Current master password.
            new_password: New master password.
            
        Returns:
            True if password changed successfully, False otherwise.
        """
        if not self.unlock(old_password):
            return False
        
        # Store rollback state
        old_salt = self.salt
        old_master_hash = self.master_hash
        old_key = self.encryption_key
        
        try:
            # Validate new password strength
            _check_password_strength(new_password)
            
            # Generate new cryptographic materials
            new_salt = _generate_salt()
            new_master_hash = _hash_master_password(new_password)
            new_key = _derive_encryption_key(new_password, new_salt)
            
            metadata_path = _get_metadata_path(self.name)
            
            # Step 1: Update metadata (easier to rollback)
            new_metadata = VaultMetadata(
                name=self.name,
                salt=new_salt.hex(),
                master_hash=new_master_hash,
                db=self.db_path.name,
            )
            self._save_metadata(metadata_path, new_metadata)
            
            # Step 2: Rekey database (harder to rollback)
            try:
                with self._connection() as conn:
                    conn.execute(f'PRAGMA rekey = "x\'{new_key.hex()}\'"')
            except Exception as e:
                # Rollback metadata on rekey failure
                old_metadata = VaultMetadata(
                    name=self.name,
                    salt=old_salt.hex(),
                    master_hash=old_master_hash,
                    db=self.db_path.name,
                )
                self._save_metadata(metadata_path, old_metadata)
                raise VaultError(f"Database rekey failed: {e}") from e
            
            conn = sqlite3.connect(self.db_path)
            conn.execute(f"PRAGMA key = \"x'{new_key.hex()}'\"")
            conn.execute("SELECT count(*) FROM sqlite_master;")
            conn.close()
            
            # Commit state changes
            self.salt = new_salt
            self.master_hash = new_master_hash
            self.encryption_key = new_key
            
            return True
            
        except Exception as e:
            # Rollback in-memory state
            self.salt = old_salt
            self.master_hash = old_master_hash
            self.encryption_key = old_key
            raise VaultError(f"Password change failed: {e}") from e