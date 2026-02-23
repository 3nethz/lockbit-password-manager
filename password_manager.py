"""
Password Manager Module

This module provides secure password management functionality using SQLCipher
to store encrypted password records. It supports CRUD operations on password
entries with automatic encryption/decryption via the vault's encryption key.

Usage:
    >>> from vault import Vault
    >>> from password_record import PasswordRecord
    >>> vault = Vault(db_path="vault.db", encryption_key=key)
    >>> manager = PasswordManager(vault)
    >>> manager.add_password(PasswordRecord(title="example", ...))

Dependencies:
    - sqlcipher3: For encrypted SQLite database access
    - vault: Vault class for encryption key management
    - password_record: PasswordRecord dataclass/model
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING, Generator, List, Optional

from sqlcipher3 import dbapi2 as sqlite3

# runtime imports
from vault import Vault
from password_record import PasswordRecord

if TYPE_CHECKING:
    # already imported above for type checking; keep aliases if needed
    pass


__all__ = ["PasswordManager", "VaultError"]


# SQL Queries as constants for maintainability
class _SQLQueries:
    """SQL query constants for password operations."""
    
    INSERT_PASSWORD = """
        INSERT INTO passwords (title, username, password, url, notes)
        VALUES (?, ?, ?, ?, ?)
    """
    
    SELECT_BY_TITLE = """
        SELECT 
            id, title, username, password, 
            URL AS url, notes, created_at, last_modified_at
        FROM passwords
        WHERE title LIKE ?
    """
    
    SELECT_ALL = """
        SELECT 
            id, title, username, password, 
            URL AS url, notes, created_at, last_modified_at
        FROM passwords
        ORDER BY last_modified_at DESC
    """
    
    UPDATE_PASSWORD = """
        UPDATE passwords
        SET title = ?,
            username = ?,
            password = ?,
            url = ?,
            notes = ?,
            last_modified_at = CURRENT_TIMESTAMP
        WHERE id = ?
    """
    
    DELETE_PASSWORD = """
        DELETE FROM passwords
        WHERE id = ?
    """
    
    PRAGMA_KEY = 'PRAGMA key = "x\'{}\'"'


class VaultError(Exception):
    """Base exception for vault-related errors."""
    pass


class VaultLockedError(PermissionError):
    """Raised when attempting to access a locked vault."""
    
    def __init__(self, message: str = "Vault is locked! Unlock it first.") -> None:
        super().__init__(message)


class DatabaseError(RuntimeError):
    """Raised when a database operation fails."""
    
    def __init__(self, operation: str, original_error: Exception) -> None:
        self.operation = operation
        self.original_error = original_error
        super().__init__(f"Failed to {operation}: {original_error}")


class PasswordManager:
    """
    Manages encrypted password records in a SQLCipher database.
    
    This class provides a high-level interface for CRUD operations on password
    records, handling encryption/decryption automatically through the vault's
    encryption key. All operations require the vault to be unlocked.
    
    Attributes:
        vault: The Vault instance containing encryption keys and database path.
    
    Example:
        >>> vault = Vault(db_path="passwords.db", encryption_key=b'key')
        >>> manager = PasswordManager(vault)
        >>> vault.unlock()
        >>> record = PasswordRecord(title="GitHub", username="user", ...)
        >>> manager.add_password(record)
    """
    
    def __init__(self, vault: Vault) -> None:
        """
        Initialize the PasswordManager with a vault instance.
        
        Args:
            vault: A Vault instance containing the database path and encryption
                key configuration.
        """
        self.vault = vault
    
    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """
        Context manager for encrypted database connections.
        
        Establishes a connection to the vault database, applies the encryption
        key, and configures the row factory for dictionary-like access.
        Automatically closes the connection when exiting the context.
        
        Yields:
            sqlite3.Connection: An active encrypted SQLite connection with
                row_factory set to sqlite3.Row.
        
        Raises:
            sqlite3.Error: If connection establishment or key application fails.
        """
        conn = sqlite3.connect(self.vault.db_path)
        try:
            key_hex = self.vault.encryption_key.hex()
            conn.execute(_SQLQueries.PRAGMA_KEY.format(key_hex))
            conn.row_factory = sqlite3.Row
            yield conn
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            conn.close()
            raise
        finally:
            conn.close()
    
    def _ensure_unlocked(self) -> None:
        """
        Verify that the vault is unlocked.
        
        Raises:
            VaultLockedError: If the vault is currently locked.
        """
        if self.vault.is_locked:
            raise VaultLockedError()
    
    def _execute_query(
        self, 
        query: str, 
        parameters: tuple = (),
        *,
        fetch_all: bool = False
    ) -> Optional[List[sqlite3.Row]]:
        """
        Execute a SQL query within a managed connection context.
        
        Args:
            query: The SQL query string to execute.
            parameters: Query parameters as a tuple.
            fetch_all: If True, fetch and return all results.
        
        Returns:
            List of rows if fetch_all is True, None otherwise.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If query execution fails.
        """
        self._ensure_unlocked()
        try:
            with self._get_connection() as conn:
                cursor = conn.execute(query, parameters)
                if fetch_all:
                    return cursor.fetchall()
                return None
        except sqlite3.Error as e:
            raise DatabaseError("execute query", e) from e
    
    def _rows_to_records(self, rows: List[sqlite3.Row]) -> List[PasswordRecord]:
        """
        Convert database rows to PasswordRecord instances.
        
        Args:
            rows: List of sqlite3.Row objects from query results.
        
        Returns:
            List of PasswordRecord instances.
        """
        return [PasswordRecord.from_dict(dict(row)) for row in rows]
    
    def add_password(self, password_record: PasswordRecord) -> None:
        """
        Add a new password record to the encrypted vault.
        
        Args:
            password_record: The password entry to store.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If the database insertion fails.
        """
        self._ensure_unlocked()
        parameters = (
            password_record.title,
            password_record.username,
            password_record.password,
            password_record.url,
            password_record.notes,
        )
        
        try:
            with self._get_connection() as conn:
                conn.execute(_SQLQueries.INSERT_PASSWORD, parameters)
        except sqlite3.Error as e:
            raise DatabaseError("add password", e) from e
    
    def get_password(self, title: str) -> List[PasswordRecord]:
        """
        Retrieve password records matching the given title.
        
        Performs a case-insensitive substring search using SQL LIKE.
        
        Args:
            title: The title (or partial title) to search for.
        
        Returns:
            List of matching PasswordRecord instances. Empty list if no matches.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If the database query fails.
        """
        rows = self._execute_query(
            _SQLQueries.SELECT_BY_TITLE,
            (f"%{title}%",),
            fetch_all=True
        )
        return self._rows_to_records(rows or [])
    
    def update_password(
        self, 
        record_id: int, 
        updated_record: PasswordRecord
    ) -> None:
        """
        Update an existing password record.
        
        Updates all fields of the record identified by record_id and
        automatically sets last_modified_at to the current timestamp.
        
        Args:
            record_id: The ID of the record to update.
            updated_record: The new password record data.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If the database update fails.
        """
        self._ensure_unlocked()
        parameters = (
            updated_record.title,
            updated_record.username,
            updated_record.password,
            updated_record.url,
            updated_record.notes,
            record_id,
        )
        
        try:
            with self._get_connection() as conn:
                conn.execute(_SQLQueries.UPDATE_PASSWORD, parameters)
        except sqlite3.Error as e:
            raise DatabaseError("update password", e) from e
    
    def delete_password(self, record_id: int) -> None:
        """
        Delete a password record by its ID.
        
        Args:
            record_id: The ID of the record to delete.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If the database deletion fails.
        """
        self._ensure_unlocked()
        
        try:
            with self._get_connection() as conn:
                conn.execute(_SQLQueries.DELETE_PASSWORD, (record_id,))
        except sqlite3.Error as e:
            raise DatabaseError("delete password", e) from e
    
    def get_all_passwords(self) -> List[PasswordRecord]:
        """
        Retrieve all password records from the vault.
        
        Returns records ordered by last_modified_at in descending order
        (most recently modified first).
        
        Returns:
            List of all PasswordRecord instances. Empty list if vault is empty.
        
        Raises:
            VaultLockedError: If the vault is locked.
            DatabaseError: If the database query fails.
        """
        rows = self._execute_query(_SQLQueries.SELECT_ALL, fetch_all=True)
        return self._rows_to_records(rows or [])