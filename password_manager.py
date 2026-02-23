from sqlcipher3 import dbapi2 as sqlite3
from vault import Vault
from password_record import PasswordRecord

class PasswordManager:
    def __init__(self, vault: Vault):
        self.vault = vault

    def _get_connection(self) -> sqlite3.Connection:
        """
        Create and return an encrypted SQLite database connection.

        This method establishes a connection to the vault database using the
        configured database path and applies the encryption key via PRAGMA.
        The returned connection uses sqlite3.Row as the row factory to allow
        dictionary-like access to query results.

        Returns:
            sqlite3.Connection: An active encrypted SQLite database connection.
        """
        conn = sqlite3.connect(self.vault.db_path)
        conn.execute(f"PRAGMA key = \"x'{self.vault.encryption_key.hex()}'\"")
        conn.row_factory = sqlite3.Row
        return conn

    def _check_unlocked(self) -> None:
        """
        Ensure that the vault is unlocked before performing any operation.

        This method verifies the lock state of the vault and raises an
        exception if an operation is attempted while the vault is locked.

        Raises:
            PermissionError: If the vault is currently locked.
        """
        if self.vault.is_locked:
            raise PermissionError("Vault is locked! Unlock it first.")
        
    def add_password(self, password_record:PasswordRecord) -> None:
        """
        Add a new password record to the encrypted vault.

        This method inserts a password record into the `passwords` table.
        It ensures the vault is unlocked before performing the operation and
        safely commits the transaction. The connection is always closed
        after the operation.

        Args:
            password_record (PasswordRecord): The password entry to store.

        Raises:
            PermissionError: If the vault is locked.
            sqlite3.Error: If there is a database error while inserting.
        """
        self._check_unlocked()
        try:
            with self._get_connection() as conn:
                conn.execute('''
                    INSERT INTO passwords (title, username, password, url, notes)
                    VALUES (?, ?, ?, ?, ?)
                ''', (password_record.title, password_record.username, 
                    password_record.password, password_record.url, 
                    password_record.notes))
        except sqlite3.Error as e:
            raise RuntimeError(f"Failed to add password: {e}") from e

    def get_password(self, title:str) -> PasswordRecord:
        """
        Retrieve password records matching the given title from the vault.

        This method performs a case-insensitive search using a LIKE query.
        It ensures the vault is unlocked before accessing the database.
        Returns a list of PasswordRecord instances matching the search term.

        Args:
            title (str): The title (or part of it) of the password(s) to retrieve.

        Returns:
            list[PasswordRecord]: A list of matching password records. Returns
            an empty list if none are found or if a database error occurs.

        Raises:
            PermissionError: If the vault is locked.
            sqlite3.Error: If there is a database error.
        """
        self._check_unlocked()
        try:
            with self._get_connection() as conn:
                cursor = conn.execute('''
                SELECT id, title, username, password, URL AS url, notes, created_at, last_modified_at
                FROM passwords
                WHERE title LIKE ?''',(f"%{title}%",))

                rows = cursor.fetchall()
                return [PasswordRecord.from_dict(dict(row)) for row in rows]
        except sqlite3.Error as e:
            raise RuntimeError(f"Failed to get password: {e}") from e

    def update_password(self, record_id: int, updated_record: PasswordRecord) -> None:
        """
        Update an existing password record in the vault.

        This method updates the fields of a password record identified by
        `record_id` with the values provided in `updated_record`. The
        `last_modified_at` timestamp is automatically updated to the current
        time. The vault must be unlocked before performing this operation.

        Args:
            record_id (int): The ID of the password record to update.
            updated_record (PasswordRecord): The new password record data.

        Returns:
            None

        Raises:
            PermissionError: If the vault is locked.
            sqlite3.Error: If a database error occurs during the update.
        """
        self._check_unlocked()
        try:
            with self._get_connection() as conn:
                conn.execute('''
                        UPDATE passwords
                        SET title = ?,
                            username = ?,
                            password = ?,
                            url = ?,
                            notes = ?,
                            last_modified_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                        ''',(updated_record.title, updated_record.username,updated_record.password, updated_record.url, updated_record.notes, record_id))
        except sqlite3.Error as e:
            raise RuntimeError(f"Failed to update password: {e}") from e

    def delete_password(self, record_id: int) -> None:
        """
        Delete a password record from the vault by its ID.

        This method removes the password record identified by `record_id`
        from the database. The vault must be unlocked before performing
        this operation.

        Args:
            record_id (int): The ID of the password record to delete.

        Returns:
            None

        Raises:
            PermissionError: If the vault is locked.
            sqlite3.Error: If a database error occurs during deletion.
        """
        self._check_unlocked()
        try:
            with self._get_connection() as conn:
                conn.execute('''
                            DELETE FROM passwords
                            WHERE id = ?
                            ''',(record_id,))
        except sqlite3.Error as e:
            raise RuntimeError(f"Failed to delete password: {e}") from e

    def get_all_passwords(self) -> list[PasswordRecord]:
        """
        Retrieve all password records from the vault.

        This method fetches all entries in the `passwords` table and returns
        them as a list of `PasswordRecord` instances. The vault must be
        unlocked before accessing the database.

        Returns:
            list[PasswordRecord]: A list of all password records. Returns
            an empty list if the database is empty or a database error occurs.

        Raises:
            PermissionError: If the vault is locked.
            sqlite3.Error: If a database error occurs.
        """
        self._check_unlocked()
        try:
            with self._get_connection() as conn:
                cursor = conn.execute('''
                SELECT id, title, username, password, URL AS url, notes, created_at, last_modified_at
                FROM passwords
                ORDER BY last_modified_at DESC
                ''')
                rows = cursor.fetchall()
                return [PasswordRecord.from_dict(dict(row)) for row in rows]
        except sqlite3.Error as e:
            raise RuntimeError(f"Failed to get passwords: {e}") from e