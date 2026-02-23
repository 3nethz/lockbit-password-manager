from sqlcipher3 import dbapi2 as sqlite3
from pathlib import Path
import os
from argon2 import PasswordHasher, low_level
import json
from argon2.exceptions import (
    VerifyMismatchError,
    HashingError
)
from password_utils import check_password_strength
import re

PLAINTEXT_HEADER_SIZE = 32

def _validate_vault_name(name: str) -> None:
    """Raise ValueError if the vault name contains unsafe characters."""
    if not name:
        raise ValueError("Vault name cannot be empty.")
    if not re.match(r'^[a-zA-Z0-9_-]+$', name):
        raise ValueError(
            "Vault name may only contain letters, numbers, hyphens, and underscores."
        )


class Vault:
    def __init__(self,name:str):
        """
        Initialize a Vault with given name.

        Args:
            name(str): Name of the Vault
        """
        self.name = name
        self.is_locked = True
        self.master_hash = None
        self.db_path = None
        self.salt = None
        self.encryption_key = None
 
    def _get_connection(self, path:Path=None):
        """
        Helper to open an encrypted sqlite3 connection.

        If *path* is not provided the vault's current database path is used.
        The encryption key (if available) is applied using the appropriate
        PRAGMA. The caller is responsible for using the connection within a
        ``with`` statement so that it is always closed safely.
        """
        if not self.encryption_key:
            raise RuntimeError("Encryption key not set")

        dbfile = path if path is not None else self.db_path
        conn = sqlite3.connect(dbfile)
        conn.execute(f"PRAGMA key = \"x'{self.encryption_key.hex()}'\"")
        return conn

    def initialize_database(self,db_name:str):
        """
        Initialize a SQLCipher database for the password records in the vault.

        Opens the database file and applies the AES-256 encryption, creates if it 
        does not exist. Execute SQL commands to make the table passwords if it does 
        not exist. Saves to disk.
        
        Args:
            db_name(str): The path of the database
        """
        try:
            with self._get_connection(db_name) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                           CREATE TABLE IF NOT EXISTS passwords(
                           id INTEGER PRIMARY KEY AUTOINCREMENT,
                           title TEXT NOT NULL,
                           username TEXT,
                           password TEXT,
                           URL TEXT,
                           notes TEXT,
                           created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                           last_modified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                           )
                        ''')
                conn.commit()
                print(f"Database '{db_name}' initialized successfully.")
        except sqlite3.Error as e:
            print(f"Error creating database: {e}")

    def create_hash_from_master(self, key:str):
        """
        Hash the master password and return the hashed master key.
        
        Args:
            key(str): The master password
        """

        hasher = PasswordHasher()
        try:
            self.master_hash = hasher.hash(key)
            return self.master_hash

        except HashingError as e:
            print(f"hashing failed:  {e}")

    def create(self, master_key:str):
        """
        Create a new vault with the given master password.

        Generates encryption salt, hashes the master password, initializes
        the database and saves vault metadata to disk.

        Args:
            masterkey (str): The master password for this vault
        """
        _validate_vault_name(self.name)

        result = check_password_strength(master_key)
        if result['score'] < 3:
            raise ValueError(
                f"Master password is too weak ({result['strength']}). "
                f"Suggestions: {', '.join(result['feedback'])}"
            )

        #Set up file paths for vault storage
        BASE_DIR = Path(__file__).resolve().parent
        DB_PATH = BASE_DIR / "vaults" / f"{self.name}.db"

        #Prevent overwriting existing vault
        METADATA_PATH = BASE_DIR / "vaults" / f"{self.name}.json"
        if METADATA_PATH.exists():
            raise ValueError(f"Vault '{self.name}' already exists! Use load() instead")
        
        #Creates vaults directory if it does not exist
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)

        #Generate random salt for encryption key derivation
        self.salt = os.urandom(32)

        #Create the encryption key for the database
        self.generate_encryption_key(master_key)

        #Initialize the SQLite database with password schema
        self.initialize_database(DB_PATH)
        # keep db_path as a Path object for later manipulation
        self.db_path = DB_PATH

        #Hash the master password using argon2
        self.create_hash_from_master(master_key)

        #Prepare vault metadata for persistance
        metadata = {
            "name": self.name,
            "salt" : self.salt.hex(),
            "master_hash" : self.master_hash,
            "db": f"{self.name}.db"  # relative filename only – portable across machines
        }

        #Save the metadata to JSON file
        with open(METADATA_PATH,"w") as f:
            json.dump(metadata,f, indent=4)

    def load(self,path:str):
        """
        Load existing vault metadata from disk.

        Reads the vault's metadata JSON file and populates the vault instance 
        with salt, master password hash and database path.

        Args:
            path(str): The path where the metadata file is stored
        """
        _validate_vault_name(self.name)

        #Open the JSON file for reading
        with open(path) as f:
            data = json.load(f)

            #Check whether the vault name matches
            if data['name'] != self.name:
                raise ValueError("Vault name mismatch!")
            
            #Initialize the attributes of the vault object
            self.salt = bytes.fromhex(data['salt'])
            self.master_hash = data['master_hash']
            # Reconstruct absolute db path from the JSON file's own location
            # so the vault works even after moving to a different drive/machine
            self.db_path = Path(path).parent / data['db']

    def unlock(self, master_key: str):
        """
        Checks the master key with the hashed master key and unlocks the vault.

        Args:
            master_key(str): The master password

        Returns:
            bool: True if unlocked successfully, False otherwise

        """
        ph = PasswordHasher()
        try:
            ph.verify(self.master_hash, master_key)
            self.generate_encryption_key(master_key)

            with self._get_connection() as conn:
                # test the key works
                conn.execute("SELECT count(*) FROM sqlite_master;")
            self.is_locked = False
            return True

        except VerifyMismatchError:
            print("Incorrect master password")
            self.lock()
            return False
        except Exception as e:
            print(f"Unlock failed: {e}")
            self.lock()
            return False

    def lock(self):
        self.encryption_key = bytearray(os.urandom(32))  # mutable
        # to wipe:
        for i in range(len(self.encryption_key)):
            self.encryption_key[i] = 0

    def generate_encryption_key(self, master_key:str):
        """
        Generates an encryption key from the master password and the salt
        of the specific vault.

        Args:
            master_key(str): The master password
        """
        self.encryption_key = low_level.hash_secret_raw(
            secret=master_key.encode(),
            salt= self.salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=low_level.Type.ID
        )
    def change_master_password(self, old_password: str, new_password: str) -> bool:

        if not self.unlock(old_password):
            return False

        try:
            new_salt = os.urandom(32)
            hasher = PasswordHasher()
            new_master_hash = hasher.hash(new_password)

            # derive new encryption key
            new_key = low_level.hash_secret_raw(
                secret=new_password.encode(),
                salt=new_salt,
                time_cost=3,
                memory_cost=65536,
                parallelism=4,
                hash_len=32,
                type=low_level.Type.ID
            )

            with self._get_connection() as conn:
                conn.execute(f"PRAGMA rekey = \"x'{new_key.hex()}'\"")

            test_conn = sqlite3.connect(self.db_path)
            test_conn.execute(f"PRAGMA key = \"x'{new_key.hex()}'\"")
            test_conn.execute("SELECT count(*) FROM sqlite_master;")
            test_conn.close()

            self.salt = new_salt
            self.master_hash = new_master_hash
            self.encryption_key = new_key

            BASE_DIR = Path(__file__).resolve().parent
            METADATA_PATH = BASE_DIR / "vaults" / f"{self.name}.json"

            metadata = {
                "name": self.name,
                "salt": new_salt.hex(),
                "master_hash": new_master_hash,
                "db": f"{self.name}.db"  # relative filename only – portable
            }

            with open(METADATA_PATH, "w") as f:
                json.dump(metadata, f, indent=4)

            return True

        except Exception as e:
            print(f"Password change failed: {e}")
            return False