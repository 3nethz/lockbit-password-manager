import sqlite3
from pathlib import Path
import os
from argon2 import PasswordHasher
import json
from argon2.exceptions import VerifyMismatchError, InvalidHashError, VerificationError, HashingError

class Vault:
    def __init__(self,name):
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
 
    def initialize_database(self,db_name):
        """
        Initialize a SQLite database for the password records in the vault.

        Opens the SQLite database file, creates if it does not exist. Execute 
        SQL commands to make the table passwords if it does not exist. Saves to disk.
        
        Args:
            db_name(str): The path of the database
        """
        try:
            conn = sqlite3.connect(db_name)
            cursor = conn.cursor()

            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS passwords(
                           id INTEGER PRIMARY KEY AUTOINCREMENT,
                           title TEXT NOT NULL,
                           username TEXT,
                           password TEXT,
                           URL TEXT,
                           created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                           )
                        ''')

            conn.commit()
            print(f"Database '{db_name}' initialized successfully.")

        except sqlite3.Error as e:
            print(f"Error creating database: {e}")

        finally:
            if conn:
                conn.close()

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

        #Set up file paths for vault storage
        BASE_DIR = Path(__file__).resolve().parent
        DB_PATH = BASE_DIR / "vaults" / f"{self.name}.db"

        #Creates vaults directory if it does not exist
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)

        #Initialize the SQLite database with password schema
        self.initialize_database(DB_PATH)
        self.db_path = str(DB_PATH)

        #Generate random salt for encryption key derivation
        salt = os.urandom(32)

        #Hash the master password using argon2
        self.create_hash_from_master(master_key)

        #Prepare vault metadata for persistance
        metadata = {
            "name": self.name,
            "salt" : salt.hex(),
            "master_hash" : self.master_hash,
            "db": str(DB_PATH)       
        }

        #Save the metadata to JSON file
        METADATA_PATH = BASE_DIR / "vaults" / f"{self.name}.json"
        with open(METADATA_PATH,"w") as f:
            json.dump(metadata,f, indent=4)

    def load(self,path):
        """
        Load existing vault metadata from disk.

        Reads the vault's metadata JSON file and populates the vault instance 
        with salt, master password hash and database path.

        Args:
            path(str): The path where the metadata file is stored
        """

        #Open the JSON file for reading
        with open(path) as f:
            data = json.load(f)

            #Check whether the vault name matches
            if data['name'] != self.name:
                raise ValueError("Vault name mismatch!")
            
            #Initialize the attributes of the vault object
            self.salt = bytes.fromhex(data['salt'])
            self.master_hash = data['master_hash']
            self.db_path = data['db']

    def unlock(self, master_key):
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
            self.is_locked = False
            return True
        except VerifyMismatchError:
            print("Error: Incorrect master key.")
        except InvalidHashError:
            print("Error: The stored hash is corrupted or incorrectly formatted.")
        except VerificationError as e:
            print(f"Error: A general verification error occurred: {e}")
        except Exception as e:
            print(f"Unexpected error: {e}")

        return False

    def lock(self):
        """
        Lock the vault, preventing access to stored passwords.
        """
        self.is_locked = True