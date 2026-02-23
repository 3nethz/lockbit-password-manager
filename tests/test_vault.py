"""
Tests for vault.py

Covers:
    TestVaultNameValidation  – _validate_vault_name()
    TestVaultPathHelpers     – get_vault_base_dir / get_metadata_path / get_db_path
    TestVaultMetadata        – VaultMetadata to_dict / from_dict / roundtrip
    TestVaultCreate          – Vault.create() happy-path and error cases
    TestVaultLoad            – Vault.load() happy-path and error cases
    TestVaultUnlockLock      – unlock() / lock()
    TestVaultChangeMasterPassword
    TestVaultExportImport    – export() / import_from()

All filesystem tests use the ``vault_dir`` fixture from conftest.py which
patches the private path helpers to point at pytest's ``tmp_path``.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from vault import (
    Vault,
    VaultError,
    VaultMetadata,
    VaultMetadataError,
    get_db_path,
    get_metadata_path,
    get_vault_base_dir,
    _validate_vault_name,
)
from .common import STRONG_PASSWORD


# ═════════════════════════════════════════════════════════════════════════════
# _validate_vault_name
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultNameValidation:

    def test_alphanumeric_name_is_valid(self):
        # Arrange / Act / Assert – must not raise
        _validate_vault_name("MyVault123")

    def test_hyphen_is_allowed(self):
        # Arrange / Act / Assert
        _validate_vault_name("my-vault")

    def test_underscore_is_allowed(self):
        # Arrange / Act / Assert
        _validate_vault_name("my_vault")

    def test_empty_name_raises_value_error(self):
        # Arrange / Act / Assert
        with pytest.raises(ValueError):
            _validate_vault_name("")

    def test_spaces_raise_value_error(self):
        # Arrange / Act / Assert
        with pytest.raises(ValueError):
            _validate_vault_name("my vault")

    def test_special_characters_raise_value_error(self):
        # Arrange / Act / Assert
        with pytest.raises(ValueError):
            _validate_vault_name("vault@name!")


# ═════════════════════════════════════════════════════════════════════════════
# Public path helpers
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultPathHelpers:

    def test_get_vault_base_dir_returns_path(self):
        # Arrange / Act
        base = get_vault_base_dir()
        # Assert
        assert isinstance(base, Path)

    def test_get_metadata_path_is_json_file_for_name(self):
        # Arrange / Act
        p = get_metadata_path("myvault")
        # Assert
        assert p.suffix == ".json"
        assert "myvault" in p.name

    def test_get_db_path_is_db_file_for_name(self):
        # Arrange / Act
        p = get_db_path("myvault")
        # Assert
        assert p.suffix == ".db"
        assert "myvault" in p.name


# ═════════════════════════════════════════════════════════════════════════════
# VaultMetadata
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultMetadata:

    def test_to_dict_has_all_required_keys(self):
        # Arrange
        meta = VaultMetadata(name="v1", salt="aabbcc",
                             master_hash="hashval", db="v1.db")
        # Act
        d = meta.to_dict()
        # Assert
        assert set(d.keys()) == {"name", "salt", "master_hash", "db"}

    def test_from_dict_reconstructs_correctly(self):
        # Arrange
        data = {"name": "v1", "salt": "aabbcc",
                "master_hash": "hashval", "db": "v1.db"}
        # Act
        meta = VaultMetadata.from_dict(data)
        # Assert
        assert meta.name        == "v1"
        assert meta.salt        == "aabbcc"
        assert meta.master_hash == "hashval"
        assert meta.db          == "v1.db"

    def test_roundtrip_preserves_all_fields(self):
        # Arrange
        original = VaultMetadata(name="testvault", salt="deadbeef",
                                 master_hash="phash", db="testvault.db")
        # Act
        restored = VaultMetadata.from_dict(original.to_dict())
        # Assert
        assert restored.name        == original.name
        assert restored.salt        == original.salt
        assert restored.master_hash == original.master_hash
        assert restored.db          == original.db


# ═════════════════════════════════════════════════════════════════════════════
# Vault.create
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultCreate:

    def test_creates_db_file(self, vault_dir: Path):
        # Arrange
        vault = Vault("testvault")
        # Act
        vault.create(STRONG_PASSWORD)
        # Assert
        assert (vault_dir / "testvault.db").exists()

    def test_creates_metadata_json_file(self, vault_dir: Path):
        # Arrange
        vault = Vault("testvault")
        # Act
        vault.create(STRONG_PASSWORD)
        # Assert
        assert (vault_dir / "testvault.json").exists()

    def test_vault_is_unlocked_after_creation(self, vault_dir: Path):
        # Arrange
        vault = Vault("testvault")
        # Act
        vault.create(STRONG_PASSWORD)
        # Assert
        assert vault.is_locked is False

    def test_encryption_key_set_after_creation(self, vault_dir: Path):
        # Arrange
        vault = Vault("testvault")
        # Act
        vault.create(STRONG_PASSWORD)
        # Assert
        assert vault.encryption_key is not None

    def test_duplicate_creation_raises_vault_error(self, vault_dir: Path):
        # Arrange – first vault created successfully
        Vault("testvault").create(STRONG_PASSWORD)
        # Act / Assert – same name again
        with pytest.raises(VaultError):
            Vault("testvault").create(STRONG_PASSWORD)

    def test_invalid_name_raises_value_error(self, vault_dir: Path):
        # Arrange
        vault = Vault("bad name!")
        # Act / Assert
        with pytest.raises(ValueError):
            vault.create(STRONG_PASSWORD)

    def test_weak_password_raises_value_error(self, vault_dir: Path):
        # Arrange
        vault = Vault("testvault")
        # Act / Assert
        with pytest.raises(ValueError):
            vault.create("weak")


# ═════════════════════════════════════════════════════════════════════════════
# Vault.load
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultLoad:

    def test_load_populates_salt_hash_and_db_path(self, vault_dir: Path):
        # Arrange – create a vault so the metadata file exists
        Vault("testvault").create(STRONG_PASSWORD)
        metadata_path = vault_dir / "testvault.json"
        # Act
        vault2 = Vault("testvault")
        vault2.load(metadata_path)
        # Assert
        assert vault2.salt        is not None
        assert vault2.master_hash is not None
        assert vault2.db_path     is not None

    def test_invalid_json_raises_metadata_error(self, vault_dir: Path):
        # Arrange – write garbage JSON
        bad = vault_dir / "bad.json"
        bad.write_text("not valid json", encoding="utf-8")
        # Act / Assert
        with pytest.raises(VaultMetadataError):
            Vault("bad").load(bad)

    def test_name_mismatch_raises_value_error(self, vault_dir: Path):
        # Arrange – metadata names a *different* vault
        meta = VaultMetadata(name="othervault", salt="aabbcc",
                             master_hash="hash", db="othervault.db")
        path = vault_dir / "testvault.json"
        path.write_text(json.dumps(meta.to_dict()), encoding="utf-8")
        # Act / Assert
        with pytest.raises(ValueError):
            Vault("testvault").load(path)


# ═════════════════════════════════════════════════════════════════════════════
# Vault.unlock / lock
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultUnlockLock:

    def test_unlock_correct_password_returns_true(self, locked_vault: Vault):
        # Arrange – locked_vault fixture provides a locked vault
        # Act
        result = locked_vault.unlock(STRONG_PASSWORD)
        # Assert
        assert result is True
        assert locked_vault.is_locked is False

    def test_unlock_wrong_password_returns_false(self, locked_vault: Vault):
        # Arrange
        # Act
        result = locked_vault.unlock("WrongPass999!")
        # Assert
        assert result is False

    def test_unlock_wrong_password_keeps_vault_locked(self, locked_vault: Vault):
        # Arrange
        # Act
        locked_vault.unlock("WrongPass999!")
        # Assert
        assert locked_vault.is_locked is True

    def test_lock_sets_is_locked_true(self, unlocked_vault: Vault):
        # Arrange – vault is unlocked by fixture
        # Act
        unlocked_vault.lock()
        # Assert
        assert unlocked_vault.is_locked is True

    def test_lock_clears_encryption_key(self, unlocked_vault: Vault):
        # Arrange
        # Act
        unlocked_vault.lock()
        # Assert
        assert unlocked_vault.encryption_key is None


# ═════════════════════════════════════════════════════════════════════════════
# Vault.change_master_password
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultChangeMasterPassword:
    NEW_PASSWORD = "NewP@ssw0rd999!"

    def test_successful_change_returns_true(self, unlocked_vault: Vault):
        # Arrange
        # Act
        result = unlocked_vault.change_master_password(STRONG_PASSWORD, self.NEW_PASSWORD)
        # Assert
        assert result is True

    def test_new_password_works_after_change(self, unlocked_vault: Vault):
        # Arrange
        unlocked_vault.change_master_password(STRONG_PASSWORD, self.NEW_PASSWORD)
        unlocked_vault.lock()
        # Act
        result = unlocked_vault.unlock(self.NEW_PASSWORD)
        # Assert
        assert result is True

    def test_wrong_old_password_returns_false(self, unlocked_vault: Vault):
        # Arrange
        # Act
        result = unlocked_vault.change_master_password("WrongOld99!", self.NEW_PASSWORD)
        # Assert
        assert result is False

    def test_weak_new_password_raises(self, unlocked_vault: Vault):
        # Arrange
        with pytest.raises((ValueError, VaultError)):
            # Act
            unlocked_vault.change_master_password(STRONG_PASSWORD, "weak")


# ═════════════════════════════════════════════════════════════════════════════
# Vault.export / import_from
# ═════════════════════════════════════════════════════════════════════════════

class TestVaultExportImport:

    def test_export_creates_timestamped_backup_directory(
        self, unlocked_vault: Vault, tmp_path: Path
    ):
        # Arrange
        export_dest = tmp_path / "exports"
        export_dest.mkdir()
        # Act
        export_path = unlocked_vault.export(export_dest)
        # Assert
        assert export_path.is_dir()

    def test_export_backup_contains_db_and_json(
        self, unlocked_vault: Vault, tmp_path: Path
    ):
        # Arrange
        export_dest = tmp_path / "exports"
        export_dest.mkdir()
        # Act
        export_path = unlocked_vault.export(export_dest)
        extensions = {f.suffix for f in export_path.iterdir()}
        # Assert
        assert ".db"   in extensions
        assert ".json" in extensions

    def test_export_locked_vault_raises_vault_error(
        self, unlocked_vault: Vault, tmp_path: Path
    ):
        # Arrange
        unlocked_vault.lock()
        export_dest = tmp_path / "exports"
        export_dest.mkdir()
        # Act / Assert
        with pytest.raises(VaultError):
            unlocked_vault.export(export_dest)

    def test_import_from_valid_backup_returns_vault_name(
        self, unlocked_vault: Vault, vault_dir: Path, tmp_path: Path
    ):
        # Arrange – export, then remove originals so import has room
        export_dest = tmp_path / "exports"
        export_dest.mkdir()
        backup_path = unlocked_vault.export(export_dest)
        (vault_dir / "testvault.db").unlink()
        (vault_dir / "testvault.json").unlink()
        # Act (private helpers already patched by vault_dir fixture)
        imported_name = Vault.import_from(backup_path)
        # Assert
        assert imported_name == "testvault"

    def test_import_from_empty_dir_raises_value_error(self, tmp_path: Path):
        # Arrange
        empty_dir = tmp_path / "empty_backup"
        empty_dir.mkdir()
        # Act / Assert
        with pytest.raises(ValueError):
            Vault.import_from(empty_dir)

    def test_import_from_existing_vault_without_overwrite_raises(
        self, unlocked_vault: Vault, vault_dir: Path, tmp_path: Path
    ):
        # Arrange – export but keep originals on disk
        export_dest = tmp_path / "exports"
        export_dest.mkdir()
        backup_path = unlocked_vault.export(export_dest)
        # Act / Assert – vault files still exist → should reject without overwrite
        with pytest.raises(VaultError):
            Vault.import_from(backup_path, overwrite=False)
