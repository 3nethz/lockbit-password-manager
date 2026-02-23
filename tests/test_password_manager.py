"""
Tests for password_manager.py

Covers:
    TestAddPassword          – add_password()
    TestGetPassword          – get_password() with exact/partial/missing title
    TestGetAllPasswords      – get_all_passwords()
    TestUpdatePassword       – update_password()
    TestDeletePassword       – delete_password()

All tests use the ``password_manager`` and ``unlocked_vault`` fixtures from
conftest.py, which redirect vault storage to a temporary directory and ensure
the vault is unlocked before each test.
"""

from __future__ import annotations

import pytest

from password_manager import PasswordManager, VaultLockedError
from password_record import PasswordRecord
from vault import Vault
from .common import STRONG_PASSWORD, make_record


# ═════════════════════════════════════════════════════════════════════════════
# add_password
# ═════════════════════════════════════════════════════════════════════════════

class TestAddPassword:

    def test_stored_record_is_retrievable(
        self, password_manager: PasswordManager
    ):
        # Arrange
        record = make_record(title="GitHub")
        # Act
        password_manager.add_password(record)
        results = password_manager.get_password("GitHub")
        # Assert
        assert len(results) == 1
        assert results[0].title == "GitHub"

    def test_locked_vault_raises_vault_locked_error(
        self, password_manager: PasswordManager, unlocked_vault: Vault
    ):
        # Arrange
        unlocked_vault.lock()
        record = make_record()
        # Act / Assert
        with pytest.raises(VaultLockedError):
            password_manager.add_password(record)

    def test_multiple_records_are_all_stored(
        self, password_manager: PasswordManager
    ):
        # Arrange
        records = [make_record(title=f"Site{i}") for i in range(3)]
        # Act
        for r in records:
            password_manager.add_password(r)
        all_records = password_manager.get_all_passwords()
        # Assert
        assert len(all_records) == 3


# ═════════════════════════════════════════════════════════════════════════════
# get_password
# ═════════════════════════════════════════════════════════════════════════════

class TestGetPassword:

    def test_exact_title_returns_single_match(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="ExactMatch"))
        # Act
        results = password_manager.get_password("ExactMatch")
        # Assert
        assert len(results) == 1
        assert results[0].title == "ExactMatch"

    def test_partial_title_returns_all_matching_records(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="MyGitHub"))
        password_manager.add_password(make_record(title="GitLab"))
        # Act
        results = password_manager.get_password("Git")
        # Assert – both titles contain "Git"
        assert len(results) == 2

    def test_no_title_match_returns_empty_list(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="GitHub"))
        # Act
        results = password_manager.get_password("NotExisting")
        # Assert
        assert results == []

    def test_locked_vault_raises_vault_locked_error(
        self, password_manager: PasswordManager, unlocked_vault: Vault
    ):
        # Arrange
        unlocked_vault.lock()
        # Act / Assert
        with pytest.raises(VaultLockedError):
            password_manager.get_password("anything")

    def test_result_items_are_password_record_instances(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record())
        # Act
        results = password_manager.get_password("GitHub")
        # Assert
        assert isinstance(results[0], PasswordRecord)


# ═════════════════════════════════════════════════════════════════════════════
# get_all_passwords
# ═════════════════════════════════════════════════════════════════════════════

class TestGetAllPasswords:

    def test_empty_vault_returns_empty_list(
        self, password_manager: PasswordManager
    ):
        # Arrange – fresh vault, nothing added
        # Act
        results = password_manager.get_all_passwords()
        # Assert
        assert results == []

    def test_returns_all_inserted_records(
        self, password_manager: PasswordManager
    ):
        # Arrange
        for i in range(5):
            password_manager.add_password(make_record(title=f"service{i}"))
        # Act
        results = password_manager.get_all_passwords()
        # Assert
        assert len(results) == 5

    def test_locked_vault_raises_vault_locked_error(
        self, password_manager: PasswordManager, unlocked_vault: Vault
    ):
        # Arrange
        unlocked_vault.lock()
        # Act / Assert
        with pytest.raises(VaultLockedError):
            password_manager.get_all_passwords()


# ═════════════════════════════════════════════════════════════════════════════
# update_password
# ═════════════════════════════════════════════════════════════════════════════

class TestUpdatePassword:

    def test_updated_fields_are_persisted(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="Old Title"))
        stored = password_manager.get_password("Old Title")[0]
        updated = PasswordRecord(
            title="New Title", username="bob", password="newP@ss1234!"
        )
        # Act
        password_manager.update_password(stored.id, updated)
        results = password_manager.get_password("New Title")
        # Assert
        assert len(results) == 1
        assert results[0].title    == "New Title"
        assert results[0].username == "bob"

    def test_old_title_no_longer_found_after_update(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="OldName"))
        stored = password_manager.get_password("OldName")[0]
        updated = PasswordRecord(title="NewName", username="u",
                                 password="P@ss12345!")
        # Act
        password_manager.update_password(stored.id, updated)
        # Assert
        assert password_manager.get_password("OldName") == []

    def test_locked_vault_raises_vault_locked_error(
        self, password_manager: PasswordManager, unlocked_vault: Vault
    ):
        # Arrange
        record = make_record()
        password_manager.add_password(record)
        stored = password_manager.get_password("GitHub")[0]
        unlocked_vault.lock()
        # Act / Assert
        with pytest.raises(VaultLockedError):
            password_manager.update_password(stored.id, record)


# ═════════════════════════════════════════════════════════════════════════════
# delete_password
# ═════════════════════════════════════════════════════════════════════════════

class TestDeletePassword:

    def test_deleted_record_is_no_longer_retrievable(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="ToDelete"))
        stored = password_manager.get_password("ToDelete")[0]
        # Act
        password_manager.delete_password(stored.id)
        # Assert
        assert password_manager.get_password("ToDelete") == []

    def test_only_the_targeted_record_is_removed(
        self, password_manager: PasswordManager
    ):
        # Arrange
        password_manager.add_password(make_record(title="Keep"))
        password_manager.add_password(make_record(title="Remove"))
        to_remove = password_manager.get_password("Remove")[0]
        # Act
        password_manager.delete_password(to_remove.id)
        remaining = password_manager.get_all_passwords()
        # Assert
        assert len(remaining) == 1
        assert remaining[0].title == "Keep"

    def test_locked_vault_raises_vault_locked_error(
        self, password_manager: PasswordManager, unlocked_vault: Vault
    ):
        # Arrange
        password_manager.add_password(make_record())
        stored = password_manager.get_password("GitHub")[0]
        unlocked_vault.lock()
        # Act / Assert
        with pytest.raises(VaultLockedError):
            password_manager.delete_password(stored.id)
