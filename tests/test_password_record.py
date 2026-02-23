"""
Tests for password_record.py

Covers:
    - PasswordRecord construction   – required/optional fields, defaults
    - to_dict()                     – keys, value types, field mapping
    - from_dict()                   – minimal data, URL aliases, datetime parsing, roundtrip
    - mark_modified()               – timestamp update
"""

from __future__ import annotations

from datetime import datetime

import pytest

from password_record import PasswordRecord


# ═════════════════════════════════════════════════════════════════════════════
# Construction
# ═════════════════════════════════════════════════════════════════════════════

class TestPasswordRecordConstruction:

    def test_minimal_required_fields(self):
        # Arrange / Act
        record = PasswordRecord(title="GitHub", username="alice", password="s3cr3t")
        # Assert
        assert record.title    == "GitHub"
        assert record.username == "alice"
        assert record.password == "s3cr3t"

    def test_all_fields_stored_correctly(self):
        # Arrange / Act
        record = PasswordRecord(
            title="GitHub",
            username="alice",
            password="s3cr3t",
            url="https://github.com",
            notes="Work account",
        )
        # Assert
        assert record.url   == "https://github.com"
        assert record.notes == "Work account"

    def test_optional_fields_default_to_none(self):
        # Arrange / Act
        record = PasswordRecord(title="site", username="user", password="pass")
        # Assert
        assert record.url   is None
        assert record.notes is None
        assert record.id    is None

    def test_created_at_auto_populated_as_datetime(self):
        # Arrange / Act
        record = PasswordRecord(title="t", username="u", password="p")
        # Assert
        assert isinstance(record.created_at, datetime)

    def test_last_modified_at_defaults_to_created_at(self):
        # Arrange / Act
        record = PasswordRecord(title="t", username="u", password="p")
        # Assert
        assert record.last_modified_at == record.created_at

    def test_id_can_be_set_at_construction(self):
        # Arrange / Act
        record = PasswordRecord(title="t", username="u", password="p", id=42)
        # Assert
        assert record.id == 42


# ═════════════════════════════════════════════════════════════════════════════
# to_dict
# ═════════════════════════════════════════════════════════════════════════════

class TestPasswordRecordToDict:

    def test_contains_all_expected_keys(self):
        # Arrange
        record = PasswordRecord(title="GitHub", username="alice", password="s3cr3t")
        # Act
        d = record.to_dict()
        # Assert
        assert set(d.keys()) == {
            "id", "title", "username", "password",
            "url", "notes", "created_at", "last_modified_at",
        }

    def test_datetime_fields_serialized_as_strings(self):
        # Arrange
        record = PasswordRecord(title="t", username="u", password="p")
        # Act
        d = record.to_dict()
        # Assert
        assert isinstance(d["created_at"],       str)
        assert isinstance(d["last_modified_at"], str)

    def test_scalar_values_match_record_fields(self):
        # Arrange
        record = PasswordRecord(
            title="GitHub", username="alice", password="secret",
            url="https://github.com", notes="note", id=5,
        )
        # Act
        d = record.to_dict()
        # Assert
        assert d["title"]    == "GitHub"
        assert d["username"] == "alice"
        assert d["password"] == "secret"
        assert d["url"]      == "https://github.com"
        assert d["notes"]    == "note"
        assert d["id"]       == 5


# ═════════════════════════════════════════════════════════════════════════════
# from_dict
# ═════════════════════════════════════════════════════════════════════════════

class TestPasswordRecordFromDict:

    def test_minimal_data_creates_record(self):
        # Arrange
        data = {"title": "GitHub", "username": "alice", "password": "s3cr3t"}
        # Act
        record = PasswordRecord.from_dict(data)
        # Assert
        assert record.title    == "GitHub"
        assert record.username == "alice"
        assert record.password == "s3cr3t"

    def test_lowercase_url_key(self):
        # Arrange
        data = {"title": "t", "username": "u", "password": "p",
                "url": "https://example.com"}
        # Act
        record = PasswordRecord.from_dict(data)
        # Assert
        assert record.url == "https://example.com"

    def test_uppercase_URL_key_alias(self):
        # Arrange: some CSV exports use the uppercase "URL" key
        data = {"title": "t", "username": "u", "password": "p",
                "URL": "https://example.com"}
        # Act
        record = PasswordRecord.from_dict(data)
        # Assert
        assert record.url == "https://example.com"

    def test_roundtrip_preserves_all_data(self):
        # Arrange
        original = PasswordRecord(
            title="MyBank", username="bob", password="bankpass",
            url="https://bank.com", notes="Primary", id=7,
        )
        # Act
        restored = PasswordRecord.from_dict(original.to_dict())
        # Assert
        assert restored.title    == original.title
        assert restored.username == original.username
        assert restored.password == original.password
        assert restored.url      == original.url
        assert restored.notes    == original.notes
        assert restored.id       == original.id

    def test_datetime_strings_parsed_to_datetime_objects(self):
        # Arrange
        data = {
            "title":            "t",
            "username":         "u",
            "password":         "p",
            "created_at":       "2024-01-15T10:30:00",
            "last_modified_at": "2024-01-16T12:00:00",
        }
        # Act
        record = PasswordRecord.from_dict(data)
        # Assert
        assert isinstance(record.created_at,       datetime)
        assert isinstance(record.last_modified_at, datetime)


# ═════════════════════════════════════════════════════════════════════════════
# mark_modified
# ═════════════════════════════════════════════════════════════════════════════

class TestMarkModified:

    def test_updates_last_modified_at(self):
        # Arrange
        record = PasswordRecord(title="t", username="u", password="p")
        original_ts = record.last_modified_at
        # Act
        record.mark_modified()
        # Assert
        assert record.last_modified_at >= original_ts

    def test_sets_datetime_instance(self):
        # Arrange
        record = PasswordRecord(title="t", username="u", password="p")
        # Act
        record.mark_modified()
        # Assert
        assert isinstance(record.last_modified_at, datetime)
