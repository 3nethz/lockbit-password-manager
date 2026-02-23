"""
conftest.py – shared pytest fixtures for the Password Manager test suite.

Every fixture that touches the filesystem redirects vault path helpers to
pytest's ``tmp_path`` so the real ``vaults/`` directory is never touched.

Fixtures
--------
vault_dir       – patches private path helpers + yields the tmp directory
unlocked_vault  – creates & returns an already-unlocked Vault
locked_vault    – creates a Vault, immediately locks it, and returns it
password_manager – PasswordManager backed by ``unlocked_vault``
sample_record   – a ready-made PasswordRecord

Helper
------
make_record(title, username, password) – factory for ad-hoc PasswordRecords
(now in tests/common.py)
"""

from __future__ import annotations

import pytest
from pathlib import Path
from unittest.mock import patch

from vault import Vault
from password_record import PasswordRecord
from password_manager import PasswordManager
from .common import STRONG_PASSWORD


# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture()
def vault_dir(tmp_path: Path):
    """Patch all private vault path helpers to use *tmp_path*.

    This prevents any test from writing into the real ``vaults/`` directory.
    Yields the temporary directory so tests can inspect files directly.
    """
    patches = [
        patch("vault._get_vault_base_dir", side_effect=lambda: tmp_path),
        patch("vault._get_db_path",        side_effect=lambda n: tmp_path / f"{n}.db"),
        patch("vault._get_metadata_path",  side_effect=lambda n: tmp_path / f"{n}.json"),
    ]
    for p in patches:
        p.start()
    yield tmp_path
    for p in patches:
        p.stop()


# ── Vault fixtures ────────────────────────────────────────────────────────────

@pytest.fixture()
def unlocked_vault(vault_dir: Path) -> Vault:
    """Create a Vault in *vault_dir*, run ``create()``, and return it unlocked."""
    vault = Vault("testvault")
    vault.create(STRONG_PASSWORD)   # create() auto-unlocks after creation
    return vault


@pytest.fixture()
def locked_vault(vault_dir: Path) -> Vault:
    """Create a Vault in *vault_dir* and immediately lock it."""
    vault = Vault("testvault")
    vault.create(STRONG_PASSWORD)
    vault.lock()
    return vault


# ── PasswordManager fixture ───────────────────────────────────────────────────

@pytest.fixture()
def password_manager(unlocked_vault: Vault) -> PasswordManager:
    """Return a PasswordManager backed by the already-unlocked vault."""
    return PasswordManager(unlocked_vault)


# ── PasswordRecord helpers ────────────────────────────────────────────────────

@pytest.fixture()
def sample_record() -> PasswordRecord:
    """A typical PasswordRecord suitable for insert/lookup tests."""
    return PasswordRecord(
        title="GitHub",
        username="alice",
        password="super$ecret1A",
        url="https://github.com",
        notes="test note",
    )
