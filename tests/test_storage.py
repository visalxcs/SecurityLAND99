import sqlite3
from pathlib import Path

import pytest

from vaultkeep.storage import (
    EntryNotFoundError,
    InvalidMasterPasswordError,
    VaultStorage,
)


def test_vault_init_unlock_and_wrong_password(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    storage = VaultStorage(db_path)

    storage.initialize("MasterPass#2026")
    assert storage.exists()

    key = storage.unlock("MasterPass#2026")
    assert len(key) == 32

    with pytest.raises(InvalidMasterPasswordError):
        storage.unlock("WrongPassword!")


def test_vault_crud_and_zero_plaintext_on_disk(tmp_path: Path) -> None:
    db_path = tmp_path / "vault.db"
    storage = VaultStorage(db_path)
    storage.initialize("MasterPass#2026")
    key = storage.unlock("MasterPass#2026")

    storage.save_entry(
        key,
        service="GitHub",
        username="visal",
        password="MyUltraSecretPassword!",
        notes="Work account",
    )

    # Verify plaintext password is not stored anywhere in SQLite
    conn = sqlite3.connect(db_path)
    raw_rows = conn.execute("SELECT service, ciphertext FROM entries").fetchall()
    conn.close()
    assert len(raw_rows) == 1
    assert raw_rows[0][0] == "github"
    assert b"MyUltraSecretPassword!" not in raw_rows[0][1]

    entry = storage.get_entry(key, "github")
    assert entry.username == "visal"
    assert entry.password == "MyUltraSecretPassword!"
    assert entry.notes == "Work account"

    entries = storage.list_entries(key)
    assert len(entries) == 1

    storage.delete_entry("github")
    with pytest.raises(EntryNotFoundError):
        storage.get_entry(key, "github")
