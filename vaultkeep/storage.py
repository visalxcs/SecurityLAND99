import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag

from vaultkeep.crypto import decrypt_data, derive_key, encrypt_data, generate_salt

VERIFIER_PLAINTEXT = b"vaultkeep-master-key-verified"
VERIFIER_AAD = b"vaultkeep:verifier"


class VaultError(Exception):
    """Base exception for vault operations."""


class InvalidMasterPasswordError(VaultError):
    """Raised when the master password fails verification."""


class EntryNotFoundError(VaultError):
    """Raised when a requested service entry does not exist."""


@dataclass(frozen=True)
class VaultEntry:
    """Decrypted credential entry stored in the vault."""

    service: str
    username: str
    password: str
    notes: str
    updated_at: str


class VaultStorage:
    """SQLite-backed encrypted credential store."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def exists(self) -> bool:
        """Return True if the vault database file exists and is initialized."""
        if not self.db_path.exists():
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='vault_meta'"
            ).fetchone()
            return row is not None

    def initialize(self, master_password: str) -> None:
        """Create a new encrypted vault with a random salt and key verifier."""
        if self.exists():
            raise VaultError(f"Vault already exists at {self.db_path}")

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        salt = generate_salt()
        key = derive_key(master_password, salt)
        nonce, verifier_ct = encrypt_data(key, VERIFIER_PLAINTEXT, VERIFIER_AAD)

        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE vault_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    verifier_nonce BLOB NOT NULL,
                    verifier_ct BLOB NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE entries (
                    service TEXT PRIMARY KEY,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                INSERT INTO vault_meta (id, salt, verifier_nonce, verifier_ct, created_at)
                VALUES (1, ?, ?, ?, ?)
                """,
                (salt, nonce, verifier_ct, datetime.now(UTC).isoformat()),
            )

    def unlock(self, master_password: str) -> bytes:
        """Verify the master password and return the derived 256-bit key."""
        if not self.exists():
            raise VaultError(f"No vault found at {self.db_path}. Run 'vaultkeep init' first.")

        with self._connect() as conn:
            meta = conn.execute(
                "SELECT salt, verifier_nonce, verifier_ct FROM vault_meta WHERE id = 1"
            ).fetchone()

        key = derive_key(master_password, meta["salt"])
        try:
            plaintext = decrypt_data(
                key,
                meta["verifier_nonce"],
                meta["verifier_ct"],
                VERIFIER_AAD,
            )
        except InvalidTag as exc:
            raise InvalidMasterPasswordError("Incorrect master password.") from exc

        if plaintext != VERIFIER_PLAINTEXT:
            raise InvalidMasterPasswordError("Incorrect master password.")
        return key

    def save_entry(
        self,
        key: bytes,
        service: str,
        username: str,
        password: str,
        notes: str = "",
    ) -> None:
        """Encrypt and store (or update) a credential entry for a service."""
        normalized_service = service.strip().lower()
        if not normalized_service:
            raise VaultError("Service name cannot be empty.")

        updated_at = datetime.now(UTC).isoformat()
        payload = json.dumps(
            {
                "service": normalized_service,
                "username": username,
                "password": password,
                "notes": notes,
                "updated_at": updated_at,
            }
        ).encode("utf-8")

        aad = f"vaultkeep:entry:{normalized_service}".encode()
        nonce, ciphertext = encrypt_data(key, payload, aad)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO entries (service, nonce, ciphertext, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(service) DO UPDATE SET
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at
                """,
                (normalized_service, nonce, ciphertext, updated_at),
            )

    def get_entry(self, key: bytes, service: str) -> VaultEntry:
        """Retrieve and decrypt a single service entry."""
        normalized_service = service.strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT service, nonce, ciphertext FROM entries WHERE service = ?",
                (normalized_service,),
            ).fetchone()

        if row is None:
            raise EntryNotFoundError(f"No entry found for '{normalized_service}'.")

        aad = f"vaultkeep:entry:{normalized_service}".encode()
        plaintext = decrypt_data(key, row["nonce"], row["ciphertext"], aad)
        data = json.loads(plaintext.decode("utf-8"))
        return VaultEntry(**data)

    def list_entries(self, key: bytes) -> list[VaultEntry]:
        """Return all decrypted entries sorted by service name."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT service, nonce, ciphertext FROM entries ORDER BY service ASC"
            ).fetchall()

        entries: list[VaultEntry] = []
        for row in rows:
            aad = f"vaultkeep:entry:{row['service']}".encode()
            plaintext = decrypt_data(key, row["nonce"], row["ciphertext"], aad)
            entries.append(VaultEntry(**json.loads(plaintext.decode("utf-8"))))
        return entries

    def delete_entry(self, service: str) -> None:
        """Delete an entry by service name."""
        normalized_service = service.strip().lower()
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM entries WHERE service = ?",
                (normalized_service,),
            )
            if cursor.rowcount == 0:
                raise EntryNotFoundError(f"No entry found for '{normalized_service}'.")
