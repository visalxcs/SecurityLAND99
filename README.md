# VaultKeep CLI

A **zero-knowledge encrypted password vault CLI** built with Python using **Argon2id** key derivation and **AES-256-GCM** authenticated encryption.

## Security Architecture

- **Key Derivation**: Uses **Argon2id** (`argon2-cffi`, 64 MiB memory cost, 3 iterations, 4 lanes) with a unique 128-bit random salt per vault to derive a 256-bit encryption key. The master password is never stored on disk.
- **Authenticated Encryption**: Uses **AES-256-GCM** (`cryptography`) with a fresh 96-bit random nonce per encryption and **Associated Authenticated Data (AAD)** bound to the service name to prevent ciphertext tampering or entry swapping.
- **CSPRNG Password Generation**: Generates passwords using Python's `secrets` module (never `random`).
- **Security Auditor**: Built-in `audit` command checks stored credentials for guessability and password reuse across services.
- **Password Strength Estimates**: Uses pattern-aware guessability scoring for common passwords, repetitions, and sequences. Scores are estimates, not guarantees.

## Tech Stack

- **Cryptography**: `cryptography` (AES-256-GCM), `argon2-cffi` (Argon2id)
- **CLI & UI**: `typer`, `rich`
- **Storage**: `sqlite3`
- **Testing & Linting**: `pytest`, `ruff`, GitHub Actions CI

## Quickstart

### 1. Set up environment

```bash
git clone <your-repo-url>
cd vaultkeep-cli
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Initialize your vault & manage credentials

The CLI prompts for the master password without putting it in shell history or process arguments.

```bash
# Initialize a new encrypted vault
vaultkeep init

# Add a credential with an auto-generated 20-char password
vaultkeep add github --username yourname --generate

# List stored services (passwords remain hidden)
vaultkeep list

# Retrieve a credential (masked by default; pass --show to reveal)
vaultkeep get github --show

# Run a security audit on all stored passwords
vaultkeep audit

# Generate a standalone 24-character password
vaultkeep generate --length 24
```

### 3. Run tests and linter

```bash
ruff check .
pytest -v
```

## License

MIT
