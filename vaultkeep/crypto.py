import math
import os
import secrets
import string
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256-bit AES key


@dataclass(frozen=True)
class PasswordStrength:
    """Result of evaluating a password's entropy and character diversity."""

    score_label: str
    entropy_bits: float
    length: int
    feedback: list[str]


def generate_salt() -> bytes:
    """Generate a cryptographically random 128-bit salt."""
    return os.urandom(SALT_SIZE)


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 256-bit symmetric key from a master password using Argon2id."""
    if not master_password:
        raise ValueError("Master password cannot be empty.")
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def encrypt_data(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM and return (nonce, ciphertext_with_tag)."""
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


def decrypt_data(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """Decrypt AES-256-GCM ciphertext; raises InvalidTag if tampered or wrong key."""
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data)


def generate_password(length: int = 20, use_symbols: bool = True) -> str:
    """Generate a cryptographically secure random password using secrets."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    pools = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
    ]
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}:;,.?")

    required = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    remaining = [secrets.choice(all_chars) for _ in range(length - len(required))]

    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def analyze_password_strength(password: str) -> PasswordStrength:
    """Estimate password entropy in bits and provide security feedback."""
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    entropy = len(password) * math.log2(pool_size) if pool_size > 0 and password else 0.0
    entropy = round(entropy, 1)

    feedback: list[str] = []
    if len(password) < 12:
        feedback.append("Use at least 12 characters")
    if not has_upper:
        feedback.append("Add uppercase letters")
    if not has_lower:
        feedback.append("Add lowercase letters")
    if not has_digit:
        feedback.append("Add numbers")
    if not has_symbol:
        feedback.append("Add special symbols")

    if entropy < 40:
        label = "Weak"
    elif entropy < 60:
        label = "Moderate"
    elif entropy < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    return PasswordStrength(
        score_label=label,
        entropy_bits=entropy,
        length=len(password),
        feedback=feedback,
    )
