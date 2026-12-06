import pytest
from cryptography.exceptions import InvalidTag

from vaultkeep.crypto import (
    analyze_password_strength,
    decrypt_data,
    derive_key,
    encrypt_data,
    generate_password,
    generate_salt,
)


def test_derive_key_is_deterministic_for_same_salt() -> None:
    salt = generate_salt()
    key1 = derive_key("CorrectHorseBatteryStaple!", salt)
    key2 = derive_key("CorrectHorseBatteryStaple!", salt)
    other_salt = generate_salt()
    key3 = derive_key("CorrectHorseBatteryStaple!", other_salt)

    assert len(key1) == 32
    assert key1 == key2
    assert key1 != key3


def test_encrypt_decrypt_roundtrip_and_tamper_detection() -> None:
    key = derive_key("MasterSecret123!", generate_salt())
    aad = b"vaultkeep:entry:github"
    nonce, ciphertext = encrypt_data(key, b"super-secret-token", aad)

    assert b"super-secret-token" not in ciphertext
    assert decrypt_data(key, nonce, ciphertext, aad) == b"super-secret-token"

    # Tampered ciphertext must fail authentication
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_data(key, nonce, bytes(tampered), aad)

    # Mismatched AAD must fail authentication
    with pytest.raises(InvalidTag):
        decrypt_data(key, nonce, ciphertext, b"vaultkeep:entry:gitlab")


def test_generate_password_complexity() -> None:
    pw = generate_password(length=24, use_symbols=True)
    assert len(pw) == 24
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)


def test_analyze_password_strength() -> None:
    weak = analyze_password_strength("Password123!")
    assert weak.score_label in {"Very Weak", "Weak"}
    assert weak.score < 2
    assert len(weak.feedback) > 0

    strong = analyze_password_strength("V3ry$trong&RandomPass2026!")
    assert strong.score >= 3


def test_password_strength_detects_repetition_and_sequences() -> None:
    assert analyze_password_strength("aaaaaaaaaaaaaaaa").score < 2
    assert analyze_password_strength("abc123abc123").score < 3


def test_password_strength_handles_long_values_with_bounded_scoring() -> None:
    result = analyze_password_strength("a" * 100)
    assert result.score < 2
    assert "Only the first 72 characters were scored" in result.feedback
