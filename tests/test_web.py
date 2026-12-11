from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_web_home_and_health() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "VaultKeep Security Toolkit" in home.text

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_web_password_generate_and_analyze() -> None:
    gen = client.post("/api/password/generate", json={"length": 20, "use_symbols": True})
    assert gen.status_code == 200
    data = gen.json()
    assert len(data["password"]) == 20
    assert data["score"] >= 3

    weak = client.post("/api/password/analyze", json={"password": "password123"})
    assert weak.status_code == 200
    assert weak.json()["score"] <= 1


def test_web_crypto_encrypt_and_decrypt_roundtrip() -> None:
    enc = client.post(
        "/api/crypto/encrypt",
        json={
            "master_password": "StrongMasterPassword!",
            "plaintext": "api_secret_99",
            "associated_data": "github",
        },
    )
    assert enc.status_code == 200
    payload = enc.json()

    dec = client.post(
        "/api/crypto/decrypt",
        json={
            "master_password": "StrongMasterPassword!",
            "salt_b64": payload["salt_b64"],
            "nonce_b64": payload["nonce_b64"],
            "ciphertext_b64": payload["ciphertext_b64"],
            "associated_data": "github",
        },
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "api_secret_99"

    bad = client.post(
        "/api/crypto/decrypt",
        json={
            "master_password": "WrongPassword!",
            "salt_b64": payload["salt_b64"],
            "nonce_b64": payload["nonce_b64"],
            "ciphertext_b64": payload["ciphertext_b64"],
            "associated_data": "github",
        },
    )
    assert bad.status_code == 401
