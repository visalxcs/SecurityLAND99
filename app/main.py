import base64

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from vaultkeep.crypto import (
    analyze_password_strength,
    decrypt_data,
    derive_key,
    encrypt_data,
    generate_password,
    generate_salt,
)

app = FastAPI(
    title="VaultKeep Security API",
    version="0.1.0",
    description="Zero-knowledge cryptography & password security toolkit (Argon2id + AES-256-GCM).",
)


class GenerateRequest(BaseModel):
    length: int = Field(default=20, ge=8, le=128)
    use_symbols: bool = True


class AnalyzeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class EncryptRequest(BaseModel):
    master_password: str = Field(min_length=1, max_length=256)
    plaintext: str = Field(min_length=1, max_length=4096)
    associated_data: str = Field(default="vaultkeep:web-demo", max_length=256)


class DecryptRequest(BaseModel):
    master_password: str = Field(min_length=1, max_length=256)
    salt_b64: str
    nonce_b64: str
    ciphertext_b64: str
    associated_data: str = Field(default="vaultkeep:web-demo", max_length=256)


HOME_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VaultKeep — Zero-Knowledge Security Toolkit</title>
  <style>
    :root { color-scheme: dark; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b1020; color: #e6edf3; margin: 0; padding: 2rem 1rem;
    }
    .container { max-width: 780px; margin: 0 auto; }
    h1 { margin: 0 0 0.4rem; font-size: 1.9rem; color: #58a6ff; }
    p.sub { color: #8b949e; margin-top: 0; }
    .card {
      background: #141b2d; border: 1px solid #26314a; border-radius: 12px;
      padding: 1.25rem; margin-top: 1.25rem;
    }
    label { display: block; font-size: 0.9rem; margin: 0.6rem 0 0.25rem; color: #c9d1d9; }
    input, button {
      font-size: 0.95rem; border-radius: 8px; border: 1px solid #303d5c; padding: 0.55rem 0.75rem;
    }
    input { background: #0d1322; color: #e6edf3; width: 100%; box-sizing: border-box; }
    button {
      background: #238636; color: #fff; border: none; cursor: pointer; font-weight: 600;
      margin-top: 0.75rem;
    }
    button:hover { background: #2ea043; }
    pre {
      background: #0d1322; border: 1px solid #26314a; border-radius: 8px;
      padding: 0.75rem; overflow-x: auto; font-size: 0.85rem; margin-top: 0.75rem;
    }
    a { color: #58a6ff; text-decoration: none; }
  </style>
</head>
<body>
  <div class="container">
    <h1>VaultKeep Security Toolkit</h1>
    <p class="sub">Argon2id Key Derivation &bull; AES-256-GCM Authenticated Encryption &bull;
      <a href="/docs">Swagger API Docs &rarr;</a>
    </p>

    <div class="card">
      <h3>1. Password Generator</h3>
      <label for="len">Length (8–128)</label>
      <input id="len" type="number" value="20" min="8" max="128" />
      <button onclick="genPw()">Generate Secure Password</button>
      <pre id="gen-out">Click generate to create a CSPRNG password...</pre>
    </div>

    <div class="card">
      <h3>2. Password Strength Analyzer</h3>
      <label for="pw">Password to analyze</label>
      <input id="pw" type="text" placeholder="Enter a password..." />
      <button onclick="analyzePw()">Analyze Strength</button>
      <pre id="analyze-out">Results will appear here...</pre>
    </div>
  </div>

  <script>
    async function genPw() {
      const length = parseInt(document.getElementById('len').value || '20', 10);
      const res = await fetch('/api/password/generate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({length, use_symbols: true})
      });
      document.getElementById('gen-out').textContent = JSON.stringify(await res.json(), null, 2);
    }
    async function analyzePw() {
      const password = document.getElementById('pw').value;
      const res = await fetch('/api/password/analyze', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password})
      });
      const out = JSON.stringify(await res.json(), null, 2);
      document.getElementById('analyze-out').textContent = out;
    }
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home() -> str:
    """Serve the interactive VaultKeep security dashboard."""
    return HOME_HTML


@app.get("/health", tags=["Health"])
def health() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok", "service": "VaultKeep Security API"}


@app.post("/api/password/generate", tags=["Password"])
def api_generate_password(payload: GenerateRequest) -> dict[str, object]:
    """Generate a cryptographically random password and evaluate its strength."""
    password = generate_password(length=payload.length, use_symbols=payload.use_symbols)
    strength = analyze_password_strength(password)
    return {
        "password": password,
        "score_label": strength.score_label,
        "score": strength.score,
        "length": strength.length,
    }


@app.post("/api/password/analyze", tags=["Password"])
def api_analyze_password(payload: AnalyzeRequest) -> dict[str, object]:
    """Analyze a password's guessability and return improvement suggestions."""
    strength = analyze_password_strength(payload.password)
    return {
        "score_label": strength.score_label,
        "score": strength.score,
        "length": strength.length,
        "feedback": strength.feedback,
    }


@app.post("/api/crypto/encrypt", tags=["Cryptography"])
def api_encrypt(payload: EncryptRequest) -> dict[str, str]:
    """Encrypt plaintext using Argon2id key derivation and AES-256-GCM."""
    salt = generate_salt()
    key = derive_key(payload.master_password, salt)
    nonce, ciphertext = encrypt_data(
        key,
        payload.plaintext.encode("utf-8"),
        payload.associated_data.encode("utf-8"),
    )
    return {
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "associated_data": payload.associated_data,
    }


@app.post("/api/crypto/decrypt", tags=["Cryptography"])
def api_decrypt(payload: DecryptRequest) -> dict[str, str]:
    """Decrypt AES-256-GCM ciphertext using the master password and salt."""
    try:
        salt = base64.b64decode(payload.salt_b64)
        nonce = base64.b64decode(payload.nonce_b64)
        ciphertext = base64.b64decode(payload.ciphertext_b64)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid base64 encoding",
        ) from exc

    key = derive_key(payload.master_password, salt)
    try:
        plaintext = decrypt_data(key, nonce, ciphertext, payload.associated_data.encode("utf-8"))
    except InvalidTag as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Decryption failed: wrong master password, tampered ciphertext, or AAD mismatch",
        ) from exc

    return {"plaintext": plaintext.decode("utf-8")}
