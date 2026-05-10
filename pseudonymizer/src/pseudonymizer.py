"""
Pseudonymization engine – GDPR Article 4(5) & Article 32.

Separation of concerns:
  - /data    → pseudonymized records (safe to share internally)
  - /mapping → encrypted mapping table (must stay on isolated QNAP volume)
  - /keys    → Docker secret / env-injected key (never written to disk here)
"""

import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # AES-256-GCM


MAPPING_PATH = Path(os.environ.get("MAPPING_PATH", "/mapping/table.enc"))


class PseudonymizationError(Exception):
    pass


def _load_key() -> bytes:
    """
    Key is read from Docker secret file or env var – never from the mapping volume.
    Docker secret path takes precedence.
    """
    secret_path = Path("/run/secrets/pseudo_key")
    if secret_path.exists():
        raw = secret_path.read_text().strip()
    else:
        raw = os.environ.get("PSEUDO_KEY", "")
    if not raw:
        raise PseudonymizationError("Encryption key not found – set Docker secret or PSEUDO_KEY env var")
    key = bytes.fromhex(raw)
    if len(key) != 32:
        raise PseudonymizationError("PSEUDO_KEY must be 64 hex chars (256 bits)")
    return key


def _encrypt(data: dict, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)  # 96-bit nonce for GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, json.dumps(data).encode(), None)
    return nonce + ciphertext  # nonce prepended


def _decrypt(blob: bytes, key: bytes) -> dict:
    nonce, ciphertext = blob[:12], blob[12:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext)


def _read_table(key: bytes) -> dict[str, str]:
    if not MAPPING_PATH.exists():
        return {}
    blob = MAPPING_PATH.read_bytes()
    return _decrypt(blob, key)


def _write_table(table: dict[str, str], key: bytes) -> None:
    MAPPING_PATH.parent.mkdir(parents=True, exist_ok=True)
    MAPPING_PATH.write_bytes(_encrypt(table, key))


def pseudonymize(real_id: str) -> str:
    """Replace real_id with a stable random pseudonym. Idempotent."""
    key = _load_key()
    table = _read_table(key)

    # reverse lookup: real_id → existing pseudonym
    reverse = {v: k for k, v in table.items()}
    if real_id in reverse:
        return reverse[real_id]

    pseudonym = secrets.token_hex(16)  # 128 bits – collision probability negligible
    table[pseudonym] = real_id
    _write_table(table, key)
    return pseudonym


def resolve(pseudonym: str) -> str | None:
    """Resolve pseudonym back to real ID (only within authorized service)."""
    key = _load_key()
    table = _read_table(key)
    return table.get(pseudonym)


def generate_key() -> str:
    """One-time helper – run once, store result as Docker secret."""
    return secrets.token_bytes(32).hex()
