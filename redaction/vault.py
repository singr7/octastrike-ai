# Copyright (c) 2026 radpretation.ai. All rights reserved.

"""Reversible tokenization, held in memory only.

This is the one place original values are kept. Nothing here may reach a result
dict, cache entry, log line or MCP response. The only ways out are detokenize(),
called locally by the operator, and an explicit, encrypted export().
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading

ENV_HMAC_SECRET = "HEXSTRIKE_REDACTION_HMAC_SECRET"
_SHORT_ID_LENGTH = 8
_KDF_ITERATIONS = 600_000


class TokenVault:
    """Maps tokens to originals. Never serialized to cache, logs or MCP."""

    def __init__(self) -> None:
        configured = os.environ.get(ENV_HMAC_SECRET)
        self._secret = configured.encode("utf-8") if configured else secrets.token_bytes(32)
        self._originals: dict[str, str] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"<TokenVault: {len(self._originals)} tokens>"

    def __reduce_ex__(self, protocol):
        raise TypeError("TokenVault must not be serialized; use export()")

    def tokenize(self, value: str, rule_name: str) -> str:
        """Return a token for value, the same one each time within a session."""
        label = re.sub(r"[^A-Z0-9_\-]", "_", rule_name.upper())
        digest = hmac.new(
            self._secret, value.encode("utf-8", "surrogatepass"), hashlib.sha256
        ).hexdigest()
        with self._lock:
            # A short id can collide; lengthen it rather than merge two values.
            for length in range(_SHORT_ID_LENGTH, len(digest) + 1, 4):
                token = f"[REDACTED:{label}:{digest[:length]}]"
                if self._originals.setdefault(token, value) == value:
                    return token
        raise RuntimeError("token collision")

    def detokenize(self, token: str) -> str | None:
        """Return the original for token, or None. For local operator use only."""
        with self._lock:
            return self._originals.get(token)

    def export(self, path: str, passphrase: str) -> None:
        """Write the mapping to a new file, encrypted with passphrase.

        Opt-in: nothing calls this automatically. Refuses to overwrite a file.
        """
        from cryptography.fernet import Fernet

        salt = secrets.token_bytes(16)
        key = _derive_key(passphrase, salt, _KDF_ITERATIONS)
        with self._lock:
            plaintext = json.dumps(self._originals).encode("ascii")
        payload = {
            "version": 1,
            "kdf": "pbkdf2-hmac-sha256",
            "iterations": _KDF_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
            "data": Fernet(key).encrypt(plaintext).decode("ascii"),
        }
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            json.dump(payload, handle)

    def clear(self) -> None:
        """Forget every mapping."""
        with self._lock:
            self._originals.clear()


def read_export(path: str, passphrase: str) -> dict[str, str]:
    """Decrypt a file written by TokenVault.export(). For local operator use only.

    Raises ValueError if the passphrase is wrong or the file was altered.
    """
    from cryptography.fernet import Fernet, InvalidToken

    with open(path, encoding="ascii") as handle:
        payload = json.load(handle)
    key = _derive_key(passphrase, base64.b64decode(payload["salt"]), payload["iterations"])
    try:
        return json.loads(Fernet(key).decrypt(payload["data"].encode("ascii")))
    except InvalidToken:
        raise ValueError("wrong passphrase or damaged export") from None


def _derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    if not passphrase:
        raise ValueError("a passphrase is required")
    raw = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations)
    return base64.urlsafe_b64encode(raw)
