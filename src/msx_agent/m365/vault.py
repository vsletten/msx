"""AES-256-GCM for stored Microsoft token caches and in-flight sign-in state.

Every blob is bound to a context string (whose cache, which tenant), so a
ciphertext copied to another person's record fails to open instead of
silently acting as them.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = b"\x01"
_NONCE = 12


class VaultError(ValueError):
    """A sealed blob is malformed, was sealed under another key, or another context."""


def seal(key: bytes, plaintext: bytes, *, context: str) -> bytes:
    nonce = os.urandom(_NONCE)
    return _VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, context.encode())


def unseal(key: bytes, blob: bytes, *, context: str) -> bytes:
    if len(blob) <= 1 + _NONCE or blob[:1] != _VERSION:
        raise VaultError("not a sealed blob")
    nonce, ciphertext = blob[1 : 1 + _NONCE], blob[1 + _NONCE :]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, context.encode())
    except InvalidTag:
        raise VaultError("sealed blob does not open under this key and context") from None
