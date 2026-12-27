"""Cifrado de claves API de proveedores IA (AES-256-GCM).

La clave de cifrado se deriva de `APP_SECRET_KEY` (SHA-256 con prefijo propio);
nunca se guarda en claro ni se devuelve al navegador. Si `APP_SECRET_KEY` no
está configurada no se pueden cifrar/descifrar claves. Rotar `APP_SECRET_KEY`
invalida las claves guardadas (habrá que reintroducirlas en Admin → IA / APIs).
"""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_AAD = b"siem-lxc:llm-api-key"
_NONCE_SIZE = 12


class KeyCryptoError(RuntimeError):
    """No se puede cifrar/descifrar (falta APP_SECRET_KEY o el token no es válido)."""


def _derive_key(secret: str | None = None) -> bytes:
    raw = (secret if secret is not None else os.environ.get("APP_SECRET_KEY") or "").strip()
    if not raw or raw == "change_me":
        raise KeyCryptoError("APP_SECRET_KEY no configurado: no se pueden cifrar/descifrar claves API")
    return hashlib.sha256(b"siem-lxc:llm-api-keys:" + raw.encode("utf-8")).digest()


def encrypt_secret(plain: str, *, secret: str | None = None) -> str:
    """Cifra una clave API. Cadena vacía -> cadena vacía."""
    text = plain or ""
    if not text:
        return ""
    key = _derive_key(secret)
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, text.encode("utf-8"), _AAD)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(token: str, *, secret: str | None = None) -> str:
    """Descifra una clave API guardada. Lanza KeyCryptoError si no se puede."""
    if not token:
        return ""
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) < _NONCE_SIZE + 16:
            raise ValueError("token demasiado corto")
        key = _derive_key(secret)
        plain = AESGCM(key).decrypt(raw[:_NONCE_SIZE], raw[_NONCE_SIZE:], _AAD)
        return plain.decode("utf-8")
    except KeyCryptoError:
        raise
    except Exception as exc:  # noqa: BLE001 - token corrupto o clave maestra distinta
        raise KeyCryptoError("No se pudo descifrar la clave API (¿cambió APP_SECRET_KEY?)") from exc
