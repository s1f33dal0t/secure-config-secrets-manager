from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass
class Envelope:
    version: int
    algorithm: str
    key_id: str
    nonce: str
    ciphertext: str
    tag: str
    created_at: str
    metadata: dict[str, Any]

    def to_json(self) -> str:
        payload = {
            "version": self.version,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }
        return json.dumps(payload, indent=2, sort_keys=True)

    @staticmethod
    def from_json(raw: str) -> "Envelope":
        data = json.loads(raw)
        return Envelope(
            version=int(data["version"]),
            algorithm=str(data["algorithm"]),
            key_id=str(data["key_id"]),
            nonce=str(data["nonce"]),
            ciphertext=str(data["ciphertext"]),
            tag=str(data["tag"]),
            created_at=str(data["created_at"]),
            metadata=dict(data.get("metadata", {})),
        )


def normalize_key_material(raw: bytes) -> bytes:
    if len(raw) == 32:
        return raw
    return sha256(raw).digest()


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))


def encrypt_bytes(plaintext: bytes, key_id: str, key: bytes, metadata: dict[str, Any] | None = None) -> Envelope:
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct_with_tag = aes.encrypt(nonce, plaintext, None)
    ciphertext, tag = ct_with_tag[:-16], ct_with_tag[-16:]
    return Envelope(
        version=1,
        algorithm="AES-256-GCM",
        key_id=key_id,
        nonce=_b64e(nonce),
        ciphertext=_b64e(ciphertext),
        tag=_b64e(tag),
        created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        metadata=metadata or {},
    )


def decrypt_envelope(envelope: Envelope, key: bytes) -> bytes:
    if envelope.version != 1:
        raise ValueError(f"Unsupported version: {envelope.version}")
    if envelope.algorithm != "AES-256-GCM":
        raise ValueError(f"Unsupported algorithm: {envelope.algorithm}")

    aes = AESGCM(key)
    nonce = _b64d(envelope.nonce)
    ciphertext = _b64d(envelope.ciphertext)
    tag = _b64d(envelope.tag)
    return aes.decrypt(nonce, ciphertext + tag, None)
