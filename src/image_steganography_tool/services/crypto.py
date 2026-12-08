"""Authenticated AES-GCM payload encryption, zlib compression, and framing."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"STG1"
_SALT_LEN = 16
_NONCE_LEN = 12
_KDF_ITERS = 100_000


class StegError(ValueError):
    """Raised on corrupt stego data, capacity overflow, or invalid decryption password."""


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=SHA256(),
        length=32,
        salt=salt,
        iterations=_KDF_ITERS,
    )
    return kdf.derive(password.encode("utf-8"))


def pack_payload(
    data: bytes,
    kind: Literal["text", "file"] = "text",
    filename: str | None = None,
    password: str | None = None,
    compress: bool = True,
) -> bytes:
    """Wrap raw text/file bytes into a compressed, optionally encrypted binary frame."""
    meta = json.dumps(
        {"kind": kind, "filename": filename, "size": len(data)},
        separators=(",", ":"),
    ).encode("utf-8")
    envelope = struct.pack("!I", len(meta)) + meta + data

    flags = 0
    if compress:
        compressed = zlib.compress(envelope, level=9)
        if len(compressed) < len(envelope):
            envelope = compressed
            flags |= 0x01

    if password:
        salt = os.urandom(_SALT_LEN)
        nonce = os.urandom(_NONCE_LEN)
        key = _derive_key(password, salt)
        ciphertext = AESGCM(key).encrypt(nonce, envelope, MAGIC)
        body = salt + nonce + ciphertext
        flags |= 0x02
    else:
        body = envelope

    crc = zlib.crc32(body) & 0xFFFFFFFF
    header = MAGIC + struct.pack("!BII", flags, len(body), crc)
    return header + body


def unpack_payload(
    frame: bytes,
    password: str | None = None,
) -> tuple[bytes, Literal["text", "file"], str | None, bool, bool]:
    """Verify CRC/magic, decrypt if encrypted, decompress, and unpack metadata."""
    header_size = len(MAGIC) + 9
    if len(frame) < header_size or frame[:4] != MAGIC:
        raise StegError("No valid steganography header found in image.")

    flags, body_len, expected_crc = struct.unpack("!BII", frame[4:header_size])
    body = frame[header_size : header_size + body_len]
    if len(body) != body_len:
        raise StegError("Truncated hidden payload frame.")
    if (zlib.crc32(body) & 0xFFFFFFFF) != expected_crc:
        raise StegError("Checksum mismatch: hidden payload is corrupted.")

    is_compressed = bool(flags & 0x01)
    is_encrypted = bool(flags & 0x02)

    if is_encrypted:
        if not password:
            raise StegError("Hidden payload is encrypted; password is required.")
        if len(body) < _SALT_LEN + _NONCE_LEN + 16:
            raise StegError("Malformed encrypted payload.")
        salt = body[:_SALT_LEN]
        nonce = body[_SALT_LEN : _SALT_LEN + _NONCE_LEN]
        ciphertext = body[_SALT_LEN + _NONCE_LEN :]
        key = _derive_key(password, salt)
        try:
            envelope = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
        except InvalidTag as exc:
            raise StegError("Incorrect password or tampered payload.") from exc
    else:
        envelope = body

    if is_compressed:
        try:
            envelope = zlib.decompress(envelope)
        except zlib.error as exc:
            raise StegError("Corrupt compressed stego payload.") from exc

    if len(envelope) < 4:
        raise StegError("Corrupt metadata header.")
    (meta_len,) = struct.unpack("!I", envelope[:4])
    meta_raw = envelope[4 : 4 + meta_len]
    payload_bytes = envelope[4 + meta_len :]
    meta = json.loads(meta_raw.decode("utf-8"))
    return (
        payload_bytes,
        meta.get("kind", "text"),
        meta.get("filename"),
        is_encrypted,
        is_compressed,
    )


def permutation_seed(password: str | None) -> int | None:
    """Derive deterministic PRNG seed from passphrase for scattered LSB embedding."""
    if not password:
        return None
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")
