"""Authenticated Arq 7 keysets and objects."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .errors import ArqCryptoError, ArqFormatError, ArqInvalidPasswordError
from .model import BlobIdType

_KEYSET_HEADER = b"ARQ_ENCRYPTED_MASTER_KEYS"
_ARQO_HEADER = b"ARQO"
ARQO_PREAMBLE_LEN = 116


def _derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    keys = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=64)
    return keys[:32], keys[32:]


def _encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES256(key), modes.CBC(iv)).encryptor()
    return cipher.update(padder.update(data) + padder.finalize()) + cipher.finalize()


def _decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    try:
        cipher = Cipher(algorithms.AES256(key), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(cipher.update(data) + cipher.finalize()) + unpadder.finalize()
    except ValueError as exc:
        raise ArqCryptoError("Invalid AES-CBC payload") from exc


@dataclass(frozen=True, slots=True)
class Arq7KeySet:
    version: int = 3
    encryption_key: bytes = field(repr=False, kw_only=True)
    hmac_key: bytes = field(repr=False, kw_only=True)
    blob_id_salt: bytes = field(default=b"", repr=False)

    def _require_keys(self) -> None:
        if len(self.encryption_key) != 32 or len(self.hmac_key) != 32:
            raise ArqCryptoError("Authenticated operations require two 32-byte keys")

    @classmethod
    def from_encrypted_bytes(cls, data: bytes, password: str) -> Arq7KeySet:
        from .format import BinaryReader

        start = len(_KEYSET_HEADER)
        if (
            not data.startswith(_KEYSET_HEADER)
            or len(data) < start + 72
            or (len(data) - start - 56) % 16
        ):
            raise ArqCryptoError("Invalid encrypted keyset framing")
        aes_key, mac_key = _derive(password, data[start : start + 8])
        tag = data[start + 8 : start + 40]
        payload = data[start + 40 :]
        if not hmac.compare_digest(tag, hmac.digest(mac_key, payload, "sha256")):
            raise ArqInvalidPasswordError("Incorrect password or damaged keyset")
        reader = BinaryReader(_decrypt(aes_key, payload[:16], payload[16:]))
        try:
            version = reader.u32()
            enc = reader.data()
            mac = reader.data()
            salt = reader.data() if reader.remaining else b""
            reader.require_eof()
        except ArqFormatError as exc:
            raise ArqCryptoError("Malformed keyset plaintext") from exc
        if len(enc) != 32 or len(mac) not in (0, 32):
            raise ArqCryptoError("Invalid master key lengths")
        return cls(version=version, encryption_key=enc, hmac_key=mac, blob_id_salt=salt)

    def to_encrypted_bytes(self, password: str) -> bytes:
        from .format import BinaryWriter

        self._require_keys()
        writer = BinaryWriter()
        writer.u32(self.version)
        writer.data(self.encryption_key)
        writer.data(self.hmac_key)
        writer.data(self.blob_id_salt)
        salt = secrets.token_bytes(8)
        iv = secrets.token_bytes(16)
        aes_key, mac_key = _derive(password, salt)
        payload = iv + _encrypt(aes_key, iv, writer.finish())
        return _KEYSET_HEADER + salt + hmac.digest(mac_key, payload, "sha256") + payload


def is_arqo_encrypted(data: bytes) -> bool:
    return data.startswith(_ARQO_HEADER)


def verify_arqo_hmac(data: bytes, keyset: Arq7KeySet) -> None:
    """Raise on invalid framing or authentication, without decrypting any bytes."""
    keyset._require_keys()
    size = len(data) - ARQO_PREAMBLE_LEN
    if not is_arqo_encrypted(data) or size < 16 or size % 16:
        raise ArqCryptoError("Invalid ARQO framing")
    expected = hmac.digest(keyset.hmac_key, memoryview(data)[36:], "sha256")
    if not hmac.compare_digest(expected, data[4:36]):
        raise ArqCryptoError("ARQO HMAC mismatch")


def decrypt_arqo(data: bytes, keyset: Arq7KeySet) -> bytes:
    verify_arqo_hmac(data, keyset)
    metadata = _decrypt(keyset.encryption_key, data[36:52], data[52:ARQO_PREAMBLE_LEN])
    if len(metadata) != 48:
        raise ArqCryptoError("Invalid ARQO metadata length")
    return _decrypt(metadata[16:], metadata[:16], data[ARQO_PREAMBLE_LEN:])


def encrypt_arqo(plaintext: bytes, keyset: Arq7KeySet) -> bytes:
    keyset._require_keys()
    master_iv = secrets.token_bytes(16)
    data_iv = secrets.token_bytes(16)
    session_key = secrets.token_bytes(32)
    metadata = _encrypt(keyset.encryption_key, master_iv, data_iv + session_key)
    payload = master_iv + metadata + _encrypt(session_key, data_iv, plaintext)
    return _ARQO_HEADER + hmac.digest(keyset.hmac_key, payload, "sha256") + payload


def compute_blob_identifier(plaintext: bytes, blob_id_type: BlobIdType, blob_id_salt: bytes) -> str:
    if blob_id_type == 2:
        return hashlib.sha256(blob_id_salt + plaintext).hexdigest()
    if blob_id_type == 1:
        # Arq type 1 requires SHA-1 for legacy storage identifiers, never authentication.
        return hashlib.sha1(blob_id_salt + plaintext).hexdigest()  # noqa: S324
    raise ArqFormatError("Unsupported blob identifier type")
