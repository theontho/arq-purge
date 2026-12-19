#!/usr/bin/env python3
"""Minimal authenticated client for the local ArqAgent HTTP API (the one arqc uses).

Reverse-engineered from arqc:
  headers  X-Arq-ClientUUID, X-Arq-Date-Seconds (int epoch), X-Arq-Shared-Secret
           (constant compiled into arqc), X-Arq-HMAC = b64 HMAC-SHA256(key2, date + body)
  clientkey  /Library/Application Support/ArqAgent/clientkey = b64(64 bytes): key1 || key2
  bodies   AES-256-CBC(key1, random IV) with the IV prepended, both directions.
Secrets are read from disk at runtime and never printed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PORT = 49050
_CLIENT_KEY = base64.b64decode(
    Path("/Library/Application Support/ArqAgent/clientkey").read_text().strip()
)
_ENC_KEY, _MAC_KEY = _CLIENT_KEY[:32], _CLIENT_KEY[32:]
_SHARED = (Path.home() / ".config/arq-purge-test/arq-shared-secret").read_text()


def _encrypt(data: bytes) -> bytes:
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES256(_ENC_KEY), modes.CBC(iv)).encryptor()
    return iv + enc.update(padder.update(data) + padder.finalize()) + enc.finalize()


def _decrypt(data: bytes) -> bytes:
    dec = Cipher(algorithms.AES256(_ENC_KEY), modes.CBC(data[:16])).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(dec.update(data[16:]) + dec.finalize()) + unpadder.finalize()


def call(path: str, payload: object | None = None, method: str | None = None) -> object:
    body = _encrypt(json.dumps(payload).encode()) if payload is not None else b""
    date = str(int(time.time()))
    mac = base64.b64encode(hmac.new(_MAC_KEY, date.encode() + body, hashlib.sha256).digest())
    request = urllib.request.Request(
        f"http://127.0.0.1:{PORT}{path}",
        data=body or None,
        method=method or ("POST" if payload is not None else "GET"),
        headers={
            "X-Arq-ClientUUID": str(uuid.uuid4()).upper(),
            "X-Arq-Date-Seconds": date,
            "X-Arq-Shared-Secret": _SHARED,
            "X-Arq-HMAC": mac.decode(),
            "Content-Type": "application/octet-stream",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            raise RuntimeError(json.loads(raw)) from None
        except json.JSONDecodeError:
            raise RuntimeError(json.loads(_decrypt(raw))) from None
    text = _decrypt(raw) if raw else b""
    return json.loads(text) if text.strip() else None


if __name__ == "__main__":
    print(json.dumps(call(sys.argv[1]), indent=1)[:4000])
