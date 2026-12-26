#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Encrypt and decrypt files for the public build repository.

Usage: sealed.py seal|open INPUT OUTPUT        (the key: 64 hex digits in the environment variable FRT_SEAL_KEY)

AES-256-CTR by openssl, then HMAC-SHA256 over everything before it. The tag is checked before anything is decrypted.
Keys go to openssl through its environment, not its arguments. Needs only Python and openssl, which Macs have.
"""
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

MAGIC = b"FRTSEAL1"


def crypt(way, key, nonce, data):
    password = hmac.new(key, b"cipher" + nonce, hashlib.sha256).hexdigest()
    return subprocess.run(["openssl", "enc", way, "-aes-256-ctr", "-pbkdf2", "-iter", "10000", "-md", "sha256", "-nosalt",
                           "-pass", "env:FRT_PASS"], input=data, stdout=subprocess.PIPE, check=True,
                          env={"PATH": os.environ["PATH"], "FRT_PASS": password}).stdout


def tag(key, nonce, body):
    return hmac.new(hmac.new(key, b"tag", hashlib.sha256).digest(), MAGIC + nonce + body, hashlib.sha256).digest()


def main():
    way, source, target = sys.argv[1:]
    text = os.environ.get("FRT_SEAL_KEY", "").strip()
    if not re.fullmatch("[0-9a-f]{64}", text):
        sys.exit("FRT_SEAL_KEY is missing or not 64 hex digits")
    key, data = bytes.fromhex(text), Path(source).read_bytes()
    if way == "seal":
        nonce = secrets.token_bytes(32)  # A new password, and so a new key and counter, for every file.
        body = crypt("-e", key, nonce, data)
        result = MAGIC + nonce + body + tag(key, nonce, body)
    elif way == "open":
        nonce, body = data[8:40], data[40:-32]
        if data[:8] != MAGIC or len(data) < 72 or not hmac.compare_digest(data[-32:], tag(key, nonce, body)):
            sys.exit("Wrong key or a changed file: nothing was decrypted")
        result = crypt("-d", key, nonce, body)
    else:
        sys.exit(__doc__)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(result)


main()
