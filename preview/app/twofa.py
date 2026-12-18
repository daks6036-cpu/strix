# SPDX-License-Identifier: Apache-2.0
"""Two-factor authentication for Smartoai.code - TOTP with RFC 6238.

No third-party library is needed. A user scans the ``otpauth://`` URI in any
authenticator app, then types the 6 digit code to turn 2FA on. Backup codes
are shown once and stored only as SHA-256 hashes.

The code is checked on the server for login and for important actions
(account deletion, keys, swarm start and fix, connector changes, tokens).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

STEP = 30
DIGITS = 6
ISSUER = "Smartoai.code"
BACKUP_COUNT = 8


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode(secret: str) -> bytes:
    clean = str(secret or "").strip().replace(" ", "").upper()
    clean += "=" * (-len(clean) % 8)
    return base64.b32decode(clean, casefold=True)


def code_at(secret: str, step: int | None = None) -> str:
    moment = int(time.time()) if step is None else int(step)
    counter = moment // STEP
    digest = hmac.new(_decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** DIGITS):0{DIGITS}d}"


def match_step(secret: str, code: str, window: int = 1) -> int | None:
    """Return the matched time step, or None. Checks one step on each side."""
    given = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(given) != DIGITS:
        return None
    now = int(time.time()) // STEP
    for step in (now, now - 1, now + 1, now + window):
        if hmac.compare_digest(code_at(secret, step * STEP), given):
            return step
    return None


def otpauth_url(secret: str, account: str) -> str:
    label = urllib.parse.quote(f"{ISSUER}:{account or 'account'}", safe=":")
    query = urllib.parse.urlencode({
        "secret": secret, "issuer": ISSUER, "algorithm": "SHA1",
        "digits": DIGITS, "period": STEP,
    })
    return f"otpauth://totp/{label}?{query}"


def _hash_code(code: str) -> str:
    return hashlib.sha256(str(code).strip().upper().encode("utf-8")).hexdigest()


def new_backup_codes() -> tuple[list[str], list[str]]:
    """Plain codes to show once, and the hashes to store."""
    plain = [secrets.token_hex(4).upper() for _ in range(BACKUP_COUNT)]
    return plain, [_hash_code(code) for code in plain]


def use_backup_code(stored_hashes: list[str], code: str) -> tuple[bool, list[str]]:
    """Check one backup code. A used code is removed from the list."""
    wanted = _hash_code(code)
    remaining = list(stored_hashes or [])
    for hashed in list(remaining):
        if hmac.compare_digest(str(hashed), wanted):
            remaining.remove(hashed)
            return True, remaining
    return False, remaining
