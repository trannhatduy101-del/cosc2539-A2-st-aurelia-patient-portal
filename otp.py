"""Time-based one-time passwords (TOTP, RFC 6238) for the doctor login (Layer 3).

Written with the standard library only, so the whole second factor fits on one
screen: HMAC-SHA1 over a 30-second counter, truncated to six digits (RFC 4226).
Any authenticator app (Google Authenticator, Microsoft Authenticator, ...) gives
the same codes for the same secret.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

STEP = 30      # seconds per code
DIGITS = 6
WINDOW = 1     # also accept the previous and next code (clock drift between phone and server)


def totp(secret_b32: str, at: float | None = None) -> str:
    key = base64.b32decode(secret_b32, casefold=True)
    counter = int((time.time() if at is None else at) // STEP)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS
    return f"{code:0{DIGITS}d}"


def verify(secret_b32: str, code: str, at: float | None = None) -> bool:
    code = (code or "").strip()
    if len(code) != DIGITS or not code.isdigit():
        return False
    now = time.time() if at is None else at
    # compare_digest: the comparison takes the same time whether the first digit is right or not.
    return any(hmac.compare_digest(totp(secret_b32, now + i * STEP), code) for i in range(-WINDOW, WINDOW + 1))


def otpauth_uri(username: str, secret_b32: str) -> str:
    """The text an authenticator app reads from a QR code, so the demo secret can be added by hand."""
    return f"otpauth://totp/St%20Aurelia:{username}?secret={secret_b32}&issuer=St%20Aurelia&digits={DIGITS}"
