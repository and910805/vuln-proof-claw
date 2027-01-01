"""Read and forge JSON web tokens, to test whether a target checks them.

Only what the claims say is ever shown. The token of a real session stays inside the
identity layer; a forged one carries no signature of the target's making, so it is worth
nothing unless the target fails to check it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final

_TOKEN: Final = re.compile(r"(eyJ[\w-]{5,})\.(eyJ[\w-]{5,})\.([\w-]*)")
_PRIVILEGE: Final = re.compile(r"role|group|scope|permission|type|level", re.IGNORECASE)
_PRIVILEGE_FLAG: Final = re.compile(r"(?:is_?)?(?:admin|staff|super_?user)", re.IGNORECASE)
_LIFETIME: Final = timedelta(hours=1)
_HMAC: Final = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
#: Keys found in tutorials and sample projects.
COMMON_KEYS: Final = (
    "secret",
    "password",
    "changeme",
    "change-me",
    "jwt",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret",
    "secretkey",
    "secret-key",
    "secret_key",
    "supersecret",
    "super-secret",
    "supersecretkey",
    "super-secret-key",
    "your-256-bit-secret",
    "your-secret-key",
    "mysecret",
    "my-secret-key",
    "dev",
    "dev-secret",
    "development",
    "test",
    "key",
    "admin",
    "123456",
)


@dataclass(frozen=True, slots=True)
class SignedToken:
    """One token a session holds, and where the target expects it."""

    #: The cookie's name, or an empty string for a bearer token.
    cookie: str
    header: Mapping[str, Any]
    claims: Mapping[str, Any]
    raw: str = field(repr=False)


def _encode(value: object) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _decode(part: str) -> dict[str, Any] | None:
    try:
        value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, binascii.Error):
        return None
    return value if isinstance(value, dict) else None


def read_token(text: str, *, cookie: str = "") -> SignedToken | None:
    """Return the token this whole text is, or nothing."""
    match = _TOKEN.fullmatch(text)
    if match is None:
        return None
    header, claims = _decode(match[1]), _decode(match[2])
    if header is None or claims is None:
        return None
    return SignedToken(cookie, header, claims, text)


def elevated(claims: Mapping[str, Any], *, at: datetime) -> dict[str, Any]:
    """Return the same claims for an administrator, valid for an hour from now."""
    changed: dict[str, Any] = {}
    for name, value in claims.items():
        if _PRIVILEGE_FLAG.fullmatch(name):
            changed[name] = True if isinstance(value, bool) else type(value)(1)
        elif _PRIVILEGE.search(name) and isinstance(value, str):
            changed[name] = value.upper() and ("ADMIN" if value.isupper() else "admin")
        elif _PRIVILEGE.search(name) and isinstance(value, list):
            changed[name] = ["admin"]
        else:
            changed[name] = value
    if not any(_PRIVILEGE.search(name) or _PRIVILEGE_FLAG.fullmatch(name) for name in claims):
        changed["role"] = "admin"
    changed["iat"] = int(at.timestamp())
    changed["exp"] = int((at + _LIFETIME).timestamp())
    return changed


def unsigned(claims: Mapping[str, Any]) -> str:
    """Return a token that says it needs no signature."""
    return f"{_encode({'alg': 'none', 'typ': 'JWT'})}.{_encode(dict(claims))}."


def signed(claims: Mapping[str, Any], key: str, *, algorithm: str = "HS256") -> str:
    """Return a token signed with a key of our choosing."""
    text = f"{_encode({'alg': algorithm, 'typ': 'JWT'})}.{_encode(dict(claims))}"
    return f"{text}.{_encode(hmac.new(key.encode(), text.encode(), _HMAC[algorithm]).digest())}"


def signing_key(token: SignedToken, candidates: Iterable[str]) -> str | None:
    """Return the candidate that signed this token. Nothing is sent to find out."""
    digest = _HMAC.get(str(token.header.get("alg")))
    if digest is None:
        return None
    text, _, signature = token.raw.rpartition(".")
    for key in candidates:
        made = _encode(hmac.new(key.encode(), text.encode(), digest).digest())
        if hmac.compare_digest(made, signature):
            return key
    return None


__all__ = [
    "COMMON_KEYS",
    "SignedToken",
    "elevated",
    "read_token",
    "signed",
    "signing_key",
    "unsigned",
]
