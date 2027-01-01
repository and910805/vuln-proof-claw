"""Requests that may have changed what an account is allowed to do.

A hunt that proves a privilege escalation leaves its own test account with more rights than
it started with. From then on "an ordinary account can do this" is no longer shown by that
account doing it. The requests that could have caused this are collected here, so that both
the hunter and whoever tests its claims are told.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Final
from urllib.parse import urlsplit

_REFUSED_FROM: Final = 400
_SHOWN: Final = 20
_VALUE_CHARACTERS: Final = 40

#: Field names with case and separators removed.
_FIELDS: Final = frozenset(
    {
        *("role", "roles", "rolename", "roleid", "userrole", "accesslevel", "privilege"),
        *("admin", "isadmin", "superuser", "issuperuser", "staff", "isstaff", "isowner"),
        *("permission", "permissions", "scope", "scopes", "group", "groups", "groupid"),
        *("org", "orgid", "orgslug", "organization", "organizationid", "tenant", "tenantid"),
        *("workspace", "workspaceid", "team", "teamid"),
    }
)
_PATH_WORDS: Final = frozenset(
    {
        *("promote", "demote", "role", "roles", "permission", "permissions", "grant", "grants"),
        *("member", "members", "membership", "memberships", "org", "organization"),
        *("workspace", "tenant", "impersonate", "elevate"),
    }
)

RIGHTS_NOTE: Final = (
    "this may have changed what an account is allowed to do. Once you have what you need, put "
    "it back and use log_in_again. Until then, what this account can do says nothing about an "
    "ordinary one"
)


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def rights_change(
    *, method: str, target: str, identity: str, status: int, fields: Iterable[tuple[str, str]]
) -> str:
    """Describe a request that may have changed an account's rights, or return nothing."""
    if method not in {"POST", "PATCH"} or status >= _REFUSED_FROM:
        return ""
    path = urlsplit(target).path
    named = [(name, value) for name, value in fields if _plain(name) in _FIELDS]
    words = {word for part in path.lower().split("/") for word in re.split(r"[^a-z]+", part)}
    # Without a login, a role in a body belongs to the account that is being created.
    if not (named and identity) and not words & _PATH_WORDS:
        return ""
    values = ", ".join(f"{name}={value[:_VALUE_CHARACTERS]}" for name, value in named)
    return f"{method} {path} as {identity or 'no login'}{f' with {values}' if values else ''}"


def rights_text(changes: list[str]) -> list[str]:
    """Return what a verifier is told about the changes so far, oldest first."""
    if not changes:
        return []
    left_out = len(changes) - _SHOWN
    return [
        "Requests earlier in this run that may have changed what an account is allowed to do, "
        "oldest first:",
        *([f"- {left_out} older ones are not listed"] if left_out > 0 else []),
        *(f"- {item}" for item in changes[-_SHOWN:]),
    ]


__all__ = ["RIGHTS_NOTE", "rights_change", "rights_text"]
