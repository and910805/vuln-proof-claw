"""Reading and forging tokens. Nothing here touches a target."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest

from vuln_proof_claw.agent.hunter import tokens

NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)


def claims_of(token: str) -> dict[str, object]:
    part = token.split(".")[1]
    value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    assert isinstance(value, dict)
    return value


def header_of(token: str) -> dict[str, object]:
    part = token.split(".", maxsplit=1)[0]
    value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    assert isinstance(value, dict)
    return value


def test_a_token_is_read_without_its_signature_being_trusted() -> None:
    raw = tokens.signed({"sub": "1", "role": "user"}, "k")

    token = tokens.read_token(raw, cookie="session")

    assert token is not None
    assert token.cookie == "session"
    assert token.claims == {"sub": "1", "role": "user"}
    assert token.header["alg"] == "HS256"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not-a-token",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
        "prefix eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.aaaaaaaaaaaaaaaa",
        "eyJhbGciOiJIUzI1NiJ9.eyJub3QtYW4tb2JqZWN0.aaaaaaaaaaaaaaaa",
    ],
)
def test_what_is_not_one_whole_token_is_not_read(text: str) -> None:
    assert tokens.read_token(text) is None


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ({"role": "user"}, {"role": "admin"}),
        ({"ROLE": "USER"}, {"ROLE": "ADMIN"}),
        ({"is_admin": False}, {"is_admin": True}),
        ({"isAdmin": 0}, {"isAdmin": 1}),
        ({"scopes": ["read"]}, {"scopes": ["admin"]}),
        ({"sub": "7"}, {"sub": "7", "role": "admin"}),
    ],
)
def test_privilege_is_raised_in_whatever_form_the_target_writes_it(
    given: dict[str, object], expected: dict[str, object]
) -> None:
    made = tokens.elevated(given, at=NOW)

    assert {name: made[name] for name in expected} == expected


def test_a_forged_token_is_valid_from_now_whatever_the_old_one_said() -> None:
    old = int((NOW - timedelta(days=30)).timestamp())

    made = tokens.elevated({"sub": "1", "iat": old, "exp": old + 60}, at=NOW)

    assert made["iat"] == int(NOW.timestamp())
    assert made["exp"] > int(NOW.timestamp())


def test_an_unsigned_token_says_so_and_carries_no_signature() -> None:
    made = tokens.unsigned({"sub": "1"})

    assert header_of(made)["alg"] == "none"
    assert made.endswith(".")
    assert claims_of(made) == {"sub": "1"}


def test_the_key_of_a_token_is_found_among_candidates_without_sending_anything() -> None:
    raw = tokens.signed({"sub": "1"}, "supersecret")
    token = tokens.read_token(raw)
    assert token is not None

    assert tokens.signing_key(token, tokens.COMMON_KEYS) == "supersecret"
    assert tokens.signing_key(token, ["nothing-like-it"]) is None


def test_no_key_is_claimed_for_a_token_we_cannot_recompute() -> None:
    raw = tokens.signed({"sub": "1"}, "secret")
    head = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode()
    token = tokens.read_token(f"{head}.{raw.split('.')[1]}.{raw.split('.')[2]}")
    assert token is not None

    assert tokens.signing_key(token, tokens.COMMON_KEYS) is None
