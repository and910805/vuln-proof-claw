"""Logging in with an account nobody supplied: what is allowed, and what proves it worked.

The lab's accounts below are test values that exist only inside the server the tests run.
"""

# ruff: noqa: S106 - the field names and lab passwords here are not credentials

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import STAFF, World, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.gateway import DEFAULT_LOGINS, GatewayRefusedError, TargetGateway

FOUND = ("found_login",)


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "found.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _gateway(world: World, **overrides: object) -> TargetGateway:
    settings: dict[str, object] = {
        "preset_id": world.preset(actions=FOUND),
        "identities": world.identities(),
    }
    return world.gateway(**{**settings, **overrides})  # type: ignore[arg-type]


def _log_in(gateway: TargetGateway, world: World, **fields: str) -> tuple[str, int]:
    given = {"username": "", "password": "", "evidence_id": "", **fields}
    name, responses = gateway.log_in_found(
        f"{world.lab.base}/staff/login",
        username_field="user",
        password_field="pass",
        content_type="application/x-www-form-urlencoded",
        **given,
    )
    return name, len(responses)


def test_without_an_approval_nothing_is_sent(world: World) -> None:
    gateway = _gateway(world, preset_id=None)
    with pytest.raises(GatewayRefusedError, match="approval_required"):
        _log_in(gateway, world)
    assert world.lab.posted == []


def test_an_address_that_is_not_a_login_is_refused(world: World) -> None:
    gateway = _gateway(world)
    with pytest.raises(GatewayRefusedError, match="not_a_login_address"):
        gateway.log_in_found(
            f"{world.lab.base}/api/find",
            username_field="user",
            password_field="pass",
            content_type="application/x-www-form-urlencoded",
        )
    assert world.lab.posted == []


def test_credentials_the_model_made_up_are_refused(world: World) -> None:
    gateway = _gateway(world)
    with pytest.raises(GatewayRefusedError, match="credentials_not_in_evidence"):
        _log_in(gateway, world, username="ops", password="guessed-by-the-model")
    assert world.lab.posted == []


def test_an_account_a_response_gave_away_may_be_used(world: World) -> None:
    gateway = _gateway(world)
    leak = gateway.send("GET", f"{world.lab.base}/leak")
    name, responses = _log_in(
        gateway,
        world,
        username="ops",
        password=STAFF["ops"],
        evidence_id=leak.evidence_id,
    )

    assert name == "found-1"
    # The failed login that the worked one is compared against comes first. It too was given
    # a cookie by this lab, so a cookie alone is never read as having logged in.
    assert responses == 2
    assert gateway.send("GET", f"{world.lab.base}/staff", identity=name).status_code == 200
    # The session it was given is hidden from the model in every response.
    sessions = list(world.lab.sessions)
    assert sessions
    shown = str([(item.headers, item.body) for item in gateway.captures.values()])
    assert not any(token in shown for token in sessions)


def test_the_usual_defaults_are_tried_by_code_and_the_one_that_works_is_kept(
    world: World,
) -> None:
    gateway = _gateway(world)
    name, _responses = _log_in(gateway, world)

    assert name == "found-1"
    sent = [text for path, text in world.lab.posted if path == "/staff/login"]
    # The names tried are the list in the code, not anything the model chose.
    assert len(sent) <= len(DEFAULT_LOGINS) + 1
    assert gateway.send("GET", f"{world.lab.base}/staff", identity=name).status_code == 200


def test_a_login_where_nothing_works_leaves_no_account_behind(world: World) -> None:
    identities = world.identities()
    gateway = _gateway(world, identities=identities)
    # The lab's own login answers 403 to every default, and opens no session.
    name, responses = gateway.log_in_found(
        f"{world.lab.base}/login",
        username_field="user",
        password_field="pass",
        content_type="application/json",
    )

    assert name == ""
    assert identities.found == {}
    assert len(responses) > 1


def test_the_number_of_logins_at_one_address_is_limited(world: World) -> None:
    identities = world.identities()
    gateway = _gateway(world, identities=identities)
    def again() -> None:
        gateway.log_in_found(
            f"{world.lab.base}/login",
            username_field="user",
            password_field="pass",
            content_type="application/json",
        )

    # Each round tries the whole list of defaults, so the address's own ceiling comes first.
    for _ in range(3):
        again()
    with pytest.raises(GatewayRefusedError, match="found_login_limit_reached"):
        again()
    assert identities.found_attempts


def test_a_found_account_is_not_renewed_like_a_supplied_one(world: World) -> None:
    gateway = _gateway(world)
    name, _responses = _log_in(gateway, world)
    with pytest.raises(GatewayRefusedError, match="found_account_not_renewed"):
        gateway.log_in(name)
