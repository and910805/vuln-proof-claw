"""The questions code asks by itself, against the lab's own weaknesses."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.agent.hunter.support import EXAMPLE_KEY, World, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.checks import (
    FOREIGN_ORIGIN,
    FixedChecks,
    Observation,
    observed,
    secrets_in,
)
from vuln_proof_claw.agent.hunter.gateway import TargetGateway


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "checks.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _checks(world: World, gateway: TargetGateway, **options: object) -> FixedChecks:
    return FixedChecks(
        gateway, world.lab.base, clock=lambda: datetime.now(UTC), **options  # type: ignore[arg-type]
    )


def _texts(seen: list[Observation], check: str) -> list[str]:
    return [item.text for item in seen if item.check == check]


def test_a_settings_file_is_found_and_the_rest_of_the_site_is_not_reported(
    world: World,
) -> None:
    gateway = world.gateway()

    seen = _checks(world, gateway).before()

    assert [item for item in seen if "/env exists" in item.text]
    # Every other address answers with the ordinary page, which is not a file left behind.
    assert len(seen) == 1
    assert all(item.evidence_ids for item in seen)


def test_an_address_that_cannot_exist_is_the_control(world: World) -> None:
    gateway = world.gateway()

    seen = _checks(world, gateway).before()

    control = seen[0].evidence_ids[1]
    assert "vpc-no-such-page" in gateway.captures[control].target


def test_a_foreign_origin_is_offered_the_answer(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send("GET", f"{world.lab.base}/api/orders?id=1")

    seen = _checks(world, gateway).after()

    assert _texts(seen, "foreign origin") == [
        f"{world.lab.base}/api/orders lets any origin read it with credentials; "
        f"quote 'access-control-allow-origin: {FOREIGN_ORIGIN}'"
    ]


def test_a_redirect_to_any_site_is_found_without_the_model_looking(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())

    seen = _checks(world, gateway).after()

    assert [item for item in _texts(seen, "redirect") if item.startswith("/goto redirects")]


def test_a_published_source_map_is_found_from_a_script_in_a_page(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send("GET", f"{world.lab.base}/js")

    seen = _checks(world, gateway).after()

    assert _texts(seen, "source map") == [f"{world.lab.base}/app.js.map is published"]


def test_a_key_in_a_public_page_is_reported_once(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send("GET", f"{world.lab.base}/app.js")
    gateway.send("GET", f"{world.lab.base}/app.js")

    seen = _checks(world, gateway).after()

    assert _texts(seen, "secret in a public page") == [
        f"{world.lab.base}/app.js shows anyone a value shaped like a key, starting 'AKIAIO'"
    ]


def test_a_forged_administrator_token_is_tried_where_a_login_is_demanded(
    world: World,
) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send("GET", f"{world.lab.base}/admin")

    seen = _checks(world, gateway).after()

    said = _texts(seen, "forged token")
    assert len(said) == 1
    assert "accepts a forged administrator token with no signature" in said[0]
    assert "sent as Bearer" in said[0]


def test_a_token_is_not_called_accepted_where_the_refusal_stands(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send("GET", f"{world.lab.base}/api/private/alice")

    seen = _checks(world, gateway).after()

    assert _texts(seen, "forged token") == []


def test_a_check_that_could_not_run_is_said_so_rather_than_passing_quietly(
    world: World,
) -> None:
    # Without an approval, a request carrying a header is refused before it is sent.
    gateway = world.gateway()
    gateway.send("GET", f"{world.lab.base}/api/orders?id=1")

    checks = _checks(world, gateway)
    seen = checks.after()

    assert _texts(seen, "foreign origin") == []
    assert checks.not_run["foreign origin"] == "approval_required"
    said = "\n".join(observed(seen, checks.not_run))
    assert "Not completed: foreign origin (approval_required)" in said


@pytest.mark.parametrize(
    ("cookie", "values", "expected"),
    [
        ("sid", ["481", "482"], "cookie 'sid' is a plain number"),
        ("sid", ["abcd1234"], "cookie 'sid' is only 8 characters long"),
        ("sid", ["a" * 20, "b" * 24], "cookie 'sid' changes length between logins (20 to 24)"),
    ],
)
def test_a_session_value_that_looks_made_up_is_described_never_shown(
    world: World, cookie: str, values: list[str], expected: str
) -> None:
    identities = world.identities()
    identities.issued[cookie] = values
    gateway = world.gateway(preset_id=world.preset(), identities=identities)

    seen = _checks(world, gateway, identities=identities).after()

    said = _texts(seen, "session value")
    assert said
    assert said[0].startswith(expected)
    assert not any(value in "\n".join(said) for value in values)


def test_a_session_value_that_gives_nothing_away_is_left_alone(world: World) -> None:
    identities = world.identities()
    identities.issued["sid"] = ["f3a1b2c4d5e6f7a8b9c0d1e2f3a4b5c6"] * 2
    gateway = world.gateway(preset_id=world.preset(), identities=identities)

    seen = _checks(world, gateway, identities=identities).after()

    assert _texts(seen, "session value") == []


@pytest.mark.parametrize(
    ("body", "found"),
    [
        (f'{{"key": "{EXAMPLE_KEY}"}}', EXAMPLE_KEY),
        ('const apiKey = "s3cr3t-value-01";', "s3cr3t-value-01"),
        ('{"password": "lab-value-99"}', "lab-value-99"),
        ("postgres://app:lab-password@db/shop", "postgres://app:lab-password@"),
        ("'YWRtaW46YWRtaW4='", "admin:admin"),
    ],
)
def test_what_a_page_gives_away_is_recognised(body: str, found: str) -> None:
    assert found in {value for _name, value in secrets_in(body)}


@pytest.mark.parametrize(
    "body",
    [
        '<input name="password" placeholder="password">',
        'const token = "{token}";',
        'password: "$MY_PASSWORD"',
        '{"secret": "null"}',
        "'aGVsbG8gd29ybGQgdGhlcmU='",
    ],
)
def test_ordinary_text_is_not_called_a_secret(body: str) -> None:
    assert list(secrets_in(body)) == []
