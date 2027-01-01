"""Requests that may have changed what an account is allowed to do."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import (
    ScriptedModel,
    World,
    call,
    finish,
    get,
    report,
    running_lab,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.rights import rights_change, rights_text

JSON = "application/json"
PATCHES = ("api_patch_request",)


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "rights.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _change(**given: object) -> str:
    request: dict[str, object] = {
        "method": "PATCH",
        "target": "http://lab.test/api/users/me",
        "identity": "alice",
        "status": 200,
        "fields": [("role", "admin")],
    }
    return rights_change(**{**request, **given})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name", ["role", "isAdmin", "is_admin", "orgId", "org-slug", "Permissions"]
)
def test_a_field_that_grants_rights_is_noticed_however_it_is_written(name: str) -> None:
    assert name in _change(fields=[("displayName", "x"), (name, "1")])


@pytest.mark.parametrize(
    "path", ["/api/users/7/promote", "/api/org/members/7/role", "/api/session/org"]
)
def test_an_address_that_is_about_rights_is_noticed_without_any_field(path: str) -> None:
    found = _change(method="POST", target=f"http://lab.test{path}", fields=[])
    assert found == f"POST {path} as alice"


@pytest.mark.parametrize(
    "given",
    [
        {"status": 403},
        {"method": "GET"},
        {"fields": [("displayName", "admin")]},
        # Signing up with a role creates another account. Ours keeps the rights it had.
        {"identity": ""},
        {"target": "http://lab.test/api/organic", "fields": []},
    ],
)
def test_what_changes_no_rights_is_left_alone(given: dict[str, object]) -> None:
    assert _change(**given) == ""


def test_a_long_history_keeps_its_latest_part() -> None:
    text = rights_text([f"change {number}" for number in range(25)])
    assert text[1] == "- 5 older ones are not listed"
    assert text[2] == "- change 5"
    assert text[-1] == "- change 24"
    assert rights_text([]) == []


def test_the_hunter_is_told_at_once(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(preset_id=world.preset(actions=PATCHES), identities=identities)
    gateway.log_in("alice")

    plain = gateway.send(
        "PATCH",
        f"{world.lab.base}/api/profile",
        identity="alice",
        content_type=JSON,
        body='{"name": "x"}',
    )
    raised = gateway.send(
        "PATCH",
        f"{world.lab.base}/api/profile",
        identity="alice",
        content_type=JSON,
        body='{"role": "admin"}',
    )

    assert plain.note == ""
    assert "says nothing about an ordinary one" in raised.note
    assert gateway.captures[raised.evidence_id].note == raised.note
    assert identities.rights_changes == ["PATCH /api/profile as alice with role=admin"]


def test_whoever_tests_a_later_claim_is_told_too(world: World) -> None:
    base = world.lab.base
    change = call(
        "http_request",
        method="PATCH",
        url=f"{base}/api/profile",
        identity="alice",
        body_type="json",
        body='{"role": "admin"}',
        headers=[],
    )
    model = ScriptedModel(
        get(f"{base}/home", "alice"),
        report(0, None, "home of alice", severity="low"),
        change,
        finish(),
        get(f"{base}/home", "alice"),
        verdict("insufficient", None, None),
    )

    world.hunt(
        model, preset_id=world.preset(actions=PATCHES), identities=world.identities()
    ).run()

    assert "- PATCH /api/profile as alice with role=admin" in model.transcript()
