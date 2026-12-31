"""Acting as an account, and sending a body: what is allowed and what never leaks."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import select
from typer.testing import CliRunner

from tests.agent.hunter.support import (
    PASSWORDS,
    ScriptedModel,
    World,
    finish,
    get,
    report,
    running_lab,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.gateway import (
    GatewayRefusedError,
    HuntHaltedError,
    classify_request,
)
from vuln_proof_claw.agent.hunter.identities import SESSION_MASK
from vuln_proof_claw.cli.app import app as command_line
from vuln_proof_claw.domain.identifiers import EvidenceId
from vuln_proof_claw.evidence.http_capture_validation import load_authorized_http_capture
from vuln_proof_claw.execution.http_capture import CaptureTransportError, HttpCaptureLimits
from vuln_proof_claw.execution.pinned_http import PinnedHttpTransport
from vuln_proof_claw.persistence.models import AuditEventRecord, EvidencePayloadRecord

JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
POSTING = ("api_post_request",)


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "identities.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _stored(world: World) -> bytes:
    """Everything the evidence chain holds, with bodies decoded."""
    rows = world.session.scalars(select(EvidencePayloadRecord)).all()
    captures = [
        load_authorized_http_capture(
            world.session, world.engagement_id, EvidenceId(row.evidence_id)
        )
        for row in rows
    ]
    return b"".join(
        bytes(row.raw_content) + bytes(row.canonical_metadata) for row in rows
    ) + b"".join(item.response.body for item in captures)


def test_session_reaches_the_target_and_nothing_else(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(identities=identities)
    gateway.log_in("alice")

    capture = gateway.send("GET", f"{world.lab.base}/whoami", identity="alice")

    assert "user=alice" in capture.body
    assert f"cookie=sid={SESSION_MASK}" in capture.body
    assert "eyJhbGciOiJI.eyJzdWIiOiIx.[signature]" in capture.body
    assert dict(capture.headers)["set-cookie"] == f"sid={SESSION_MASK}; Path=/"
    stored = _stored(world)
    audit = str([row.payload for row in world.session.scalars(select(AuditEventRecord))])
    assert b"alice" in stored
    for secret in (*world.lab.sessions, *PASSWORDS.values()):
        assert secret.encode() not in stored
        assert secret not in audit
        assert secret not in capture.body


def test_a_replaced_session_cookie_is_followed(world: World) -> None:
    gateway = world.gateway(identities=world.identities())
    gateway.log_in("alice")
    original = next(iter(world.lab.sessions))
    gateway.send("GET", f"{world.lab.base}/whoami", identity="alice")
    del world.lab.sessions[original]

    assert "home of alice" in gateway.send(
        "GET", f"{world.lab.base}/home", identity="alice"
    ).body
    assert len(world.lab.posted) == 1


@pytest.mark.parametrize("path", ["/api/private/bob", "/home"])
def test_expired_session_is_renewed_instead_of_read_as_access_control(
    world: World, path: str
) -> None:
    identities = world.identities()
    gateway = world.gateway(identities=identities)
    gateway.log_in("alice")
    world.lab.sessions.clear()

    capture = gateway.send("GET", f"{world.lab.base}{path}", identity="alice")

    assert capture.status_code == 200
    assert "renewed" in capture.note
    assert identities.logins == {"alice": 2}


def test_real_denial_is_confirmed_once_and_not_renewed_again(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(identities=identities)
    gateway.log_in("alice")

    first = gateway.send("GET", f"{world.lab.base}/admin", identity="alice")
    gateway.send("GET", f"{world.lab.base}/admin", identity="alice")

    assert first.status_code == 401
    assert "fresh session" in first.note
    assert identities.logins == {"alice": 2}


def test_anonymous_refusal_does_not_log_anyone_in(world: World) -> None:
    gateway = world.gateway(identities=world.identities())

    assert gateway.send("GET", f"{world.lab.base}/home").status_code == 302
    assert world.lab.posted == []


def test_failed_login_is_not_repeated(world: World) -> None:
    gateway = world.gateway(identities=world.identities(alice="wrong-value"))

    for _ in range(2):
        with pytest.raises(GatewayRefusedError, match="identity_login_failed"):
            gateway.log_in("alice")
    with pytest.raises(GatewayRefusedError, match="identity_login_failed"):
        gateway.send("GET", world.lab.base, identity="alice")

    assert len(world.lab.posted) == 1
    assert world.lab.seen == []


def test_session_is_not_sent_to_another_origin(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(identities=identities)
    gateway.log_in("alice")
    identities.origin = ("http", "127.0.0.1", 1)

    with pytest.raises(GatewayRefusedError, match="identity_not_for_this_origin"):
        gateway.send("GET", world.lab.base, identity="alice")

    assert world.lab.seen == []


def test_unknown_identity_is_refused(world: World) -> None:
    for gateway in (world.gateway(), world.gateway(identities=world.identities())):
        with pytest.raises(GatewayRefusedError, match="unknown_identity"):
            gateway.send("GET", world.lab.base, identity="root")


def test_logins_count_against_the_request_budget(world: World) -> None:
    gateway = world.gateway(identities=world.identities())
    gateway.log_in("alice")

    events = world.session.scalars(
        select(AuditEventRecord).where(AuditEventRecord.event_type == "hunt.identity_login")
    ).all()

    assert len(events) == 1


# --- POST ---------------------------------------------------------------------------


def test_exploit_preset_does_not_cover_post(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())

    with pytest.raises(GatewayRefusedError, match="preset_action_type_mismatch"):
        gateway.send("POST", f"{world.lab.base}/api/find", content_type=JSON, body='{"q":"x"}')

    assert world.lab.posted == []


def test_post_with_its_own_approval_is_sent_and_recorded(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(preset_id=world.preset(actions=POSTING), identities=identities)
    gateway.log_in("bob")

    capture = gateway.send(
        "POST",
        f"{world.lab.base}/api/find",
        identity="bob",
        content_type=JSON,
        body='{"q":"red shoes"}',
    )

    assert capture.body == 'found for bob: {"q":"red shoes"}'
    stored = load_authorized_http_capture(
        world.session, world.engagement_id, capture.evidence_id
    )
    assert stored.request.body == '{"q":"red shoes"}'
    assert stored.request.identity == "bob"
    with pytest.raises(CaptureTransportError, match="transport_is_read_only"):
        PinnedHttpTransport(world.scope).send(stored.request, HttpCaptureLimits())


def test_post_after_an_expired_session_is_not_sent_twice(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=POSTING), identities=world.identities()
    )
    gateway.log_in("alice")
    world.lab.sessions.clear()

    capture = gateway.send(
        "POST", f"{world.lab.base}/api/note", identity="alice", content_type=FORM, body="t=1"
    )

    assert "says nothing about access control" in capture.note
    assert [path for path, _ in world.lab.posted] == ["/login", "/api/note", "/login"]


def test_model_cannot_post_to_the_login_page(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=POSTING), identities=world.identities()
    )

    for path in ("/login", "/Login/"):
        with pytest.raises(GatewayRefusedError, match="login_path_refused"):
            gateway.send("POST", f"{world.lab.base}{path}", content_type=FORM, body="user=a")

    assert world.lab.posted == []


@pytest.mark.parametrize(
    ("path", "content_type", "body", "code"),
    [
        ("/api/deleteUser", JSON, "{}", "destructive_path_refused"),
        ("/api/run", JSON, '{"a":[{"action":"delete"}]}', "destructive_parameter_refused"),
        ("/api/run", JSON, '{"action":"\\u0064elete"}', "destructive_parameter_refused"),
        ("/api/run", JSON, '{"a":"delete","a":"list"}', "destructive_parameter_refused"),
        ("/api/run", FORM, "action=%64elete", "destructive_parameter_refused"),
        ("/api/run", FORM, "_method=PUT", "method_override_refused"),
        ("/api/profile", JSON, '{"newPassword":"x"}', "credential_change_refused"),
        ("/api/password", JSON, "{}", "credential_change_refused"),
        ("/graphql", JSON, '{"query":"mutation { a }"}', "graphql_write_refused"),
        ("/api/run", JSON, "{not json", "body_not_readable"),
        ("/api/run", JSON, "[" * 100_000, "body_not_readable"),
    ],
)
def test_harmful_or_unreadable_bodies_are_refused(
    path: str, content_type: str, body: str, code: str
) -> None:
    with pytest.raises(GatewayRefusedError, match=code):
        classify_request(
            f"https://a.example:443{path}", "", method="POST", content_type=content_type, body=body
        )


@pytest.mark.parametrize(
    ("content_type", "body"),
    [(JSON, ""), (JSON, '{"query":"{ orders { id } }"}'), (JSON, "[1,[2]]"), (FORM, "q=a&page=2")],
)
def test_every_accepted_post_needs_the_post_approval(content_type: str, body: str) -> None:
    assert (
        classify_request(
            "https://a.example:443/api/x", "", method="POST", content_type=content_type, body=body
        )
        == "api_post_request"
    )


# --- the whole hunt -----------------------------------------------------------------


def test_cross_account_read_is_claimed_and_confirmed(world: World) -> None:
    base = world.lab.base
    private = f"{base}/api/private/alice"
    hunter = ScriptedModel(
        get(private, "bob"),
        get(private),
        report(0, 1, "private note of alice"),
        finish(),
    )
    verifier = ScriptedModel(
        get(private, "alice"),
        get(private),
        # Reading it as its owner proves nothing, so this verdict is sent back.
        verdict("confirmed", 0, 1, "private note of alice"),
        get(private, "bob"),
        verdict("confirmed", 2, 1, "private note of alice"),
    )

    result = world.hunt(hunter, verifier=verifier, identities=world.identities()).run()

    assert result.complete
    assert result.identities == {"alice": "ok", "bob": "ok"}
    document = result.as_document()
    assert document["claims"][0]["identity"] == "bob"  # type: ignore[index]
    assert document["claims"][0]["verdict"] == "confirmed"  # type: ignore[index]
    assert "claimed identity: bob" in verifier.transcript()
    assert "owns: /api/private/alice" in str(hunter.requests[0])
    for secret in (*PASSWORDS.values(), *world.lab.sessions):
        assert secret not in str(hunter.requests) + str(verifier.requests)


def test_hunt_does_not_start_when_an_account_cannot_log_in(world: World) -> None:
    model = ScriptedModel(finish())

    with pytest.raises(HuntHaltedError, match="'alice' could not log in"):
        world.hunt(model, identities=world.identities(alice="wrong-value")).run()

    assert model.requests == []


def test_losing_an_account_midway_is_not_a_clean_result(world: World) -> None:
    identities = world.identities()
    hunter = ScriptedModel(get(f"{world.lab.base}/home", "alice"), finish())
    hunt = world.hunt(hunter, identities=identities)
    identities.logins["alice"] = 19
    world.lab.sessions.clear()
    original = identities.log_in

    def log_in_then_expire(name: str, **options: object) -> None:
        original(name, **options)  # type: ignore[arg-type]
        world.lab.sessions.clear()

    identities.log_in = log_in_then_expire  # type: ignore[method-assign]
    result = hunt.run()

    assert not result.complete
    assert result.lost_identities == ("alice",)
    assert "could no longer log in" in result.conclusion


def test_command_refuses_an_identity_file_with_a_missing_password(
    world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = sys.modules["vuln_proof_claw.cli.app"]
    engine = world.session.get_bind()
    monkeypatch.setattr(module, "create_engine_from_settings", lambda _settings: engine)
    monkeypatch.delenv("HUNT_TEST_MISSING", raising=False)
    path = tmp_path / "identities.yaml"
    path.write_text(
        f"base_url: {world.lab.base}\n"
        "login: {path: /login, body: '{username}{password}'}\n"
        "identities:\n"
        "  - {name: a, credentials: {username: a, password: '${HUNT_TEST_MISSING}'}}\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        command_line,
        ["mission", "hunt", world.mission.id, "--entry", world.lab.base, "--identities", str(path)],
    )

    assert result.exit_code == 1
    assert "HUNT_TEST_MISSING" in result.output
    assert world.lab.posted == []
