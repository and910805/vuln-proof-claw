"""Which request headers a model may add, and what they turn a request into."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import (
    ScriptedModel,
    World,
    finish,
    get,
    report,
    running_lab,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.gateway import GatewayRefusedError, classify_request
from vuln_proof_claw.agent.hunter.hunt import Verdict

URL = "https://a.example:443/page"


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "headers.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (("X-Requested-With", "XMLHttpRequest"), "active_api_probe"),
        (("Accept", "application/json"), "active_api_probe"),
        (("Accept", "application/json'"), "exploit_attempt"),
        (("X-Forwarded-Host", "canary.example"), "exploit_attempt"),
        (("Origin", "https://evil.example"), "exploit_attempt"),
        (("Authorization", "Bearer eyJhbGciOiJub25lIn0.e30."), "exploit_attempt"),
        (("X-Original-URL", "/admin"), "exploit_attempt"),
    ],
)
def test_unusual_headers_need_approval(header: tuple[str, str], expected: str) -> None:
    assert classify_request(URL, "", headers=(header,)) == expected


@pytest.mark.parametrize(
    ("method", "header", "code"),
    [
        ("GET", ("X-HTTP-Method-Override", "PUT"), "method_override_refused"),
        ("GET", ("Authorization", "Basic YWRtaW46YWRtaW4="), "credential_guess_refused"),
        ("GET", ("X-Original-URL", "/api/deleteUser"), "destructive_parameter_refused"),
        ("GET", ("X-Original-URL", "/api/%2564eleteUser"), "destructive_parameter_refused"),
        ("GET", ("X-Action", "drop"), "destructive_parameter_refused"),
        ("POST", ("X-Rewrite-URL", "/api/password"), "credential_change_refused"),
    ],
)
def test_headers_cannot_turn_a_request_into_a_refused_one(
    method: str, header: tuple[str, str], code: str
) -> None:
    content = "application/x-www-form-urlencoded" if method == "POST" else ""
    with pytest.raises(GatewayRefusedError, match=code):
        classify_request(URL, "", method=method, content_type=content, headers=(header,))


@pytest.mark.parametrize(
    "header",
    [
        ("Host", "other.example"),
        ("Content-Length", "0"),
        ("Transfer-Encoding", "chunked"),
        ("X-A", "one\r\nX-B: two"),
        ("X-A: b\r\nX-B", "two"),
        ("X-A", "caf\u00e9"),
    ],
)
def test_transport_headers_and_split_requests_never_leave(
    world: World, header: tuple[str, str]
) -> None:
    gateway = world.gateway(preset_id=world.preset())

    with pytest.raises(GatewayRefusedError, match="invalid_request"):
        gateway.send("GET", world.lab.base, headers=(header,))

    assert world.lab.seen == []


def test_an_account_is_never_combined_with_another_credential(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(preset_id=world.preset(), identities=identities)
    gateway.log_in("alice")

    with pytest.raises(GatewayRefusedError, match="identity_with_credential_header_refused"):
        gateway.send(
            "GET", f"{world.lab.base}/whoami", identity="alice", headers=(("Cookie", "sid=x"),)
        )


def test_header_without_an_approval_is_not_sent(world: World) -> None:
    with pytest.raises(GatewayRefusedError, match="approval_required"):
        world.gateway().send(
            "GET", f"{world.lab.base}/host", headers=(("X-Forwarded-Host", "canary.example"),)
        )

    assert world.lab.seen == []


def test_a_header_finding_is_repeated_by_the_verifier(world: World) -> None:
    url, header = f"{world.lab.base}/host", "X-Forwarded-Host: canary.example"
    hunter = ScriptedModel(
        get(url, "", header), get(url), report(0, 1, "//canary.example/a.css"), finish()
    )
    verifier = ScriptedModel(
        get(url, "", header), get(url), verdict("confirmed", 0, 1, "//canary.example/a.css")
    )

    result = world.hunt(hunter, verifier=verifier, preset_id=world.preset()).run()

    assert [claim.verdict for claim in result.claims] == [Verdict.CONFIRMED]
    assert "With header x-forwarded-host: canary.example" in verifier.transcript()
    assert [seen.get("x-forwarded-host") for seen in world.lab.headers_seen] == [
        "canary.example",
        None,
    ] * 2
    assert result.as_document()["claims"][0]["header_names"] == ["x-forwarded-host"]  # type: ignore[index]


def test_malformed_header_line_is_returned_to_the_model(world: World) -> None:
    hunter = ScriptedModel(get(world.lab.base, "", "no colon"), get(world.lab.base), finish())

    world.hunt(hunter).run()

    assert "each header must be written as 'Name: value'" in hunter.transcript()
