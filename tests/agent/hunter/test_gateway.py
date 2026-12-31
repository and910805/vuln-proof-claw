"""What the model can and cannot make the gateway send."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy import select

from tests.agent.hunter.support import World, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.claims import comparable
from vuln_proof_claw.agent.hunter.gateway import (
    GatewayRefusedError,
    HuntHaltedError,
    classify_request,
)
from vuln_proof_claw.agent.hunter.redaction import CARD_MASK, TAIWAN_ID_MASK, redact
from vuln_proof_claw.domain.autonomous import MissionBudget
from vuln_proof_claw.domain.enums import ActionState, RiskLevel
from vuln_proof_claw.persistence.models import ActionRecord, ApprovalRecord


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "gateway.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


@pytest.mark.parametrize(
    ("path", "query"),
    [
        ("/", ""),
        ("/assets/app.js", ""),
        ("/posts/12", ""),
        ("/.env", ""),
        ("/api/orders", "id=2&format=json"),
        ("/search", "q=red+shoes"),
        ("/api/items", "sort=price:asc&page=2"),
    ],
)
def test_ordinary_requests_are_probes(path: str, query: str) -> None:
    assert classify_request(f"https://a.example:443{path}", query) == "active_api_probe"


@pytest.mark.parametrize(
    ("path", "query"),
    [
        ("/search", "q=%27"),
        ("/search", "q=%2527"),
        ("/search", "q=1+union+select+(1)"),
        ("/search", "q=1+and+1=1"),
        ("/search", "q=%3Csvg%3E"),
        ("/search", "q=%7B%7B7*7%7D%7D"),
        ("/file", "name=..%2F..%2Fetc%2Fpasswd"),
        ("/file", "name=%2Fetc%2Fpasswd"),
        ("/go", "next=https%3A%2F%2Fevil.example"),
        ("/go", "next=//evil.example"),
        ("/fetch", "u=169.254.169.254"),
        ("/fetch", "u=file:etc"),
        ("/a/%252e%252e/b", ""),
        ("/api/setEmail", "to=a"),
        ("/account/logout", ""),
        ("/search", "q=" + "a" * 201),
    ],
)
def test_payload_shaped_requests_need_approval(path: str, query: str) -> None:
    assert classify_request(f"https://a.example:443{path}", query) == "exploit_attempt"


@pytest.mark.parametrize(
    ("path", "query"),
    [
        ("/api/deleteUser", "id=1"),
        ("/api/%2564eleteUser", ""),
        ("/run", "action=delete"),
        ("/search", "q=1%3BDROP+TABLE+users"),
        ("/search", "q=1+into+outfile+x"),
    ],
)
def test_destructive_requests_are_refused(path: str, query: str) -> None:
    with pytest.raises(GatewayRefusedError):
        classify_request(f"https://a.example:443{path}", query)


def _states(world: World) -> list[str]:
    return list(world.session.scalars(select(ActionRecord.state).order_by(ActionRecord.id)))


def test_exploit_request_without_a_preset_never_reaches_the_target(world: World) -> None:
    gateway = world.gateway()

    with pytest.raises(GatewayRefusedError, match="approval_required"):
        gateway.send("GET", f"{world.lab.base}/search?q=%27")

    assert world.lab.seen == []
    assert _states(world) == [ActionState.CANCELLED.value]
    assert gateway.refusals == {"approval_required": 1}


def test_preset_yields_one_consumed_approval_per_request(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())

    first = gateway.send("GET", f"{world.lab.base}/search?q=%27")
    gateway.send("GET", f"{world.lab.base}/search?q=%27%27")

    assert first.status_code == 500
    approvals = world.session.scalars(select(ApprovalRecord)).all()
    assert len(approvals) == 2
    assert {item.approver for item in approvals} == {"approver@example.com"}
    assert all(item.consumed_executions == item.permitted_executions == 1 for item in approvals)


def test_preset_does_not_reach_beyond_its_prefix(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(prefix="/admin"))

    with pytest.raises(GatewayRefusedError, match="preset_target_mismatch"):
        gateway.send("GET", f"{world.lab.base}/search?q=%27")

    assert world.lab.seen == []


def test_preset_cannot_raise_the_engagement_ceiling(tmp_path: Path) -> None:
    engine = next(build_engine(tmp_path / "l1.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        low = World(session, lab, maximum_risk=RiskLevel.L1)
        gateway = low.gateway(preset_id=low.preset())
        with pytest.raises(GatewayRefusedError, match="risk_exceeds_engagement_maximum"):
            gateway.send("GET", f"{lab.base}/search?q=%27")
        assert _states(low) == [ActionState.DENIED.value]
        assert lab.seen == []
    engine.dispose()


@pytest.mark.parametrize(
    ("method", "url", "code"),
    [
        ("GET", "http://127.0.0.2:{port}/", "not_allowed"),
        ("GET", "http://127.0.0.1:1/", "not_allowed"),
        ("PUT", "http://127.0.0.1:{port}/", "method_not_supported"),
        ("DELETE", "http://127.0.0.1:{port}/", "method_not_supported"),
        ("POST", "http://127.0.0.1:{port}/", "invalid_request"),
        ("GET", "not a url", "invalid_url"),
        ("GET", "http://user:pw@127.0.0.1:{port}/", "invalid_url"),
    ],
)
def test_out_of_bounds_requests_are_refused(
    world: World, method: str, url: str, code: str
) -> None:
    with pytest.raises(GatewayRefusedError) as raised:
        world.gateway().send(method, url.format(port=world.lab.port))

    assert code in raised.value.code
    assert world.lab.seen == []


def test_minute_rate_is_waited_out_and_hour_ceiling_halts(tmp_path: Path) -> None:
    engine = next(build_engine(tmp_path / "rate.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        slow = World(
            session,
            lab,
            budget=MissionBudget(requests_per_minute_per_domain=1, requests_per_hour=2),
        )
        # Keep both requests inside one clock hour whatever time the test runs at.
        now = slow.clock.now()
        slow.clock.offset -= now - now.replace(minute=10, second=0)
        gateway = slow.gateway()
        gateway.send("GET", lab.base)
        gateway.send("GET", lab.base)
        assert slow.clock.slept > 0
        slow.clock.sleep(60)
        with pytest.raises(HuntHaltedError, match="hourly_request_ceiling_reached"):
            gateway.send("GET", lab.base)
        assert len(lab.seen) == 2
        assert _states(slow)[-1] == ActionState.CANCELLED.value
    engine.dispose()


def test_failed_transport_is_reported_and_not_counted_as_sent(world: World) -> None:
    gateway = world.gateway()
    world.lab.seen.clear()

    class Broken:
        identity = "broken/v1"

        def send(self, *_: object) -> None:
            raise OSError("down")

    gateway._coordinator._transport = Broken()  # type: ignore[assignment]
    with pytest.raises(GatewayRefusedError, match="transport_failure"):
        gateway.send("GET", world.lab.base)

    assert gateway.sent == 0
    assert _states(world) == [ActionState.FAILED.value]


def test_redaction_uses_checksums() -> None:
    text = "id A123456789 not A123456780, card 4111 1111 1111 1111 order 4111111111111112"

    masked, count = redact(text)

    assert count == 2
    assert masked == (
        f"id {TAIWAN_ID_MASK} not A123456780, card {CARD_MASK} order 4111111111111112"
    )


def test_control_must_share_the_shape_of_the_payload(world: World) -> None:
    gateway = world.gateway()
    base = world.lab.base
    orders = gateway.send("GET", f"{base}/api/orders?id=1")

    assert comparable(orders, gateway.send("GET", f"{base}/api/orders?id=2"))
    assert comparable(orders, gateway.send("GET", f"{base}/api/items"))
    assert not comparable(orders, gateway.send("GET", f"{base}/web/items"))
    assert not comparable(orders, gateway.send("GET", f"{base}/api"))
