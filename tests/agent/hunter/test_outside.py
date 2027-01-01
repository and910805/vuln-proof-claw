"""A request in scope must not send the target to a host that is not."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.agent.hunter.support import World, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.gateway import GatewayRefusedError
from vuln_proof_claw.agent.hunter.outside import names_outside_host
from vuln_proof_claw.policy.scope import EngagementScope

NOW = datetime.now(UTC)
SCOPE = EngagementScope.create(
    allowed_hostnames=("shop.company.com",),
    allowed_wildcards=("*.lab.company.com",),
    allowed_cidrs=("8.8.8.0/24",),
    denied_hostnames=("vip.lab.company.com",),
    denied_cidrs=("10.9.0.0/16",),
    valid_from=NOW,
    valid_until=NOW + timedelta(days=1),
)
JSON = "application/json"


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "outside.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


@pytest.mark.parametrize(
    "value",
    [
        "https://httpbin.org/get",
        "http://example.com",
        "//github.com/x",
        "\\\\github.com/x",
        "HTTPS:\\\\github.com",
        "http://shop.company.com@github.com/",
        "http://127.0.0.1.nip.io/",
        "http://1.1.1.1/",
        "http://16843009/",
        "http://[2606:4700:4700::1111]/",
        "gopher://github.com:70/_x",
        "<img src=//github.com/x.png>",
        "see https://a.example and https://github.com",
        "http://vip.lab.company.com/",
        "http://10.9.0.4/",
        "https://github.com.",
    ],
)
def test_a_real_host_outside_the_scope_is_found(value: str) -> None:
    assert names_outside_host([value], [], SCOPE)


@pytest.mark.parametrize(
    "value",
    [
        "https://check.example/a",
        "http://no-such-host.invalid",
        "http://mailpit:8025/api",
        "http://127.0.0.1:3000/",
        "http://2130706433/",
        "http://[::1]/",
        "http://169.254.169.254/latest",
        "http://192.168.0.4/",
        "https://shop.company.com/x",
        "http://dev.lab.company.com",
        "http://8.8.8.8/",
        "file:///etc/passwd",
        "../../etc/passwd",
        "1' OR 1=1-- //",
        "github.com",
        "new-7741@example.com",
    ],
)
def test_everything_else_is_left_to_the_other_rules(value: str) -> None:
    assert not names_outside_host([value], [], SCOPE)


def test_a_header_may_hold_a_bare_host() -> None:
    assert names_outside_host([], [("X-Forwarded-Host", "github.com")], SCOPE)
    assert names_outside_host([], [("Origin", "https://github.com")], SCOPE)
    assert not names_outside_host([], [("X-Forwarded-Host", "vpc.example:80")], SCOPE)
    assert not names_outside_host([], [("Accept-Language", "github.com")], SCOPE)


def test_such_a_request_never_leaves(world: World) -> None:
    base = world.lab.base
    gateway = world.gateway(
        preset_id=world.preset(actions=("exploit_attempt", "api_post_request"))
    )
    for query in ("next=https%3A%2F%2Fgithub.com", "next=https%253A%252F%252Fgithub.com"):
        with pytest.raises(GatewayRefusedError, match="outside_host_refused"):
            gateway.send("GET", f"{base}/goto?{query}")
    nested = '{"url": {"to": "https://github.com"}}'
    with pytest.raises(GatewayRefusedError, match="outside_host_refused"):
        gateway.send("POST", f"{base}/api/find", content_type=JSON, body=nested)
    with pytest.raises(GatewayRefusedError, match="outside_host_refused"):
        gateway.send_together("POST", f"{base}/api/find", bodies=["{}", nested], content_type=JSON)
    assert world.lab.seen == []
    assert world.lab.posted == []
    assert gateway.send("GET", f"{base}/goto?next=https://check.example").status_code == 302
