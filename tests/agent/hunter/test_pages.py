"""Opening pages: what the gateway asks of the browser, and what it makes of the answer.

The first half replaces Chromium with a stand-in. The second half uses the real one and is
skipped where Playwright or its browser is missing.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from sqlalchemy import select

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
from vuln_proof_claw.agent.budget import BudgetGate
from vuln_proof_claw.agent.hunter.gateway import GatewayRefusedError
from vuln_proof_claw.agent.hunter.hunt import Verdict
from vuln_proof_claw.agent.hunter.pages import PageBrowser
from vuln_proof_claw.automation.browser import (
    BrowserRunRequest,
    BrowserRunResult,
    BrowserVisitError,
    IsolatedBrowserRunner,
    ObservedRequest,
)
from vuln_proof_claw.domain.autonomous import MissionBudget
from vuln_proof_claw.domain.enums import ActionState
from vuln_proof_claw.persistence.models import ActionRecord

MARKUP = quote("<img src=x onerror=alert('mark-1')>")


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "pages.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


class StandIn(IsolatedBrowserRunner):
    """Answers visits without a browser and keeps what it was asked."""

    def __init__(self, sends: int = 1, **result: Any) -> None:
        self.visits: list[BrowserRunRequest] = []
        self.sends = sends
        self.result = result

    async def run(self, request: BrowserRunRequest) -> BrowserRunResult:
        self.visits.append(request)
        sent = tuple(
            ObservedRequest("GET", request.target, "document", False, datetime.now(UTC))
            for _ in range(self.sends)
        )
        if self.result.get("fails"):
            raise BrowserVisitError("boom", sent)
        fields: dict[str, Any] = {
            "final_url": request.target,
            "title": "t",
            "status_code": 200,
            "screenshot": b"",
            "blocked_requests": (),
            "observed_requests": sent,
        }
        return BrowserRunResult(**{**fields, **self.result})


def _open(url: str, identity: str = "") -> Any:
    return call("open_page", url=url, identity=identity)


def _used(world: World) -> int:
    before = world.mission.budget.requests_per_hour
    return before - BudgetGate(world.session, world.mission).sustained_requests(
        at=world.clock.now()
    )


def test_page_needs_the_browser_and_the_same_approval_as_a_request(world: World) -> None:
    with pytest.raises(GatewayRefusedError, match="browser_not_enabled"):
        world.gateway().open_page(world.lab.base)
    runner = StandIn()
    gateway = world.gateway(browser=PageBrowser(runner=runner))

    for address in (f"/xss?q={MARKUP}", f"/app#/find?q={MARKUP}"):
        with pytest.raises(GatewayRefusedError, match="approval_required"):
            gateway.open_page(f"{world.lab.base}{address}")
    with pytest.raises(GatewayRefusedError, match="destructive"):
        gateway.open_page(f"{world.lab.base}/app#/find?action=delete")
    assert runner.visits == []

    gateway.open_page(f"{world.lab.base}/app#/find?q=red")
    assert runner.visits[0].target == f"{world.lab.base}/app#/find?q=red"
    assert runner.visits[0].scope is not None


def test_every_request_of_a_visit_is_charged_even_when_it_fails(world: World) -> None:
    world.gateway(browser=PageBrowser(runner=StandIn(sends=5))).open_page(world.lab.base)
    assert _used(world) == 5

    failing = world.gateway(browser=PageBrowser(runner=StandIn(sends=3, fails=True)))
    with pytest.raises(GatewayRefusedError, match="browser_visit_failed"):
        failing.open_page(world.lab.base)
    assert _used(world) == 8
    states = world.session.scalars(select(ActionRecord.state)).all()
    assert sorted(states) == [ActionState.FAILED.value, ActionState.SUCCEEDED.value]


def test_visit_may_not_use_more_than_the_hour_has_left(tmp_path: Path) -> None:
    engine = next(build_engine(tmp_path / "hour.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        world = World(
            session,
            lab,
            budget=MissionBudget(requests_per_minute_per_domain=30, requests_per_hour=4),
        )
        runner = StandIn()
        gateway = world.gateway(browser=PageBrowser(runner=runner))
        gateway.open_page(lab.base)
        gateway.open_page(lab.base)
    engine.dispose()
    assert [visit.maximum_requests for visit in runner.visits] == [4, 3]
    assert runner.visits[0].interval_seconds == 2.0


def test_page_may_read_but_not_write(world: World) -> None:
    runner = StandIn()
    base = world.lab.base
    world.gateway(browser=PageBrowser(runner=runner)).open_page(base)
    preset = world.preset(prefix="/api")
    world.gateway(browser=PageBrowser(runner=runner), preset_id=preset).open_page(base)
    plain, approved = (visit.admits for visit in runner.visits)
    assert plain is not None
    assert approved is not None

    assert plain("GET", f"{base}/api/orders?id=2")
    for method, path in (
        ("POST", "/api/find"),
        ("GET", "/account/logout"),
        ("GET", "/api/deleteAll"),
        ("GET", f"/api/find?q={MARKUP}"),
    ):
        assert not plain(method, base + path)
    assert approved("GET", f"{base}/api/find?q={MARKUP}")
    assert not approved("GET", f"{base}/other?q={MARKUP}")
    assert not approved("GET", f"{base}/api/logout?q={MARKUP}")


def test_session_secrets_are_masked_in_the_report(world: World) -> None:
    identities = world.identities()
    runner = StandIn()
    gateway = world.gateway(identities=identities, browser=PageBrowser(runner=runner))
    gateway.log_in("alice")
    secret = next(iter(world.lab.sessions))
    runner.result = {"html": f"<p>{secret}</p>", "cookies": (("sid", "rotated-value-1"),)}

    capture = gateway.open_page(world.lab.base, identity="alice")

    assert [(name, value.get_secret_value()) for name, value in runner.visits[0].cookies] == [
        ("sid", secret)
    ]
    assert secret not in repr(runner.visits[0])
    assert secret not in capture.body
    assert "[session secret]" in capture.body
    assert identities.sessions.cookie_header("alice") == (("cookie", "sid=rotated-value-1"),)


def test_ending_on_the_login_page_renews_the_session_once(world: World) -> None:
    runner = StandIn(final_url=f"{world.lab.base}/login")
    identities = world.identities()
    gateway = world.gateway(identities=identities, browser=PageBrowser(runner=runner))
    gateway.log_in("alice")

    for _ in range(2):
        capture = gateway.open_page(f"{world.lab.base}/home", identity="alice")

    assert identities.logins["alice"] == 2
    assert len(runner.visits) == 3
    assert capture.note == ""


def test_verifier_must_use_the_browser_when_the_claim_did(world: World) -> None:
    runner = StandIn(dialogs=("mark-1",))
    url = f"{world.lab.base}/xss?q={MARKUP}"
    line = "script opened a dialog: 'mark-1'"
    hunter = ScriptedModel(_open(url), report(0, None, line, severity="medium"), finish())
    verifier = ScriptedModel(
        get(url), verdict("refuted", 0, None), _open(url), verdict("confirmed", 1, None, line)
    )

    result = world.hunt(
        hunter,
        verifier=verifier,
        browser=PageBrowser(runner=runner),
        preset_id=world.preset(),
    ).run()

    assert "use open_page" in verifier.transcript()
    assert result.claims[0].verdict is Verdict.CONFIRMED
    assert not result.claims[0].proof.quote_is_echo


@pytest.fixture
def chromium() -> PageBrowser:
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as playwright:
        if not Path(playwright.chromium.executable_path).exists():
            pytest.skip("Chromium is not installed")
    return PageBrowser(settle_ms=500)


def test_injected_script_is_seen_to_run_and_escaped_script_is_not(
    world: World, chromium: PageBrowser
) -> None:
    gateway = world.gateway(browser=chromium, preset_id=world.preset())

    ran = gateway.open_page(f"{world.lab.base}/xss?q={MARKUP}")
    inert = gateway.open_page(f"{world.lab.base}/xss?q={quote('&lt;img src=x onerror=alert(1)>')}")

    assert ran.body.startswith("script opened a dialog: 'mark-1'")
    assert inert.body.startswith("no dialog was opened by script")


def test_real_page_waits_for_an_answer_that_takes_longer_than_the_settling_time(
    world: World, chromium: PageBrowser
) -> None:
    capture = world.gateway(browser=chromium).open_page(f"{world.lab.base}/late")

    assert "the late answer" in capture.body


def test_real_page_reads_as_the_account_and_cannot_write(
    world: World, chromium: PageBrowser
) -> None:
    gateway = world.gateway(browser=chromium, identities=world.identities())
    gateway.log_in("alice")
    world.lab.posted.clear()

    capture = gateway.open_page(f"{world.lab.base}/app#/here", identity="alice")

    assert "hash #/here" in capture.body
    assert '"owner": "bob"' in capture.body
    assert "private note of bob" in capture.body
    assert f"- POST {world.lab.base}/api/find" in capture.body
    assert "http://127.0.0.2:1/out" in capture.body
    assert world.lab.posted == []
    assert not {"/account/logout", "/api/deleteAll"} & set(world.lab.seen)
    assert "A123456789" not in capture.body
