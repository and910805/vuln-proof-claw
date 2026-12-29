"""What the request gate lets out, decided without a browser.

The same behaviour is proved against Chromium in ``test_browser_live``; these run where
no browser is installed.
"""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from vuln_proof_claw.automation.browser import BrowserRunRequest, _RequestGate
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.policy.scope import EngagementScope

HOST = "app.example.test"
BASE = f"https://{HOST}/app/"


class FakeSession:
    """Stands in for the DevTools session, recording the verdict on each request."""

    def __init__(self) -> None:
        self.verdicts: dict[str, str] = {}
        self.cancelled: set[str] = set()
        self._answered = asyncio.Condition()
        self._listener: Callable[[dict[str, Any]], None] | None = None

    def on(self, _event: str, listener: Callable[[dict[str, Any]], None]) -> None:
        self._listener = listener

    async def send(self, method: str, params: dict[str, Any]) -> None:
        if "requestId" in params:
            async with self._answered:
                self.verdicts[params["requestId"]] = method
                self._answered.notify_all()
            if params["requestId"] in self.cancelled:
                raise RuntimeError("Protocol error: Invalid InterceptionId.")

    def pause(self, url: str, *, method: str = "GET", **headers: str) -> None:
        assert self._listener is not None
        self._listener(
            {
                "requestId": url,
                "resourceType": "XHR",
                "request": {"url": url, "method": method, "headers": headers},
            }
        )

    async def settled(self, count: int) -> dict[str, str]:
        async with asyncio.timeout(5), self._answered:
            await self._answered.wait_for(lambda: len(self.verdicts) >= count)
        return self.verdicts


def scope(**rules: Any) -> EngagementScope:
    return EngagementScope.create(
        allowed_hostnames=(HOST,),
        allowed_wildcards=("*.example.test",),
        denied_hostnames=("billing.example.test",),
        allowed_paths=("/app",),
        denied_paths=("/app/admin",),
        **rules,
    )


async def opened(**options: Any) -> tuple[_RequestGate, FakeSession]:
    session = FakeSession()
    options.setdefault("scope", scope())
    gate = _RequestGate(session, BrowserRunRequest(target=BASE, **options))
    await gate.open()
    return gate, session


@pytest.mark.parametrize(
    "url",
    [
        "https://billing.example.test/app/",
        "https://elsewhere.test/app/",
        f"https://{HOST}/app/admin/users",
        f"https://{HOST}/app/%2e%2e/app/admin",
        f"https://{HOST}/other",
        f"http://{HOST}:443/app/",
        f"https://{HOST}:8443/app/",
        f"https://{HOST}/app/%zz",
        "file:///etc/passwd",
    ],
)
async def test_a_request_the_scope_refuses_is_failed(url: str) -> None:
    gate, session = await opened()

    session.pause(url)

    assert await session.settled(1) == {url: "Fetch.failRequest"}
    assert gate.blocked == [url]
    # Refused is not observed: it was not sent, and is no part of the surface.
    assert gate.observed == []


async def test_a_request_the_scope_allows_is_sent_and_recorded() -> None:
    gate, session = await opened()

    session.pause("https://api.example.test/app/x")
    session.pause("data:text/plain,x")

    assert set((await session.settled(2)).values()) == {"Fetch.continueRequest"}
    assert [item.url for item in gate.observed] == ["https://api.example.test/app/x"]


async def test_a_preflight_is_charged_but_is_not_surface() -> None:
    gate, session = await opened()

    session.pause(BASE, method="OPTIONS", **{"Access-Control-Request-Method": "PUT"})
    await session.settled(1)

    assert [item.resource_type for item in gate.observed] == ["preflight"]


async def test_a_request_the_page_gave_up_while_held_is_not_charged() -> None:
    gate, session = await opened()
    session.cancelled.add(f"{BASE}gone")

    session.pause(f"{BASE}gone")
    session.pause(f"{BASE}sent")
    await session.settled(2)
    await asyncio.sleep(0)

    assert [item.url for item in gate.observed] == [f"{BASE}sent"]


async def test_requests_leave_no_faster_than_the_interval() -> None:
    gate, session = await opened(interval_seconds=0.1)

    for index in range(4):
        session.pause(f"{BASE}{index}")
    await session.settled(4)

    times = [item.sent_at for item in gate.observed if item.sent_at is not None]
    gaps = [(b - a).total_seconds() for a, b in itertools.pairwise(times)]
    # A little under the interval: the wall clock and the monotonic one are read apart.
    assert len(gaps) == 3
    assert min(gaps) > 0.07


async def test_a_visit_that_cannot_be_paced_to_the_end_is_cut_short() -> None:
    gate, session = await opened(interval_seconds=0.05, maximum_pacing_seconds=0.06)

    for index in range(5):
        session.pause(f"{BASE}{index}")
    verdicts = list((await session.settled(5)).values())

    assert gate.pacing_exhausted
    assert verdicts.count("Fetch.continueRequest") == 2
    # Not a scope refusal, so not reported as one.
    assert gate.blocked == []


async def test_the_window_closing_mid_visit_stops_what_was_waiting() -> None:
    gate, session = await opened(
        scope=scope(valid_until=datetime.now(UTC) + timedelta(seconds=0.3)),
        interval_seconds=0.5,
    )

    session.pause(f"{BASE}first")
    session.pause(f"{BASE}second")
    verdicts = await session.settled(2)

    assert verdicts[f"{BASE}first"] == "Fetch.continueRequest"
    assert verdicts[f"{BASE}second"] == "Fetch.failRequest"
    assert gate.blocked == [f"{BASE}second"]


async def test_time_spent_held_back_is_not_counted_against_a_step() -> None:
    gate, session = await opened(interval_seconds=0.6)
    session.pause(f"{BASE}first")
    session.pause(f"{BASE}second")

    async def page_load() -> int:
        return len(await session.settled(2))

    assert await gate.patiently(page_load(), timeout_ms=200) == 2


async def test_a_step_that_hangs_with_nothing_held_times_out() -> None:
    gate, _ = await opened()

    with pytest.raises(TimeoutError, match="100 ms"):
        await gate.patiently(asyncio.sleep(30), timeout_ms=100)


def test_a_host_list_and_a_scope_together_are_refused() -> None:
    """Two boundaries on one run leave it unclear which of them holds."""
    with pytest.raises(DomainValidationError, match="not both"):
        BrowserRunRequest(target=BASE, scope=scope(), allowed_hosts=frozenset({HOST}))


def test_no_boundary_at_all_permits_nothing() -> None:
    with pytest.raises(DomainValidationError, match="host not allowed"):
        BrowserRunRequest(target=BASE)
