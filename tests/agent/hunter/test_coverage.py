"""What a hunt is shown before it may end, and when it is left alone."""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.agent.hunter.support import ScriptedModel, World, call, finish, get, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.coverage import coverage_of, shape_of
from vuln_proof_claw.agent.hunter.gateway import Capture
from vuln_proof_claw.agent.hunter.loop import Outcome
from vuln_proof_claw.domain.identifiers import new_evidence_id


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "coverage.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _page(body: str, path: str = "/", *, identity: str = "", view: str = "") -> Capture:
    return Capture(
        evidence_id=new_evidence_id(),
        method="GET",
        target=f"http://shop.test:80{path}",
        query="",
        status_code=200,
        headers=(),
        body=body,
        masked=0,
        identity=identity,
        view=view,
    )


@pytest.mark.parametrize(
    ("path", "shape"),
    [
        ("/api/orders/12", "/api/orders/{}"),
        ("/api/orders/{param}/items", "/api/orders/{}/items"),
        ("/api/posts/cmf3k2j9x0001qz7h8", "/api/posts/{}"),
        ("/api/x/0b9f2c1e-1111-4222-8333-444455556666", "/api/x/{}"),
        ("/posts/[id]", "/posts/{}"),
        ("/api/orders/", "/api/orders"),
        ("/account/settings", "/account/settings"),
    ],
)
def test_identifiers_do_not_make_a_new_address(path: str, shape: str) -> None:
    assert shape_of(path) == shape


def test_only_addresses_of_this_application_count() -> None:
    body = """
        <a href="/help">help</a> <a href="http://shop.test:80/about?x=1">a</a>
        <a href="https://other.test/secret">b</a> <img src="/logo.png">
        File "/usr/local/lib/python3.12/runpy.py" in "/app/main.py"
        <script src="/_next/static/chunks/main.js"></script>
        fetch(`/api/orders/${id}`); axios.get("/api/stock"); "not a /path here"
    """

    found = coverage_of([_page(body)], {("GET", "/")}, has_accounts=False)

    assert found.never_requested == ("/api/orders/{}", "/api/stock", "/about", "/help")


def test_an_address_read_but_never_written_is_its_own_gap() -> None:
    body = 'fetch("/api/profile", {headers: h, method: "PATCH"})'

    read_only = coverage_of([_page(body)], {("GET", "/api/profile")}, has_accounts=False)
    written = coverage_of([_page(body)], {("PATCH", "/api/profile")}, has_accounts=False)

    assert read_only.never_requested == ()
    assert read_only.never_written == ("PATCH /api/profile",)
    assert written.gaps == ()


def test_refused_and_dismissed_addresses_are_settled() -> None:
    body = '"/api/orders/7" "/api/refused" "/api/left"'

    found = coverage_of(
        [_page(body)],
        {("GET", "/api/refused")},
        has_accounts=False,
        dismissed="/api/orders/{id}: needs a seller account",
    )

    assert found.never_requested == ("/api/left",)


def test_pages_answered_only_to_an_account_are_listed() -> None:
    captures = [
        _page("", "/api/me", identity="alice"),
        _page("", "/api/team", identity="alice"),
        _page("", "/api/team"),
    ]

    found = coverage_of(captures, {("GET", "/api/me"), ("GET", "/api/team")}, has_accounts=True)

    assert found.never_without_login == ("/api/me",)


def test_requests_seen_in_a_browser_count_as_shown() -> None:
    page = _page("requests the page made:\n- POST /api/track\n", view="browser")

    assert coverage_of([page], set(), has_accounts=False).never_requested == ("/api/track",)


def test_finish_is_answered_with_what_was_missed_and_then_accepted(world: World) -> None:
    hunter = ScriptedModel(
        get(world.lab.base), finish(), get(f"{world.lab.base}/api/orders?id=1"), finish()
    )

    result = world.hunt(hunter, coverage_checks=2).run()

    assert "- /api/orders" in hunter.transcript()
    assert "not finished yet" in hunter.transcript()
    assert result.outcome is Outcome.FINISHED
    assert result.coverage.gaps == ()


def test_a_hunt_that_has_nothing_to_add_may_end(world: World) -> None:
    hunter = ScriptedModel(get(world.lab.base), finish(), finish())

    result = world.hunt(hunter, coverage_checks=2).run()

    assert result.outcome is Outcome.FINISHED
    # It ended anyway, and the report says what was left.
    assert result.as_document()["never_requested"] == ["/api/orders"]


@pytest.mark.parametrize("limits", [{"max_turns": 9}, {"max_cost_usd": 0.06}])
def test_it_is_not_sent_back_without_room_to_work(world: World, limits: dict[str, Any]) -> None:
    hunter = ScriptedModel(get(world.lab.base), get(f"{world.lab.base}/search?q=a"), finish())

    result = world.hunt(hunter, coverage_checks=2, **limits).run()

    assert result.outcome is Outcome.FINISHED
    assert "not finished yet" not in hunter.transcript()


def test_a_hunt_cut_short_also_says_what_was_left(world: World) -> None:
    hunter = ScriptedModel(get(world.lab.base))

    result = world.hunt(hunter, max_turns=1).run()

    assert result.outcome is Outcome.MAX_TURNS
    assert result.coverage.never_requested == ("/api/orders",)


def test_leaving_an_address_out_with_a_reason_settles_it(world: World) -> None:
    leave = call("finish", summary="done", untested=["/api/orders: no second account"])

    result = world.hunt(ScriptedModel(get(world.lab.base), leave), coverage_checks=0).run()

    assert result.coverage.gaps == ()


def test_an_error_page_that_repeats_its_own_address_is_no_mention() -> None:
    missing = replace(
        _page('{"path": "/api/guess", "see": "/api/help"}', "/api/guess"), status_code=404
    )
    assert coverage_of([missing], set(), has_accounts=False).never_requested == ("/api/help",)
    found = coverage_of([], set(), has_accounts=False, found=[("GET", "/api/orders/7")])
    assert found.never_requested == ("/api/orders/{}",)
