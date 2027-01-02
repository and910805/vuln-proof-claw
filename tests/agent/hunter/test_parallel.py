"""Work divided among testers that run at the same time."""

from __future__ import annotations

from collections.abc import Generator, Sequence
from pathlib import Path
from threading import Lock
from time import sleep
from typing import Any

import pytest

from tests.agent.hunter.support import (
    MODEL_NAME,
    ScriptedModel,
    Step,
    World,
    call,
    fail,
    finish,
    get,
    report,
    running_lab,
    stop,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.coverage import Coverage
from vuln_proof_claw.agent.hunter.hunt import Verdict
from vuln_proof_claw.agent.hunter.llm import ModelTurn, ToolSpec
from vuln_proof_claw.agent.hunter.loop import Outcome
from vuln_proof_claw.agent.hunter.team import NoticeBoard


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "parallel.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


class Cast:
    """One script per conversation, chosen by what its opening message says."""

    model = MODEL_NAME
    max_output_tokens = 1_000

    def __init__(self, **scripts: tuple[Step, ...]) -> None:
        self.parts = {name: ScriptedModel(*steps) for name, steps in scripts.items()}
        self._lock = Lock()
        self.at_once = self.most_at_once = 0

    def complete(
        self, *, system: str, tools: Sequence[ToolSpec], messages: Sequence[dict[str, Any]]
    ) -> ModelTurn:
        opening = str(messages[0]["content"])
        offered = {item.name for item in tools}
        if "divide_work" in offered:
            chosen = "scout"
        elif "tell_others" in offered:
            # A part the coverage check handed out is not named after the script.
            chosen = next(
                (name for name in self.parts if f"Your part: {name}" in opening), "left"
            )
        else:
            chosen = "verifier"
        with self._lock:
            part = self.parts[chosen]
            self.at_once += 1
            self.most_at_once = max(self.most_at_once, self.at_once)
        try:
            # Long enough that conversations running at the same time actually overlap.
            sleep(0.05)
            return part.complete(system=system, tools=tools, messages=messages)
        finally:
            with self._lock:
                self.at_once -= 1


def divide(*areas: str) -> Step:
    return call("divide_work", areas=list(areas), summary="A small shop.")


def test_each_tester_gets_its_own_part_and_claims_are_tested(world: World) -> None:
    base = world.lab.base
    cast = Cast(
        scout=(get(base), divide("Orders: /api/orders", "Search: /search")),
        Orders=(
            get(f"{base}/api/orders?id=2"),
            get(f"{base}/api/orders?id=9"),
            report(-2, -1, '"owner": "bob"'),
            finish(),
        ),
        Search=(get(f"{base}/search?q=hello"), finish()),
        verifier=(
            get(f"{base}/api/orders?id=2"),
            get(f"{base}/api/orders?id=9"),
            verdict("confirmed", -2, -1, '"owner": "bob"'),
        ),
    )
    result = world.hunt(cast, testers=2).run()  # type: ignore[arg-type]

    assert result.outcome is Outcome.FINISHED
    assert result.complete
    assert [claim.verdict for claim in result.claims] == [Verdict.CONFIRMED]
    assert [(item.name, item.outcome) for item in result.areas] == [
        ("Orders", Outcome.FINISHED),
        ("Search", Outcome.FINISHED),
    ]
    assert result.requests_sent == len(world.lab.seen) == 6
    assert cast.most_at_once > 1, "the testers did not wait for the model at the same time"
    opening = str(cast.parts["Search"].requests[0][0]["content"])
    assert "GET /" in opening, "the map of the target was not handed over"
    assert "have: Orders" in opening
    # One tester's evidence is never shown to whoever tests a claim.
    assert "evidence_id" not in str(cast.parts["verifier"].requests[0])


#: The same CWE as the first report, under the name another tester might give it.
RENAMED = {"title": "Anyone can list orders", "vulnerability_class": "Missing access control"}


def _repeating(world: World, *then: Step) -> Cast:
    """One tester reports the orders; a second one, later, shows the same weakness."""
    base = world.lab.base
    orders = (get(f"{base}/api/orders?id=2"), get(f"{base}/api/orders?id=9"))
    checked = (*orders, verdict("confirmed", -2, -1, '"owner": "bob"'))
    return Cast(
        scout=(get(base), divide("Orders: a", "Again: b")),
        Orders=(*orders, report(-2, -1, '"owner": "bob"'), finish()),
        Again=(
            *(get(f"{base}/search?q={number}") for number in range(5)),
            get(f"{base}/api/orders?id=1"),
            get(f"{base}/api/orders?id=8"),
            report(-2, -1, '"owner": "alice"', **RENAMED),
            *then,
            finish(),
        ),
        verifier=(*checked, *checked),
    )


def test_a_tester_is_shown_what_others_reported_before_repeating_it(world: World) -> None:
    cast = _repeating(world)
    result = world.hunt(cast, testers=2).run()  # type: ignore[arg-type]

    assert [(claim.area, claim.finding.title) for claim in result.claims] == [
        ("Orders", "Orders are readable by anyone")
    ]
    seen = cast.parts["Again"].transcript()
    assert "already reported, do not repeat: Orders are readable by anyone" in seen
    assert "not recorded yet. Other testers have already reported these:" in seen


def test_a_tester_who_insists_that_it_is_another_weakness_is_believed(world: World) -> None:
    again = report(-2, -1, '"owner": "alice"', **RENAMED)
    result = world.hunt(_repeating(world, again), testers=2).run()  # type: ignore[arg-type]

    assert [claim.area for claim in result.claims] == ["Orders", "Again"]
    assert all(claim.verdict is not None for claim in result.claims)


def test_what_one_tester_learns_reaches_the_others(world: World) -> None:
    base = world.lab.base
    cast = Cast(
        scout=(get(base), divide("Orders: a", "Search: b")),
        Orders=(call("tell_others", note="order 2 belongs to bob"), finish()),
        Search=(*(get(f"{base}/search?q={number}") for number in range(6)), finish()),
    )
    world.hunt(cast, testers=2).run()  # type: ignore[arg-type]

    assert "Orders: order 2 belongs to bob" in cast.parts["Search"].transcript()
    assert "belongs to bob" not in cast.parts["Orders"].transcript()


def test_addresses_nobody_looked_at_become_another_part(world: World) -> None:
    base = world.lab.base
    # The entry page links to /api/orders, which the one planned part does not cover.
    cast = Cast(
        scout=(get(base), divide("Search: /search")),
        Search=(get(f"{base}/search?q=x"), finish(), finish()),
        left=(get(f"{base}/api/orders?id=1"), finish(), finish()),
    )
    result = world.hunt(cast, testers=2, coverage_checks=1).run()  # type: ignore[arg-type]

    assert [item.name for item in result.areas] == ["Search", "left over 1.1"]
    assert "/api/orders" in str(cast.parts["left"].requests[0][0]["content"])
    assert result.coverage.never_requested == ()
    assert "not finished yet" in cast.parts["Search"].transcript()


def test_one_part_that_breaks_does_not_stop_the_others_but_shows_in_the_result(
    world: World,
) -> None:
    base = world.lab.base
    cast = Cast(
        scout=(get(base), divide("Orders: a", "Search: b")),
        Orders=(get(f"{base}/api/orders?id=1"), fail("the provider is down")),
        Search=(get(f"{base}/search?q=x"), finish()),
    )
    result = world.hunt(cast, testers=2).run()  # type: ignore[arg-type]

    assert not result.complete
    assert "1 of 2 parts did not finish: Orders" in result.detail
    assert result.areas[1].outcome is Outcome.FINISHED


def test_a_map_that_was_never_divided_is_not_a_finished_hunt(world: World) -> None:
    cast = Cast(scout=(get(world.lab.base), stop("end_turn"), stop("end_turn")))
    result = world.hunt(cast, testers=3).run()  # type: ignore[arg-type]

    assert not result.complete
    assert result.areas == []


def test_calls_still_running_are_counted_before_another_one_starts(world: World) -> None:
    base = world.lab.base
    steps = (get(f"{base}/search?q=x"), finish())
    cast = Cast(
        scout=(get(base), divide(*(f"{name}: x" for name in ("A", "B", "C", "D")))),
        A=steps,
        B=steps,
        C=steps,
        D=steps,
    )
    # At most 0.40 USD a call, against 0.60 USD for the hunting part of a 1 USD run.
    cast.max_output_tokens = 20_000
    result = world.hunt(cast, testers=4, max_cost_usd=1.0).run()  # type: ignore[arg-type]

    assert [item.outcome for item in result.areas].count(Outcome.COST_EXHAUSTED) == 3
    assert result.usage.cost_micros < 600_000


def test_a_note_is_read_once_and_never_by_whoever_left_it() -> None:
    board = NoticeBoard()
    assert board.unread("b") == ""
    assert board.post("a", "orders are\nnumbered")
    assert board.unread("a") == ""
    assert "- a: orders are numbered" in board.unread("b")
    assert board.unread("b") == ""
    assert not all(board.post("a", str(number)) for number in range(20))


def test_gaps_are_shared_out_without_losing_or_repeating_one() -> None:
    paths = tuple(f"GET /part{number}/x" for number in range(7))
    shares = Coverage(never_requested=paths, never_written=("POST /part1/y",)).divided(3)

    assert len(shares) == 3
    assert sorted(gap for share in shares for gap in share.gaps) == sorted(
        (*paths, "POST /part1/y")
    )
    assert any({"GET /part1/x", "POST /part1/y"} <= set(share.gaps) for share in shares)
