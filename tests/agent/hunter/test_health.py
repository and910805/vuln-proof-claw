"""A target that stops working must not be read as one that refuses, or as one that is safe."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import (
    ScriptedModel,
    Step,
    World,
    call,
    finish,
    get,
    report,
    running_lab,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.checks import Observation
from vuln_proof_claw.agent.hunter.gateway import GatewayRefusedError, classify_request
from vuln_proof_claw.agent.hunter.health import TARGET_DOWN
from vuln_proof_claw.agent.hunter.hunt import Verdict
from vuln_proof_claw.agent.hunter.loop import Outcome

POSTS = ("exploit_attempt", "api_post_request")


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "writes.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _break(world: World) -> Step:
    return call(
        "http_request",
        method="POST",
        url=f"{world.lab.base}/api/fragile",
        identity="",
        body_type="json",
        body="{}",
        headers=[],
    )


def _steps_until_broken(world: World) -> list[Step]:
    base = world.lab.base
    return [
        get(base),
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        get(f"{base}/home", "alice"),
        get(f"{base}/api/profile"),
        report(2, 1, '"owner": "bob"'),
        _break(world),
        get(f"{base}/home", "alice"),
        get(f"{base}/api/profile"),
        get(f"{base}/search?q=x"),
    ]


def test_a_broken_target_ends_the_run_and_names_the_last_write(world: World) -> None:
    hunter = ScriptedModel(*_steps_until_broken(world))
    verifier = ScriptedModel()
    result = world.hunt(
        hunter,
        verifier=verifier,
        identities=world.identities(),
        preset_id=world.preset(actions=POSTS),
        recovery_wait_seconds=60,
    ).run()

    assert (result.outcome, result.detail) == (Outcome.HALTED, TARGET_DOWN)
    assert not result.complete
    assert "stopped working" in result.conclusion
    [outage] = result.outages
    assert not outage.recovered
    assert [item.target.rpartition("/")[2] for item in outage.writes_before] == ["fragile"]
    # No money is spent on testing a claim against a target that answers nothing.
    assert verifier.requests == []
    [claim] = result.claims
    assert claim.verdict is Verdict.INSUFFICIENT
    assert TARGET_DOWN in claim.reason


def test_a_target_that_comes_back_is_tested_further(world: World) -> None:
    pause = world.clock.sleep

    def repaired_while_waiting(seconds: float) -> None:
        pause(seconds)
        if seconds >= 10:
            world.lab.repair()

    world.clock.sleep = repaired_while_waiting  # type: ignore[method-assign]
    base = world.lab.base
    hunter = ScriptedModel(*_steps_until_broken(world), get(f"{base}/home", "alice"), finish())
    verifier = ScriptedModel(
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        verdict("confirmed", 1, 0, '"owner": "bob"'),
    )
    result = world.hunt(
        hunter,
        verifier=verifier,
        identities=world.identities(),
        preset_id=world.preset(actions=POSTS),
    ).run()

    assert result.outcome is Outcome.FINISHED
    assert result.complete
    assert [item.recovered for item in result.outages] == [True]
    assert "works again now" in hunter.transcript()
    assert "home of alice" in hunter.transcript().rpartition("works again now")[2]
    assert [claim.verdict for claim in result.claims] == [Verdict.CONFIRMED]


def test_errors_at_what_is_being_tested_are_not_an_outage(world: World) -> None:
    base = world.lab.base
    hunter = ScriptedModel(
        get(f"{base}/api/profile"),
        *(get(f"{base}/search?q=%27{number}") for number in range(5)),
        finish(),
    )
    result = world.hunt(hunter, preset_id=world.preset()).run()

    assert result.outcome is Outcome.FINISHED
    assert result.outages == []


def test_claims_are_tested_while_the_hunt_goes_on(world: World) -> None:
    base = world.lab.base
    kinds = ("one", "two", "three", "four")
    hunter = ScriptedModel(
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        *(report(1, 0, '"owner": "bob"', vulnerability_class=kind) for kind in kinds),
        get(base),
        finish(),
    )
    one = (
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        verdict("confirmed", 1, 0, '"owner": "bob"'),
    )
    verifier = ScriptedModel(*(step for _kind in kinds for step in one))
    result = world.hunt(hunter, verifier=verifier).run()

    assert [claim.verdict for claim in result.claims] == [Verdict.CONFIRMED] * 4
    # The hunter read the verdicts, so they were reached before it had finished.
    assert "Someone else has now tested these claims" in hunter.transcript()
    assert result.usage.cost_micros > 0


@pytest.mark.parametrize(
    ("body", "allowed"),
    [
        ('{"__proto__": {"probe77": "x"}}', True),
        ('{"constructor": {"prototype": {"probe77": "x"}}}', True),
        ('{"a": {"b": {"c": [1, {"d": 2}]}}}', True),
        ('{"__proto__": {"probe77": {"inner": "x"}}}', False),
        ('{"__proto__": {"probe77": ["x"]}}', False),
        ('{"__proto__": {"__proto__": {"probe77": "x"}}}', False),
        ('{"a": [{"__proto__": {"probe77": {}}}]}', False),
        ('{"constructor": {"prototype": {"probe77": {"inner": "x"}}}}', False),
        ('{"__proto__": {"probe77": {"inner": "x"}}, "__proto__": {"probe77": "x"}}', False),
        ('{"__proto__[probe77][inner]": "x"}', False),
    ],
)
def test_every_object_is_given_a_plain_value_only(body: str, allowed: bool) -> None:
    def classify() -> str:
        return classify_request(
            "https://a.example:443/api/x",
            "",
            method="POST",
            content_type="application/json",
            body=body,
        )

    if allowed:
        assert classify() == "api_post_request"
        return
    with pytest.raises(GatewayRefusedError, match="shared_object_value_refused"):
        classify()


def test_an_observation_needs_an_answer(world: World) -> None:
    """A claim about the same address is no answer when it is about something else."""
    base = world.lab.base
    hunter = ScriptedModel(
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        report(1, 0, '"owner": "bob"'),
        call("finish", summary="done", untested=["/goto: only leads to our own site"]),
        call("finish", summary="done", untested=["/goto: only leads to our own site"]),
    )
    verifier = ScriptedModel(
        get(f"{base}/api/orders?id=1"),
        get(f"{base}/api/orders?id=2"),
        verdict("confirmed", 1, 0, '"owner": "bob"'),
    )
    hunt = world.hunt(hunter, verifier=verifier, coverage_checks=1)
    orders = f"{base}/api/orders"
    hunt._report.observations += [
        Observation("foreign origin", f"{orders} lets any origin read it"),
        Observation("redirect", "/goto redirects to any site"),
        Observation("secret in a public page", f"{orders} shows anyone a value"),
        Observation("session value", "cookie 'sid' changes length between logins"),
    ]
    result = hunt.run()

    assert [item.check for item in result.unanswered] == ["foreign origin", "session value"]
    asked = hunter.transcript().partition("not finished yet")[2]
    assert "lets any origin read it" in asked
    assert "redirects to any site" not in asked
