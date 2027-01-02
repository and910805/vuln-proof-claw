"""The written-down list of requests: what it accepts, what it sends, what it reports."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import World, running_lab
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.batch import (
    MAXIMUM_REQUESTS,
    BatchError,
    filled,
    read_batch,
    run_batch,
)
from vuln_proof_claw.agent.hunter.gateway import TargetGateway
from vuln_proof_claw.domain.autonomous import MissionBudget


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "batch.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _run(gateway: TargetGateway, **script: object) -> str:
    return run_batch(gateway, read_batch(json.dumps(script)))


def test_a_value_is_put_in_place_and_an_unknown_one_is_left_alone() -> None:
    assert filled("/item/${n}?x=${n}", {"n": "7"}) == "/item/7?x=7"
    # A template-injection payload must survive unchanged.
    assert filled("${7*7}{{7*7}}${nothing}", {"n": "7"}) == "${7*7}{{7*7}}${nothing}"


def test_text_can_be_encoded_hashed_and_signed() -> None:
    values = {"who": "alice"}
    assert filled("${b64:${who}}", values) == "YWxpY2U="
    assert filled("${url:a b&c}", values) == "a%20b%26c"
    assert filled("${hex:${who}}", values) == "616c696365"
    assert len(filled("${sha256:x}", values)) == 64
    assert filled("${md5:}", values) == "d41d8cd98f00b204e9800998ecf8427e"
    # The same key and text give the same signature, a different key another one.
    assert filled("${hs256:k:m}", values) == filled("${hs256:k:m}", values)
    assert filled("${hs256:k:m}", values) != filled("${hs256:j:m}", values)


@pytest.mark.parametrize(
    ("script", "says"),
    [
        ("{", "not valid JSON"),
        ('{"steps": []}', "1 to"),
        ('{"steps": [{"url": "u"}], "extra": 1}', "'steps'"),
        ('{"steps": [{"method": "GET"}]}', "at least 'url'"),
        ('{"steps": [{"url": "u", "method": "DELETE"}]}', "'method' is one of"),
        ('{"steps": [{"url": "u", "body_type": "xml"}]}', "'body_type' is one of"),
        ('{"steps": [{"url": "u", "headers": ["no-colon"]}]}', "Name: value"),
        ('{"steps": [{"url": "u", "save": {"x": "("}}]}', "not a valid pattern"),
        ('{"steps": [{"url": "u"}], "show": "(a+)+"}', "repeated group"),
        ('{"steps": [{"url": "u"}], "values": {"n": "1..9999"}}', "too long"),
        ('{"steps": [{"url": "u"}], "values": {"b64": ["x"]}}', "cannot be used as a name"),
        ('{"steps": [{"url": "u"}], "values": {"n": []}}', "needs a list"),
    ],
)
def test_a_script_that_cannot_be_carried_out_is_refused_before_anything_is_sent(
    script: str, says: str
) -> None:
    with pytest.raises(BatchError, match=says):
        read_batch(script)


def test_too_many_requests_are_refused_by_code_not_by_the_target(tmp_path: Path) -> None:
    many = json.dumps({"values": {"n": f"1..{MAXIMUM_REQUESTS}"}, "steps": [{"url": "u"}] * 2})
    with pytest.raises(BatchError, match="at most"):
        read_batch(many)
    engines = build_engine(tmp_path / "small.db")
    engine = next(engines)
    budget = MissionBudget(requests_per_hour=20, requests_per_day=20, total_requests=20)
    with running_lab() as lab, session_factory(engine)() as session:
        world = World(session, lab, budget=budget)
        one = json.dumps(
            {"values": {"n": "1..40"}, "steps": [{"url": f"{lab.base}/?n=${{n}}"}]}
        )
        with pytest.raises(BatchError, match="are left in this run"):
            run_batch(world.gateway(), read_batch(one))
        assert lab.seen == []
    next(engines, None)


def test_every_request_is_sent_and_alike_answers_are_listed_once(world: World) -> None:
    gateway = world.gateway()
    text = _run(
        gateway,
        values={"id": "1..3"},
        steps=[{"url": f"{world.lab.base}/api/orders?id=${{id}}"}],
        show='"owner": "[a-z]+"',
    )

    assert world.lab.seen == [f"/api/orders?id={number}" for number in (1, 2, 3)]
    assert "3 of 3 requests were answered, with 3 different outcomes" in text
    assert '"owner": "alice"' in text
    assert '"owner": "bob"' in text
    assert gateway.sent == 3
    # Every one is evidence in its own right.
    assert len({item.evidence_id for item in gateway.captures.values()}) == 3


def test_an_answer_feeds_the_next_step_of_the_same_combination(world: World) -> None:
    gateway = world.gateway()
    text = _run(
        gateway,
        values={"id": ["1", "2"]},
        steps=[
            {
                "url": f"{world.lab.base}/api/orders?id=${{id}}",
                "save": {"who": '"owner": "([a-z]+)"'},
            },
            {"url": f"{world.lab.base}/xss?q=${{who}}"},
        ],
    )
    assert world.lab.seen[1::2] == ["/xss?q=alice", "/xss?q=bob"]
    assert "saved who: alice" in text


def test_a_step_whose_pattern_finds_nothing_says_so_and_goes_on(world: World) -> None:
    gateway = world.gateway()
    text = _run(
        gateway,
        steps=[
            {"url": f"{world.lab.base}/search?q=x", "save": {"code": "code=(\\d+)"}},
            {"url": f"{world.lab.base}/env"},
        ],
    )
    assert "no match for code" in text
    assert len(world.lab.seen) == 2
    # The name was never set, so the reference stays as it is instead of being guessed.
    assert "${code}" not in text


def test_a_refused_step_is_not_tried_for_every_value(world: World) -> None:
    gateway = world.gateway()
    text = _run(
        gateway,
        values={"n": "1..5"},
        steps=[
            {"url": f"{world.lab.base}/?n=${{n}}"},
            {"method": "POST", "url": f"{world.lab.base}/signup", "body": "n=${n}"},
        ],
    )
    assert "approval_required" in text
    assert world.lab.posted == []
    assert len(world.lab.seen) == 5


def test_an_approved_list_may_post(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=("api_post_request",)))
    _run(
        gateway,
        values={"who": ["alice", "bob"]},
        steps=[
            {
                "method": "POST",
                "url": f"{world.lab.base}/api/find",
                "body_type": "json",
                "body": '{"q": "${who}"}',
            }
        ],
    )
    assert [text for _path, text in world.lab.posted] == ['{"q": "alice"}', '{"q": "bob"}']


def test_how_long_the_target_took_is_reported_as_a_quotable_line(world: World) -> None:
    gateway = world.gateway()
    text = _run(gateway, steps=[{"url": f"{world.lab.base}/api/late"}])
    slow = next(item for item in gateway.captures.values())
    assert slow.elapsed_ms >= 3_000
    assert slow.slow in text
