"""End-to-end hunts over a real socket with a scripted model."""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import replace
from itertools import pairwise
from pathlib import Path

import pytest
from sqlalchemy import select

from tests.agent.hunter.support import (
    EXAMPLE_ID,
    ScriptedModel,
    Step,
    World,
    call,
    cut_off,
    fail,
    finish,
    get,
    report,
    running_lab,
    stop,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter.hunt import Verdict
from vuln_proof_claw.agent.hunter.llm import ModelTurn
from vuln_proof_claw.agent.hunter.loop import Outcome
from vuln_proof_claw.agent.hunter.redaction import TAIWAN_ID_MASK
from vuln_proof_claw.domain.autonomous import MissionBudget
from vuln_proof_claw.domain.enums import FindingStatus
from vuln_proof_claw.evidence.persistence import PersistentEvidenceStore
from vuln_proof_claw.execution.http_capture import parse_http_capture_evidence
from vuln_proof_claw.persistence.autonomous_repositories import MissionRepository
from vuln_proof_claw.persistence.models import FindingRecord, LeadRecord
from vuln_proof_claw.persistence.repositories import UsageSampleRepository

BOB = '"owner": "bob"'


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "hunt.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _orders(world: World, identifier: int) -> str:
    return f"{world.lab.base}/api/orders?id={identifier}"


def _hunter_with_claim(world: World) -> ScriptedModel:
    return ScriptedModel(
        get(_orders(world, 1)), get(_orders(world, 2)), report(1, 0, BOB), finish()
    )


def test_confirmed_claim_waits_for_a_person_and_keeps_its_evidence(world: World) -> None:
    hunter = _hunter_with_claim(world)
    verifier = ScriptedModel(
        get(_orders(world, 2)), get(_orders(world, 1)), verdict("confirmed", 0, 1, BOB)
    )

    result = world.hunt(hunter, verifier=verifier).run()

    assert result.outcome is Outcome.FINISHED
    assert result.complete
    [claim] = result.claims
    assert claim.verdict is Verdict.CONFIRMED
    row = world.session.scalars(select(FindingRecord)).one()
    assert row.status == FindingStatus.PENDING_VERIFICATION.value
    # The verifier made its own requests rather than reusing the hunter's.
    assert len(world.lab.seen) == 4
    assert not set(claim.verifier_evidence_ids) & set(claim.finding.evidence_ids)
    chain = PersistentEvidenceStore(world.session).verify_engagement(world.engagement_id)
    assert chain.valid
    totals = UsageSampleRepository(world.session).totals(world.engagement_id)
    assert totals["llm_call"] == 7
    assert totals["target_command"] == 4
    assert totals["cost_micros"] == result.usage.cost_micros > 0


def test_verifier_is_not_shown_the_hunters_argument(world: World) -> None:
    verifier = ScriptedModel(verdict("insufficient", None, None))

    world.hunt(_hunter_with_claim(world), verifier=verifier).run()

    opening = verifier.requests[0][0]["content"]
    assert _orders(world, 2) in opening
    assert "Reads other customers' orders" not in opening


def test_refuted_claim_is_rejected(world: World) -> None:
    verifier = ScriptedModel(get(_orders(world, 2)), verdict("refuted", 0, None))

    result = world.hunt(_hunter_with_claim(world), verifier=verifier).run()

    assert result.claims[0].finding.status is FindingStatus.REJECTED


def test_verifier_cannot_rule_without_its_own_capture_of_that_endpoint(world: World) -> None:
    hunter = _hunter_with_claim(world)
    invented = call(
        "submit_verdict",
        verdict="confirmed",
        payload_evidence_id="made-up",
        control_evidence_id="",
        proof_quote=BOB,
        reason="I retried for forty minutes.",
        unsettled_because="not_applicable",
    )
    verifier = ScriptedModel(
        invented,
        get(f"{world.lab.base}/search?q=a"),
        verdict("refuted", 0, None),
        stop("end_turn"),
        stop("end_turn"),
    )

    result = world.hunt(hunter, verifier=verifier).run()

    assert "captured yourself" in str(verifier.requests[1])
    assert "claimed endpoint" in str(verifier.requests[3])
    assert result.claims[0].verdict is Verdict.INSUFFICIENT
    assert result.claims[0].finding.status is FindingStatus.NEEDS_MANUAL_REVIEW
    assert not result.complete


def test_verifier_refusal_is_not_a_refutation(world: World) -> None:
    verifier = ScriptedModel(stop("refusal", refusal_category="cyber"))

    result = world.hunt(_hunter_with_claim(world), verifier=verifier).run()

    assert result.claims[0].finding.status is FindingStatus.NEEDS_MANUAL_REVIEW
    assert "refused cyber" in result.claims[0].reason


def test_unsupported_claims_are_sent_back_and_never_stored(world: World) -> None:
    lab = world.lab.base
    hunter = ScriptedModel(
        get(f"{lab}/backup.zip"),
        get(f"{lab}/no-such-file.zip"),
        # The catch-all page: identical for a file that cannot exist.
        report(0, 1, "<title>Shop</title>"),
        report(0, 1, "root:x:0:0"),
        report(0, None, "<title>Shop</title>"),
        finish(),
    )

    result = world.hunt(hunter).run()

    assert result.claims == []
    assert world.session.scalars(select(FindingRecord)).all() == []
    transcript = hunter.transcript()
    assert "also appears in the control" in transcript
    assert "does not appear verbatim" in transcript
    assert "need a control response" in transcript
    assert "nothing was demonstrated" in result.conclusion


def test_identifiers_are_masked_for_the_model_but_kept_in_evidence(world: World) -> None:
    hunter = ScriptedModel(get(_orders(world, 1)), finish())

    world.hunt(hunter).run()

    assert EXAMPLE_ID not in str(hunter.requests)
    assert TAIWAN_ID_MASK in str(hunter.requests)
    store = PersistentEvidenceStore(world.session)
    [record] = store.metadata_for_engagement(world.engagement_id)
    raw = store.read_raw(record.id)
    assert raw is not None
    body = parse_http_capture_evidence(raw, action_id=record.action_id).response.body
    assert EXAMPLE_ID.encode() in body


def test_conversation_only_grows(world: World) -> None:
    hunter = _hunter_with_claim(world)

    world.hunt(hunter, verifier=ScriptedModel(verdict("insufficient", None, None))).run()

    for earlier, later in zip(hunter.requests, hunter.requests[1:], strict=False):
        assert later[: len(earlier)] == earlier


@pytest.mark.parametrize(
    ("steps", "outcome", "detail"),
    [
        ([stop("refusal", refusal_category="cyber")], Outcome.REFUSED, "cyber"),
        ([stop("max_tokens")] * 3, Outcome.OUTPUT_TRUNCATED, "max_tokens"),
        ([stop("end_turn"), stop("end_turn")], Outcome.ENDED_WITHOUT_FINISH, ""),
        ([stop("schema_enforcement_failed")] * 3, Outcome.SCHEMA_FAILED, ""),
        ([fail("AuthenticationError:401")], Outcome.API_ERROR, "AuthenticationError:401"),
        ([stop("something_new")], Outcome.UNEXPECTED_STOP, "something_new"),
        ([finish()], Outcome.NO_REQUESTS, ""),
    ],
)
def test_every_early_ending_is_named_and_never_reads_as_clean(
    world: World, steps: list[Step], outcome: Outcome, detail: str
) -> None:
    result = world.hunt(ScriptedModel(*steps)).run()

    assert (result.outcome, result.detail) == (outcome, detail)
    assert not result.complete
    assert "says nothing about the target" in result.conclusion


def test_a_reply_that_is_cut_off_keeps_the_calls_that_arrived(world: World) -> None:
    first, second = get(_orders(world, 1)), get(_orders(world, 2))
    hunter = ScriptedModel(
        cut_off(first, second),
        second,
        cut_off(report(1, 0, '"owner": "bob"'), finish()),
        finish(),
    )

    result = world.hunt(hunter, verifier=ScriptedModel(verdict("insufficient", None, None))).run()

    # The last call of a cut-off reply is never used, not even one that looks complete.
    assert result.requests_sent == 2
    assert result.outcome is Outcome.FINISHED
    assert len(result.claims) == 1
    assert "was cut off" in hunter.transcript()
    sent = hunter.requests[-1]
    for asked, answered in pairwise(sent):
        if asked["role"] == "assistant":
            replies = [item["tool_use_id"] for item in answered["content"] if "tool_use_id" in item]
            assert replies == [item["id"] for item in asked["content"]]


def test_turn_limit_is_named(world: World) -> None:
    hunter = ScriptedModel(get(_orders(world, 1)), get(_orders(world, 2)))

    assert world.hunt(hunter, max_turns=2).run().outcome is Outcome.MAX_TURNS


def test_spending_limit_stops_before_the_call_that_would_exceed_it(world: World) -> None:
    hunter = ScriptedModel(finish())

    result = world.hunt(hunter, max_cost_usd=0.02).run()

    assert result.outcome is Outcome.COST_EXHAUSTED
    assert hunter.requests == []


def test_daily_token_budget_of_the_mission_applies(tmp_path: Path) -> None:
    engine = next(build_engine(tmp_path / "tokens.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        tight = World(session, lab, budget=MissionBudget(llm_tokens_per_day=500))
        result = tight.hunt(ScriptedModel(finish())).run()
    engine.dispose()

    assert result.outcome is Outcome.TOKENS_EXHAUSTED


def test_kill_switch_stops_a_running_hunt(world: World) -> None:
    def engage(_seen: list[str]) -> ModelTurn:
        missions = MissionRepository(world.session)
        stored = missions.get(world.mission.id)
        assert stored is not None
        missions.save(
            replace(stored.entity, kill_switch_engaged=True), expected_version=stored.version
        )
        world.session.commit()
        return get(_orders(world, 1))(_seen)

    result = world.hunt(ScriptedModel(engage)).run()

    assert (result.outcome, result.detail) == (Outcome.HALTED, "kill_switch_engaged")
    assert world.lab.seen == []


def test_leads_are_saved_once(world: World) -> None:
    lead = call(
        "record_lead",
        title="Order creation",
        hypothesis="POST may accept another owner",
        category="IDOR",
        url=f"{world.lab.base}/api/orders",
    )

    result = world.hunt(ScriptedModel(get(_orders(world, 1)), lead, lead, finish())).run()

    assert result.leads_recorded == 1
    assert len(world.session.scalars(select(LeadRecord)).all()) == 1


def test_bad_arguments_are_returned_to_the_model(world: World) -> None:
    hunter = ScriptedModel(
        call(
            "http_request",
            method="DELETE",
            url=world.lab.base,
            identity="",
            body_type="none",
            body="",
            headers=[],
        ),
        call("http_request", url=world.lab.base),
        call("run_shell", command="id"),
        get(world.lab.base),
        report(0, None, "<title>Shop</title>", severity="low", title="x" * 400),
        report(0, None, "<title>Shop</title>", severity="low", cwe_id="89"),
        finish(),
    )

    result = world.hunt(hunter).run()

    transcript = hunter.transcript()
    assert "field 'method' is invalid" in transcript
    assert "expected exactly these fields" in transcript
    assert "no such tool" in transcript
    assert "up to 300 characters" in transcript
    assert "CWE-79" in transcript
    assert result.claims == []


def test_long_bodies_can_be_read_and_searched_without_new_requests(world: World) -> None:
    def read(find: str, offset: int = 0) -> Step:
        return call("read_evidence", evidence_id=lambda seen: seen[0], offset=offset, find=find)

    hunter = ScriptedModel(
        get(world.lab.base), read("<title>"), read("absent"), read("", 6), finish()
    )

    world.hunt(hunter).run()

    assert "no match in the body" in hunter.transcript()
    assert "characters 6-" in hunter.transcript()
    assert len(world.lab.seen) == 1
