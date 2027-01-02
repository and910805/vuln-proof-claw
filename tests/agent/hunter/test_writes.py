"""PATCH, requests sent at the same moment, and the files a run may not read."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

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
from vuln_proof_claw.agent.hunter.gateway import (
    Capture,
    GatewayRefusedError,
    classify_request,
)
from vuln_proof_claw.agent.hunter.hunt import HuntReport, Verdict
from vuln_proof_claw.domain.autonomous import MissionBudget
from vuln_proof_claw.domain.enums import ActionState, FindingStatus
from vuln_proof_claw.evidence.persistence import PersistentEvidenceStore
from vuln_proof_claw.execution.http_capture import (
    HttpCaptureRequest,
    http_capture_evidence_bytes,
    parse_http_capture_evidence,
)
from vuln_proof_claw.persistence.models import ActionRecord, ApprovalRecord

JSON = "application/json"
POSTS = ("api_post_request",)
PATCHES = ("api_patch_request",)


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "writes.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _write(method: str, url: str, body: str, identity: str = "") -> Step:
    return call(
        "http_request",
        method=method,
        url=url,
        identity=identity,
        body_type="json",
        body=body,
        headers=[],
    )


def _together(url: str, *bodies: str) -> Step:
    return call(
        "send_together",
        method="POST",
        url=url,
        identity="",
        body_type="json",
        bodies=list(bodies),
        headers=[],
    )


def _states(world: World) -> list[str]:
    return list(world.session.scalars(select(ActionRecord.state).order_by(ActionRecord.id)))


# --- PATCH -----------------------------------------------------------------------------


@pytest.mark.parametrize("actions", [("exploit_attempt",), ("exploit_attempt", *POSTS)])
def test_an_older_approval_does_not_start_covering_patch(
    world: World, actions: tuple[str, ...]
) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=actions))

    with pytest.raises(GatewayRefusedError, match="preset_action_type_mismatch"):
        gateway.send("PATCH", f"{world.lab.base}/api/profile", content_type=JSON, body="{}")

    assert world.lab.patched == []


def test_patch_is_sent_and_stored_with_its_body(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=PATCHES))

    capture = gateway.send(
        "PATCH", f"{world.lab.base}/api/profile", content_type=JSON, body='{"role": "admin"}'
    )

    assert world.lab.patched == ['{"role": "admin"}']
    assert (capture.method, capture.request_body) == ("PATCH", '{"role": "admin"}')
    store = PersistentEvidenceStore(world.session)
    [record] = store.metadata_for_engagement(world.engagement_id)
    raw = store.read_raw(record.id)
    assert raw is not None
    assert parse_http_capture_evidence(raw, action_id=record.action_id).request.method == "PATCH"


@pytest.mark.parametrize(
    ("path", "body", "code"),
    [
        ("/api/deleteUser", "{}", "destructive_path_refused"),
        ("/api/profile", '{"action": "delete"}', "destructive_parameter_refused"),
        ("/api/profile", '{"new\\u0050assword": "x"}', "credential_change_refused"),
        ("/api/profile", '{"_method": "PUT"}', "method_override_refused"),
        ("/api/profile", "{", "body_not_readable"),
    ],
)
def test_patch_is_held_to_the_rules_of_post(path: str, body: str, code: str) -> None:
    with pytest.raises(GatewayRefusedError, match=code):
        classify_request(
            f"https://a.example:443{path}", "", method="PATCH", content_type=JSON, body=body
        )


@pytest.mark.parametrize(
    ("body", "allowed"),
    [
        ('{"__proto__": {"probe77": "x"}}', True),
        ('{"constructor": {"prototype": {"probe77": "x"}}}', True),
        ('{"toString": "x"}', True),
        ('{"__proto__": {"toString": "x"}}', False),
        ('{"a": {"__proto__": {"hasOwnProperty": "x"}}}', False),
        ('{"constructor": {"prototype": {"valueOf": "x"}}}', False),
        ('{"__proto__.toString": "x"}', False),
    ],
)
def test_a_shared_object_is_probed_without_breaking_it(body: str, allowed: bool) -> None:
    def classify() -> str:
        return classify_request(
            "https://a.example:443/api/x", "", method="POST", content_type=JSON, body=body
        )

    if allowed:
        assert classify() == "api_post_request"
        return
    with pytest.raises(GatewayRefusedError, match="built_in_overwrite_refused"):
        classify()


def test_a_claim_names_the_request_it_depends_on(world: World) -> None:
    url, body = f"{world.lab.base}/api/profile", '{"role": "admin"}'
    steps = (get(url), _write("PATCH", url, body), get(url))
    hunter = ScriptedModel(
        *steps,
        report(2, 0, "role=admin", setup_evidence_ids=lambda seen: [seen[1]]),
        finish(),
    )
    undo = _write("PATCH", url, '{"role": "user"}')
    verifier = ScriptedModel(undo, *steps, verdict("confirmed", 3, 1, "role=admin"))
    preset = world.preset(actions=PATCHES)

    result = world.hunt(hunter, verifier=verifier, preset_id=preset).run()

    [claim] = result.claims
    assert claim.verdict is Verdict.CONFIRMED
    opening = verifier.requests[0][0]["content"]
    assert "Requests sent first" in opening
    assert opening.index(f"Its body: {body}") < opening.index("Request: GET")
    assert len(claim.finding.evidence_ids) == 2


def test_setup_must_be_real_and_cannot_be_the_control(world: World) -> None:
    url = f"{world.lab.base}/api/orders?id="
    hunter = ScriptedModel(
        get(f"{url}1"),
        get(f"{url}2"),
        report(1, 0, '"owner": "bob"', setup_evidence_ids=["invented"]),
        report(1, 0, '"owner": "bob"', setup_evidence_ids=lambda seen: [seen[0]]),
        finish(),
    )

    result = world.hunt(hunter).run()

    assert result.claims == []
    assert "'invented' was not captured by you" in hunter.transcript()
    assert "cannot also be the control" in hunter.transcript()


# --- Requests sent together ------------------------------------------------------------


def test_requests_sent_together_overlap_at_the_target(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=POSTS))
    url = f"{world.lab.base}/api/coupon"

    results = gateway.send_together("POST", url, bodies=["{}"] * 4, content_type=JSON)

    # The lab waits inside the handler until all four have arrived.
    assert world.lab.most_at_once == 4
    captures = [item for item in results if isinstance(item, Capture)]
    assert sum("redeemed" in item.body for item in captures) == 4
    assert len({item.evidence_id for item in captures}) == 4
    assert [item.burst.rpartition(":")[2] for item in captures] == ["1/4", "2/4", "3/4", "4/4"]
    approvals = world.session.scalars(select(ApprovalRecord)).all()
    assert [item.consumed_executions for item in approvals] == [1] * 4
    assert PersistentEvidenceStore(world.session).verify_engagement(world.engagement_id).valid


def test_one_refusal_stops_all_of_them(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=POSTS))
    bodies = ["{}", '{"action": "delete"}']

    with pytest.raises(GatewayRefusedError, match="destructive_parameter_refused"):
        gateway.send_together(
            "POST", f"{world.lab.base}/api/coupon", bodies=bodies, content_type=JSON
        )

    assert world.lab.posted == []


def test_without_an_approval_none_is_sent_and_none_is_left_waiting(world: World) -> None:
    gateway = world.gateway()

    # Each of these alone would be an ordinary read that needs no approval.
    with pytest.raises(GatewayRefusedError, match="approval_required"):
        gateway.send_together("GET", f"{world.lab.base}/api/orders?id=1", bodies=["", "", ""])

    assert world.lab.seen == []
    assert _states(world) == [ActionState.CANCELLED.value] * 3


@pytest.mark.parametrize(("size", "code"), [(1, "size"), (11, "size"), (6, "rate")])
def test_the_number_of_requests_is_bounded(tmp_path: Path, size: int, code: str) -> None:
    engine = next(build_engine(tmp_path / "bound.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        slow = World(session, lab, budget=MissionBudget(requests_per_minute_per_domain=5))
        gateway = slow.gateway(preset_id=slow.preset())
        with pytest.raises(GatewayRefusedError, match=code):
            gateway.send_together("GET", lab.base, bodies=[""] * size)
        assert lab.seen == []
    engine.dispose()


def test_they_wait_for_room_and_never_pass_the_total(tmp_path: Path) -> None:
    engine = next(build_engine(tmp_path / "room.db"))
    with running_lab() as lab, session_factory(engine)() as session:
        budget = MissionBudget(requests_per_minute_per_domain=5, requests_per_hour=8)
        slow = World(session, lab, budget=budget)
        now = slow.clock.now()
        slow.clock.offset -= now - now.replace(minute=10, second=0)
        gateway = slow.gateway(preset_id=slow.preset())
        for _ in range(3):
            gateway.send("GET", lab.base)
        assert slow.clock.slept == 0
        gateway.send_together("GET", lab.base, bodies=[""] * 3)
        assert slow.clock.slept > 0
        with pytest.raises(GatewayRefusedError, match="burst_exceeds_budget"):
            gateway.send_together("GET", lab.base, bodies=[""] * 3)
        assert len(lab.seen) == 6
        assert _states(slow)[-3:] == [ActionState.CANCELLED.value] * 3
    engine.dispose()


def test_if_one_cannot_connect_none_is_sent(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=POSTS))
    transport = gateway._coordinator._transport
    real, made = transport._connection_factory, []  # type: ignore[attr-defined]

    def factory(*args: object) -> object:
        connection = real(*args)
        made.append(connection)
        if len(made) == 2:

            def refuse() -> None:
                raise OSError("down")

            connection.connect = refuse
        return connection

    monkeypatch.setattr(transport, "_connection_factory", factory)
    with pytest.raises(GatewayRefusedError):
        gateway.send_together(
            "POST", f"{world.lab.base}/api/coupon", bodies=["{}"] * 3, content_type=JSON
        )

    assert world.lab.posted == []
    assert _states(world) == [ActionState.FAILED.value] * 3


def test_a_race_has_to_be_repeated_as_a_race(world: World) -> None:
    url = f"{world.lab.base}/api/coupon"
    again = '{"again": 1}'
    hunter = ScriptedModel(
        _together(url, "{}", "{}"),
        _write("POST", url, "{}"),
        report(1, 2, "coupon redeemed"),
        finish(),
    )
    verifier = ScriptedModel(
        _write("POST", url, again),
        _write("POST", url, "{}"),
        verdict("confirmed", 0, 1, "coupon redeemed"),
        _together(url, '{"again": 2}', '{"again": 2}'),
        verdict("confirmed", 3, 1, "coupon redeemed"),
    )
    preset = world.preset(actions=POSTS)

    result = world.hunt(hunter, verifier=verifier, preset_id=preset).run()

    assert "use send_together" in str(verifier.requests[3])
    assert "2 of these were sent at the same moment" in verifier.requests[0][0]["content"]
    assert [claim.verdict for claim in result.claims] == [Verdict.CONFIRMED]
    assert result.as_document()["claims"][0]["sent_together"] == 2  # type: ignore[index]


def _race_then(world: World, *steps: Step) -> tuple[HuntReport, ScriptedModel]:
    """A race is claimed, and the verifier finds the coupon already used."""
    url = f"{world.lab.base}/api/coupon"
    hunter = ScriptedModel(
        _together(url, "{}", "{}"),
        _write("POST", url, "{}"),
        report(1, 2, "coupon redeemed"),
        finish(),
    )
    verifier = ScriptedModel(_together(url, "{}", "{}"), *steps)
    hunt = world.hunt(hunter, verifier=verifier, preset_id=world.preset(actions=POSTS))
    return hunt.run(), verifier


def test_a_claim_that_nobody_can_repeat_says_so_and_shows_what_was_recorded(world: World) -> None:
    result, _verifier = _race_then(
        world, verdict("insufficient", 0, None, "already used", because="used_up")
    )

    (claim,) = result.claims
    document: Any = result.as_document()["claims"]
    assert claim.verdict is Verdict.INSUFFICIENT
    assert claim.finding.status is FindingStatus.NEEDS_MANUAL_REVIEW
    assert document[0]["used_up"] is True
    assert len(claim.verifier_evidence_ids) == 1
    assert [line.count("(sent together): HTTP 200") for line in document[0]["recorded"]] == [1, 1]


@pytest.mark.parametrize(
    ("given", "answer"),
    [
        (verdict("refuted", 0, None, "already used", because="used_up"), "'insufficient' only"),
        (verdict("insufficient", None, None, because="used_up"), "captured yourself that shows it"),
        (verdict("insufficient", 0, None, "0 left", because="used_up"), "captured yourself that"),
    ],
)
def test_used_up_has_to_be_shown_by_the_verifiers_own_response(
    world: World, given: Step, answer: str
) -> None:
    unsettled = verdict("insufficient", None, None, because="other")
    result, verifier = _race_then(world, given, unsettled)

    assert answer in str(verifier.requests[2])
    assert not result.claims[0].used_up
    assert result.as_document()["claims"][0]["recorded"] == []  # type: ignore[index]


def test_evidence_of_a_burst_survives_a_round_trip(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset())
    gateway.send_together("GET", world.lab.base, bodies=["", ""])
    store = PersistentEvidenceStore(world.session)

    for record in store.metadata_for_engagement(world.engagement_id):
        raw = store.read_raw(record.id)
        assert raw is not None
        parsed = parse_http_capture_evidence(raw, action_id=record.action_id)
        assert isinstance(parsed.request, HttpCaptureRequest)
        assert parsed.request.burst.endswith("/2")
        assert http_capture_evidence_bytes(parsed.request, parsed.response) == raw


# --- Files of the application itself ---------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        "f=..%2F..%2Fsrc%2Fapp%2Froute.ts",
        "f=%252e%252e%252fpackage.json",
        "f=%2Fapp%2Fserver%2Findex.js",
        "u=file:%2F%2F%2Fapp%2Fmain.py",
        "e=require(%27fs%27).readFileSync(%27app%2Froute.ts%27)",
    ],
)
def test_source_is_not_read_when_the_operator_says_so(world: World, query: str) -> None:
    url = f"{world.lab.base}/search?{query}"
    preset = world.preset()

    with pytest.raises(GatewayRefusedError, match="source_code_refused"):
        world.gateway(preset_id=preset, refuse_source=True).send("GET", url)
    assert world.lab.seen == []

    world.gateway(preset_id=preset).send("GET", url)
    assert len(world.lab.seen) == 1


@pytest.mark.parametrize(
    "path",
    [
        "/search?f=..%2F..%2Fetc%2Fpasswd",
        "/search?f=%2Fproc%2Fself%2Fenviron",
        "/assets/app.js",
        "/assets/app.js.map",
        "/search?q=%3Cscript+src=https:%2F%2Fx.test%2Fa.js%3E",
    ],
)
def test_public_files_and_system_files_stay_reachable(world: World, path: str) -> None:
    gateway = world.gateway(preset_id=world.preset(), refuse_source=True)

    gateway.send("GET", f"{world.lab.base}{path}")

    assert len(world.lab.seen) == 1


def test_both_roles_are_told_not_to_read_source(world: World) -> None:
    url = f"{world.lab.base}/api/orders?id="
    hunter = ScriptedModel(
        get(f"{url}1"), get(f"{url}2"), report(1, 0, '"owner": "bob"'), finish()
    )
    verifier = ScriptedModel(verdict("insufficient", None, None))

    world.hunt(hunter, verifier=verifier, no_source=True).run()

    for model in (hunter, verifier):
        assert "Test from the outside only" in model.requests[0][0]["content"]
