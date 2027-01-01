"""Failed logins, new accounts, uploaded files, and the account kept back for the verifier."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest

from tests.agent.hunter.support import (
    PASSWORDS,
    ScriptedModel,
    World,
    finish,
    get,
    report,
    running_lab,
    verdict,
)
from tests.agent.support import build_engine, session_factory
from vuln_proof_claw.agent.hunter import tools
from vuln_proof_claw.agent.hunter.gateway import (
    GatewayRefusedError,
    Upload,
    classify_request,
)
from vuln_proof_claw.agent.hunter.hunt import Verdict
from vuln_proof_claw.agent.hunter.identities import NEW_PASSWORD
from vuln_proof_claw.config.identities import IdentityBundle
from vuln_proof_claw.execution.http_capture import MULTIPART_TYPE

LOGIN_TESTS = ("password_test",)
UPLOADS = ("file_upload",)
SIGNUPS = ("account_signup",)


@pytest.fixture
def world(tmp_path: Path) -> Generator[World, None, None]:
    engines = build_engine(tmp_path / "accounts.db")
    engine = next(engines)
    with running_lab() as lab, session_factory(engine)() as session:
        yield World(session, lab)
    next(engines, None)


def _body(world: World, path: str = "/login") -> str:
    return next(text for address, text in world.lab.posted if address == path)


def _upload(**overrides: object) -> str:
    given: dict[str, object] = {
        "field": "file",
        "filename": "note.txt",
        "type": "text/plain",
        "content": "lab marker 7741",
        "fields": {},
    }
    return json.dumps({**given, **overrides})


def test_a_failed_login_sends_the_real_name_and_a_password_of_ours(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(preset_id=world.preset(actions=LOGIN_TESTS), identities=identities)

    capture = gateway.try_login("alice")

    sent = json.loads(_body(world))
    assert capture.status_code == 403
    assert sent["user"] == "alice"
    assert sent["pass"] not in PASSWORDS.values()
    # Neither the model nor the evidence ever holds either password.
    assert "{{wrong-password}}" in capture.request_body
    assert sent["pass"] not in capture.request_body


def test_an_account_of_ours_can_log_in_again_straight_after(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(preset_id=world.preset(actions=LOGIN_TESTS), identities=identities)

    gateway.try_login("alice")

    assert identities.logins["alice"] == 1
    assert gateway.send("GET", f"{world.lab.base}/home", identity="alice").status_code == 200


def test_an_address_that_belongs_to_nobody_is_used_for_the_comparison(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=LOGIN_TESTS), identities=world.identities()
    )

    gateway.try_login("")

    sent = json.loads(_body(world))
    assert sent["user"].endswith("@example.com")
    assert sent["user"] not in PASSWORDS


def test_only_a_few_failed_logins_are_ever_sent(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=LOGIN_TESTS), identities=world.identities()
    )
    gateway.try_login("alice")
    gateway.try_login("alice")

    with pytest.raises(GatewayRefusedError, match="login_test_limit_reached"):
        gateway.try_login("alice")
    assert len([1 for address, _ in world.lab.posted if address == "/login"]) == 4


def test_a_failed_login_needs_its_own_approval(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=("exploit_attempt", "api_post_request")),
        identities=world.identities(),
    )

    with pytest.raises(GatewayRefusedError, match="preset_action_type_mismatch"):
        gateway.try_login("alice")
    assert not [1 for address, _ in world.lab.posted if address == "/login"]


def test_nobody_elses_account_is_tried(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=LOGIN_TESTS), identities=world.identities()
    )

    with pytest.raises(GatewayRefusedError, match="unknown_identity"):
        gateway.try_login("carol")


@pytest.mark.parametrize(
    ("overrides", "refused"),
    [
        ({"filename": "shell.php"}, "runnable_upload_refused"),
        ({"filename": "shell.php.png"}, "runnable_upload_refused"),
        ({"filename": "note.txt%00.jsp"}, "runnable_upload_refused"),
        ({"filename": "../note.txt"}, "runnable_upload_refused"),
        ({"filename": ".htaccess"}, "runnable_upload_refused"),
        ({"content": "<?php echo 1; ?>"}, "runnable_upload_refused"),
        ({"filename": 'a".txt'}, "body_not_readable"),
    ],
)
def test_a_file_the_server_might_run_is_never_uploaded(
    overrides: dict[str, object], refused: str
) -> None:
    given = json.loads(_upload(**overrides))
    upload = Upload(
        given["field"], given["filename"], given["type"], given["content"], fields=()
    )
    with pytest.raises(GatewayRefusedError, match=refused):
        classify_request(
            "https://a.example:443/upload",
            "",
            method="POST",
            content_type=MULTIPART_TYPE,
            body=upload.rendered(),
        )


@pytest.mark.parametrize(
    "overrides",
    [{}, {"filename": "note.svg", "type": "image/svg+xml", "content": "<svg>marker</svg>"}],
)
def test_a_harmless_file_is_uploaded_and_counted_as_one(
    world: World, overrides: dict[str, object]
) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=UPLOADS))

    reply = tools.http_request(
        gateway,
        {
            "method": "POST",
            "url": f"{world.lab.base}/upload",
            "identity": "",
            "body_type": "upload",
            "body": _upload(**overrides),
            "headers": [],
        },
    )

    assert not reply.is_error
    name = json.loads(_upload(**overrides))["filename"]
    assert f"stored /files/{name}" in reply.text
    assert f'filename="{name}"' in _body(world, "/upload")


def test_an_upload_must_be_described_completely(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=UPLOADS))

    with pytest.raises(tools.ToolInputError, match="an upload needs"):
        tools.http_request(
            gateway,
            {
                "method": "POST",
                "url": f"{world.lab.base}/upload",
                "identity": "",
                "body_type": "upload",
                "body": '{"filename": "note.txt"}',
                "headers": [],
            },
        )


def test_a_new_account_may_be_given_a_password_nobody_here_chose(world: World) -> None:
    gateway = world.gateway(preset_id=world.preset(actions=SIGNUPS))

    capture = gateway.send(
        "POST",
        f"{world.lab.base}/signup",
        content_type="application/json",
        body=json.dumps({"email": "new-7741@example.com", "password": NEW_PASSWORD}),
    )

    sent = json.loads(_body(world, "/signup"))
    assert capture.status_code == 201
    assert sent["password"] not in {NEW_PASSWORD, *PASSWORDS.values()}
    assert len(sent["password"]) > len(NEW_PASSWORD)
    # What was sent is neither stored nor shown back to the model.
    assert NEW_PASSWORD in capture.request_body
    assert sent["password"] not in capture.body


@pytest.mark.parametrize(
    ("path", "password", "refused"),
    [
        # A password the model chose, even where an account is created.
        ("/signup", "chosen-by-the-model", "credential_change_refused"),
        ("/api/users/1/password", NEW_PASSWORD, "credential_change_refused"),
        ("/profile/change-password", NEW_PASSWORD, "credential_change_refused"),
        # "reset" takes away the owner's own access, whatever else the request carries.
        ("/account/reset-password", NEW_PASSWORD, "destructive_path_refused"),
    ],
)
def test_every_other_request_carrying_a_password_is_still_refused(
    path: str, password: str, refused: str
) -> None:
    with pytest.raises(GatewayRefusedError, match=refused):
        classify_request(
            f"https://a.example:443{path}",
            "",
            method="POST",
            content_type="application/json",
            body=json.dumps({"email": "a@example.com", "password": password}),
        )


def test_signing_up_is_its_own_kind_of_action() -> None:
    kind = classify_request(
        "https://a.example:443/api/signup/complete",
        "",
        method="POST",
        content_type="application/json",
        body=json.dumps({"email": "a@example.com", "password": NEW_PASSWORD}),
    )

    assert kind == "account_signup"


def test_an_account_of_ours_is_never_used_to_make_another(world: World) -> None:
    gateway = world.gateway(
        preset_id=world.preset(actions=SIGNUPS), identities=world.identities()
    )

    with pytest.raises(GatewayRefusedError, match="credential_change_refused"):
        gateway.send(
            "POST",
            f"{world.lab.base}/signup",
            identity="alice",
            content_type="application/json",
            body=json.dumps({"email": "new@example.com", "password": NEW_PASSWORD}),
        )


def test_a_stand_in_account_must_name_an_ordinary_one() -> None:
    with pytest.raises(ValueError, match="must stand in for another ordinary account"):
        IdentityBundle.model_validate(
            {
                "base_url": "https://a.example",
                "login": {"path": "/login", "body": '{"u": "{username}", "p": "{password}"}'},
                "identities": [
                    {
                        "name": "spare",
                        "credentials": {"username": "s", "password": "p"},
                        "stands_in_for": "nobody",
                    }
                ],
            }
        )


def test_the_hunter_is_not_told_about_the_stand_in(world: World) -> None:
    identities = world.identities(stand_ins={"spare": "alice"})
    gateway = world.gateway(identities=identities, role="hunter")

    assert "spare" not in "\n".join(identities.describe())
    with pytest.raises(GatewayRefusedError, match="unknown_identity"):
        gateway.send("GET", f"{world.lab.base}/home", identity="spare")


def test_the_verifier_may_use_the_stand_in_for_the_account_it_replaces(world: World) -> None:
    identities = world.identities(stand_ins={"spare": "alice"})
    note = "private note of bob"
    hunt = world.hunt(
        ScriptedModel(
            get(f"{world.lab.base}/api/private/bob", "alice"),
            report(0, None, note, severity="medium"),
            finish(),
        ),
        verifier=ScriptedModel(
            get(f"{world.lab.base}/api/private/bob", "spare"),
            verdict("confirmed", 0, None, note),
        ),
        identities=identities,
    )

    report_made = hunt.run()

    assert [claim.verdict for claim in report_made.claims] == [Verdict.CONFIRMED]
    assert report_made.identities["spare"] == "ok"


def test_a_new_session_may_be_taken_when_an_account_has_changed(world: World) -> None:
    identities = world.identities()
    gateway = world.gateway(identities=identities)
    gateway.log_in("alice")
    first = gateway.send("GET", f"{world.lab.base}/whoami", identity="alice")

    reply = tools.log_in_again(gateway, {"identity": "alice"})
    second = gateway.send("GET", f"{world.lab.base}/whoami", identity="alice")

    assert "alice has a new session" in reply.text
    assert first.status_code == second.status_code == 200
    assert identities.logins["alice"] == 2


def test_a_new_session_is_refused_for_an_account_we_do_not_have(world: World) -> None:
    gateway = world.gateway(identities=world.identities())

    reply = tools.log_in_again(gateway, {"identity": "carol"})

    assert reply.is_error
    assert "unknown_identity" in reply.text


def test_the_model_is_told_which_kinds_of_request_the_approval_covers(world: World) -> None:
    model = ScriptedModel(finish())
    world.hunt(
        model,
        identities=world.identities(),
        preset_id=world.preset(actions=(*UPLOADS, *SIGNUPS, *LOGIN_TESTS)),
    ).run()

    opening = str(model.requests[0])
    assert "file upload" in opening
    assert "sign-up with a new password" in opening
    assert "try_login" in opening


def test_an_account_kept_back_still_has_to_work(world: World) -> None:
    identities = world.identities(stand_ins={"spare": "alice"})
    gateway = world.gateway(identities=identities, role="verifier-1")
    gateway.log_in("spare")

    capture = gateway.send("GET", f"{world.lab.base}/home", identity="spare")

    assert capture.status_code == 200
    assert "home of alice" in capture.body
