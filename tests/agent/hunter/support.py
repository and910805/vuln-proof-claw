"""A real local target and a scripted model.

Requests, policy, approvals, and evidence are genuine in these tests: they go over a
socket to the server below. Only the model is replaced, by a script of its turns.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from time import sleep
from typing import Any
from urllib.parse import parse_qs, urlsplit

from sqlalchemy.orm import Session

from tests.agent.support import seed_mission
from vuln_proof_claw.agent.hunter.gateway import TargetGateway
from vuln_proof_claw.agent.hunter.hunt import Hunt, HuntConfig
from vuln_proof_claw.agent.hunter.identities import HuntIdentities, IdentityTransport
from vuln_proof_claw.agent.hunter.llm import (
    ModelCallError,
    ModelTurn,
    ToolCall,
    ToolSpec,
    priced_usage,
)
from vuln_proof_claw.agent.hunter.pages import PageBrowser
from vuln_proof_claw.config.identities import IdentityBundle, resolve_credentials
from vuln_proof_claw.domain.autonomous import Mission, MissionBudget
from vuln_proof_claw.domain.enums import RiskLevel
from vuln_proof_claw.domain.identifiers import EngagementId, ProjectId, new_identifier
from vuln_proof_claw.domain.models import Engagement, Project
from vuln_proof_claw.persistence.models import ApprovalPresetRecord
from vuln_proof_claw.persistence.repositories import (
    EngagementRepository,
    ProjectRepository,
    ScopeRepository,
)
from vuln_proof_claw.policy.scope import EngagementScope

#: A checksum-valid number from the scheme's own published example.
EXAMPLE_ID = "A123456789"
MODEL_NAME = "claude-opus-5-6"
_EVIDENCE_ID = re.compile(r"evidence_id: (\S+)")


#: The lab's accounts. Test values that exist only inside the server below.
PASSWORDS = {"alice": "alice-lab-value", "bob": "bob-lab-value"}
#: A key in the shape AWS publishes in its own documentation.
EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"
#: Who may use the lab's second login: a vendor default, and an account /leak gives away.
STAFF = {"admin": "admin", "ops": "ops-lab-value"}


def bearer_claims(header: str) -> dict[str, Any]:
    """Read a bearer token's claims without checking its signature, as a weak target does."""
    parts = header.removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return {}
    return claims if isinstance(claims, dict) else {}


class _Lab(BaseHTTPRequestHandler):
    def _user(self) -> str | None:
        found = re.search(r"sid=([\w-]+)", self.headers.get("Cookie", ""))
        sessions: dict[str, str] = self.server.sessions  # type: ignore[attr-defined]
        return sessions.get(found.group(1)) if found else None

    def _reply(
        self,
        status: int,
        body: str,
        *headers: tuple[str, str],
        kind: str = "text/html; charset=utf-8",
    ) -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _broken(self) -> bool:
        """Answer as an application does whose database calls all fail."""
        if not self.server.broken or self.path == "/":  # type: ignore[attr-defined]
            return False
        self._reply(500, "")
        return True

    def do_POST(self) -> None:
        text = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        self.server.posted.append((self.path, text))  # type: ignore[attr-defined]
        if self._broken():
            return
        if self.path == "/api/fragile":
            self.server.broken = True  # type: ignore[attr-defined]
            self._reply(200, "imported")
            return
        if self.path == "/login":
            given = json.loads(text)
            if PASSWORDS.get(given["user"]) != given["pass"]:
                self._reply(403, "denied")
                return
            token = f"sess-{new_identifier()}"
            self.server.sessions[token] = given["user"]  # type: ignore[attr-defined]
            self._reply(200, "welcome", ("Set-Cookie", f"sid={token}; Path=/; HttpOnly"))
        elif self.path == "/staff/login":
            self._staff_login(text)
        elif self.path == "/api/coupon":
            self._redeem(text)
        elif self.path == "/signup":
            self._reply(201, f"account created: {text[:200]}")
        elif self.path == "/upload":
            name = re.search(r'filename="([^"]*)"', text)
            self._reply(200, f"stored /files/{name.group(1) if name else 'nothing'}")
        elif self.path == "/api/find":
            self._reply(200, f"found for {self._user() or 'guest'}: {text}")
        else:
            self._reply(401, "log in first")

    def _staff_login(self, text: str) -> None:
        """Log staff in. Everybody gets a cookie, so a cookie alone proves nothing."""
        given = {name: values[0] for name, values in parse_qs(text).items()}
        token = f"sess-{new_identifier()}"
        cookie = ("Set-Cookie", f"sid={token}; Path=/; HttpOnly")
        if STAFF.get(given.get("user", "")) != given.get("pass"):
            self._reply(200, "wrong name or password", cookie)
            return
        self.server.sessions[token] = f"staff:{given['user']}"  # type: ignore[attr-defined]
        self._reply(302, "", ("Location", "/staff"), cookie)

    def _redeem(self, text: str) -> None:
        """Redeem one coupon per body, with a gap between the check and the write."""
        server: Any = self.server
        with server.lock:
            server.at_once += 1
            server.most_at_once = max(server.most_at_once, server.at_once)
            used = text in server.redeemed
        # Overlapping requests all get past the check before any of them writes.
        sleep(0.3)
        with server.lock:
            server.redeemed.add(text)
            server.at_once -= 1
        self._reply(200, "already used" if used else "coupon redeemed")

    def do_PATCH(self) -> None:
        text = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        server: Any = self.server
        server.patched.append(text)
        # The weakness: every field is written, whoever sends it.
        server.profile.update(json.loads(text))
        self._reply(200, "saved")

    def _account(self, path: str) -> bool:  # noqa: PLR0912 - one branch per page
        """Answer the pages that need a session. Return whether this was one."""
        user = self._user()
        if path.startswith("/api/private/"):
            # The weakness: any account may read any other account's object.
            owner = path.rsplit("/", 1)[1]
            if user is None:
                self._reply(401, "log in first")
            else:
                self._reply(200, f"private note of {owner}")
        elif path == "/whoami":
            cookie = self.headers.get("Cookie", "")
            fresh = f"sess-{new_identifier()}"
            if user is not None:
                self.server.sessions[fresh] = user  # type: ignore[attr-defined]
            secret = PASSWORDS.get(user or "", "")
            self._reply(
                200,
                f"user={user} cookie={cookie} password={secret} jwt=eyJhbGciOiJI.eyJzdWIiOiIx."
                "c2lnbmF0dXJlLXZhbHVlLTAx",
                ("Set-Cookie", f"sid={fresh}; Path=/"),
            )
        elif path == "/admin":
            # The weakness: the token's claims are read, its signature never checked.
            claims = bearer_claims(self.headers.get("Authorization", ""))
            if claims.get("role") == "admin":
                self._reply(200, "every account, as an administrator sees them")
            else:
                self._reply(401, "administrators only")
        elif path == "/staff":
            if (user or "").startswith("staff:"):
                self._reply(200, f"every order, for {user}")
            else:
                self._reply(403, "staff only")
        elif path == "/home":
            if user is None:
                self._reply(302, "", ("Location", "/login"))
            else:
                self._reply(200, f"home of {user}")
        else:
            return False
        return True

    def do_GET(self) -> None:  # noqa: PLR0912 - one branch per page the lab serves
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.server.seen.append(self.path)  # type: ignore[attr-defined]
        self.server.headers_seen.append(dict(self.headers.items()))  # type: ignore[attr-defined]
        if self._broken():
            return
        if self._account(parts.path):
            return
        status, body = 200, "<html><title>Shop</title><a href='/api/orders?id=1'></a></html>"
        extra: tuple[tuple[str, str], ...] = ()
        if parts.path == "/api/orders":
            owner = {"1": "alice", "2": "bob"}.get(query.get("id", [""])[0], "nobody")
            body = f'{{"owner": "{owner}", "national_id": "{EXAMPLE_ID}"}}'
            # The weakness: whoever asks is told they may read it, credentials and all.
            origin = self.headers.get("Origin")
            if origin:
                extra = (
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                )
        elif parts.path == "/env":
            body = f"DATABASE_URL=postgres://app:lab@db/shop\nAWS_KEY={EXAMPLE_KEY}\n"
        elif parts.path == "/leak":
            body = "backup job: ops / ops-lab-value"
        elif parts.path == "/js":
            body = "<title>js</title><script src='/app.js'></script>"
        elif parts.path == "/app.js":
            body = f"const apiKey = \"{EXAMPLE_KEY}\";"
            self._reply(status, body, kind="application/javascript")
            return
        elif parts.path == "/app.js.map":
            self._reply(
                200,
                '{"version": 3, "sources": ["app.ts"], "sourcesContent": ["const x = 1;"]}',
                kind="application/json",
            )
            return
        elif parts.path == "/goto":
            self._reply(302, "", ("Location", query.get("next", [""])[0]))
            return
        elif parts.path == "/api/profile":
            body = f"role={self.server.profile['role']}"  # type: ignore[attr-defined]
        elif parts.path == "/xss":
            body = f"<title>x</title><p>{query.get('q', [''])[0]}</p>"
        elif parts.path == "/app":
            body = (
                "<title>app</title><p id=p></p><script>"
                "p.textContent = 'hash ' + decodeURIComponent(location.hash);"
                "fetch('/api/orders?id=2').then(r => r.text()).then(t => p.append(t));"
                "fetch('/api/private/bob').then(r => r.text()).then(t => p.append(t));"
                "fetch('/api/find', {method: 'POST', body: 'x'}).catch(() => 0);"
                "fetch('/account/logout').catch(() => 0); fetch('/api/deleteAll').catch(() => 0);"
                "fetch('http://127.0.0.2:1/out').catch(() => 0);"
                "</script>"
            )
        elif parts.path == "/late":
            body = (
                "<p id=p>waiting</p><script>fetch('/api/late').then(r => r.text())"
                ".then(t => document.getElementById('p').append(t));</script>"
            )
        elif parts.path == "/api/late":
            sleep(4)
            body = "the late answer"
        elif parts.path == "/host":
            body = f"<link href='//{self.headers.get('X-Forwarded-Host', 'shop.test')}/a.css'>"
        elif parts.path == "/search":
            term = query.get("q", [""])[0]
            broken = "'" in term
            status = 500 if broken else 200
            body = f"SQL syntax error near {term}" if broken else "no results"
        self._reply(status, body, *extra)

    def do_HEAD(self) -> None:
        self.do_GET()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class Lab:
    def __init__(self, server: ThreadingHTTPServer) -> None:
        self.port = server.server_port
        self.base = f"http://127.0.0.1:{self.port}"
        self.seen: list[str] = server.seen  # type: ignore[attr-defined]
        self.headers_seen: list[dict[str, str]] = server.headers_seen  # type: ignore[attr-defined]
        self.posted: list[tuple[str, str]] = server.posted  # type: ignore[attr-defined]
        self.sessions: dict[str, str] = server.sessions  # type: ignore[attr-defined]
        self.patched: list[str] = server.patched  # type: ignore[attr-defined]
        self._server: Any = server

    def repair(self) -> None:
        self._server.broken = False

    @property
    def most_at_once(self) -> int:
        return int(self._server.most_at_once)


@contextmanager
def running_lab() -> Generator[Lab, None, None]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    server.seen = []  # type: ignore[attr-defined]
    server.headers_seen = []  # type: ignore[attr-defined]
    server.posted = []  # type: ignore[attr-defined]
    server.sessions = {}  # type: ignore[attr-defined]
    server.patched = []  # type: ignore[attr-defined]
    server.broken = False  # type: ignore[attr-defined]
    server.profile = {"role": "user"}  # type: ignore[attr-defined]
    server.lock = Lock()  # type: ignore[attr-defined]
    server.redeemed = set()  # type: ignore[attr-defined]
    server.at_once = server.most_at_once = 0  # type: ignore[attr-defined]
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield Lab(server)
    finally:
        server.shutdown()
        server.server_close()


class Clock:
    """Real time by default; ``sleep`` moves it forward instead of waiting."""

    def __init__(self) -> None:
        self.offset = timedelta()
        self.slept = 0.0

    def now(self) -> datetime:
        return datetime.now(UTC) + self.offset

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.offset += timedelta(seconds=seconds)


class World:
    """A mission authorised against the local lab."""

    def __init__(
        self,
        session: Session,
        lab: Lab,
        *,
        maximum_risk: RiskLevel = RiskLevel.L2,
        budget: MissionBudget | None = None,
    ) -> None:
        self.session = session
        self.lab = lab
        self.clock = Clock()
        now = datetime.now(UTC)
        start, end = now - timedelta(days=1), now + timedelta(days=1)
        project = Project(name="Lab", created_at=start)
        ProjectRepository(session).add(project)
        engagement = Engagement(
            project_id=ProjectId(project.id),
            name="lab",
            starts_at=start,
            ends_at=end,
            maximum_risk=maximum_risk,
            auto_execute_l1=True,
            created_at=start,
        )
        EngagementRepository(session).add(engagement)
        self.engagement_id = EngagementId(engagement.id)
        self.scope = EngagementScope.create(
            allowed_cidrs=("127.0.0.1/32",),
            allowed_ports=(lab.port,),
            allowed_schemes=("http",),
            allowed_paths=("/",),
            valid_from=start,
            valid_until=end,
        )
        ScopeRepository(session).add(self.engagement_id, self.scope)
        self.mission: Mission = seed_mission(
            session,
            self.engagement_id,
            created_at=start,
            budget=budget or MissionBudget(requests_per_minute_per_domain=100),
        )
        session.commit()

    def preset(
        self,
        *,
        prefix: str = "/",
        maximum_risk: str = "L2",
        actions: tuple[str, ...] = ("exploit_attempt",),
    ) -> str:
        identifier = new_identifier()
        self.session.add(
            ApprovalPresetRecord(
                id=identifier,
                engagement_id=self.engagement_id,
                name=f"lab-{identifier}",
                action_types=list(actions),
                target_prefixes=[f"{self.lab.base}{prefix}"],
                maximum_risk=maximum_risk,
                approval_ttl_seconds=300,
                enabled=True,
                created_by="approver@example.com",
                created_at=datetime.now(UTC),
            )
        )
        self.session.commit()
        return identifier

    def identities(
        self, stand_ins: dict[str, str] | None = None, **passwords: str
    ) -> HuntIdentities:
        accounts = {**PASSWORDS, **passwords}
        described: list[dict[str, Any]] = [
            {
                "name": name,
                "credentials": {"username": name, "password": value},
                "owns": [f"/api/private/{name}"],
            }
            for name, value in accounts.items()
        ]
        for spare, name in (stand_ins or {}).items():
            described.append(
                {
                    "name": spare,
                    "credentials": {"username": name, "password": accounts[name]},
                    "stands_in_for": name,
                }
            )
        bundle = IdentityBundle.model_validate(
            {
                "base_url": self.lab.base,
                "login": {
                    "path": "/login",
                    "body": '{"user": "{username}", "pass": "{password}"}',
                    "session_cookies": ["sid"],
                },
                "identities": described,
            }
        )
        return HuntIdentities(self.scope, bundle, resolve_credentials(bundle)[0])

    def gateway(
        self,
        *,
        preset_id: str | None = None,
        identities: HuntIdentities | None = None,
        browser: PageBrowser | None = None,
        refuse_source: bool = False,
        role: str = "test",
    ) -> TargetGateway:
        return TargetGateway(
            self.session,
            self.mission.id,
            IdentityTransport(self.scope, identities),
            run_id=new_identifier(),
            role=role,
            refuse_source=refuse_source,
            preset_id=preset_id,
            identities=identities,
            browser=browser,
            clock=self.clock.now,
            sleep=self.clock.sleep,
        )

    def hunt(
        self,
        model: ScriptedModel,
        *,
        verifier: ScriptedModel | None = None,
        identities: HuntIdentities | None = None,
        browser: PageBrowser | None = None,
        **config: Any,
    ) -> Hunt:
        return Hunt(
            self.session,
            self.mission.id,
            IdentityTransport(self.scope, identities),
            model,
            HuntConfig(
                entry_url=self.lab.base,
                **{"coverage_checks": 0, "fixed_checks": False, "testers": 1, **config},
            ),
            verifier_model=verifier,
            identities=identities,
            browser=browser,
            clock=self.clock.now,
            sleep=self.clock.sleep,
        )


#: One scripted turn: given the evidence IDs seen so far, what the model does.
Step = Callable[[list[str]], ModelTurn]


def _turn(stop_reason: str, calls: tuple[ToolCall, ...] = (), **extra: Any) -> ModelTurn:
    return ModelTurn(
        stop_reason=stop_reason,
        content=[{"type": "tool_use", "id": call.id, "name": call.name} for call in calls],
        tool_calls=calls,
        usage=priced_usage(
            MODEL_NAME, input_tokens=10, cache_write=20, cache_read=1000, output_tokens=30
        ),
        model=MODEL_NAME,
        **extra,
    )


def call(name: str, **arguments: Any) -> Step:
    """Call one tool. A callable argument is given the evidence IDs seen so far."""

    def step(seen: list[str]) -> ModelTurn:
        resolved = {
            key: value(seen) if callable(value) else value for key, value in arguments.items()
        }
        return _turn("tool_use", (ToolCall(new_identifier(), name, resolved),))

    return step


def cut_off(*steps: Step) -> Step:
    """Make the calls of these steps in one reply that ran out of room."""

    def step(seen: list[str]) -> ModelTurn:
        return _turn("max_tokens", tuple(made for item in steps for made in item(seen).tool_calls))

    return step


def get(url: str, identity: str = "", *headers: str) -> Step:
    return call(
        "http_request",
        method="GET",
        url=url,
        identity=identity,
        body_type="none",
        body="",
        headers=list(headers),
    )


def stop(reason: str, **extra: Any) -> Step:
    return lambda _seen: _turn(reason, **extra)


def fail(message: str) -> Step:
    def step(_seen: list[str]) -> ModelTurn:
        raise ModelCallError(message)

    return step


def finish() -> Step:
    return call("finish", summary="done", untested=[])


def report(payload: int, control: int | None, quote: str, **overrides: Any) -> Step:
    """Report a finding citing the evidence at these positions."""
    fields: dict[str, Any] = {
        "title": "Orders are readable by anyone",
        "vulnerability_class": "IDOR",
        "cwe_id": "CWE-639",
        "severity": "high",
        "payload_evidence_id": lambda seen: seen[payload],
        "control_evidence_id": "" if control is None else (lambda seen: seen[control]),
        "setup_evidence_ids": [],
        "proof_quote": quote,
        "impact": "Reads other customers' orders.",
        "remediation": "Check ownership.",
    }
    return call("report_finding", **{**fields, **overrides})


def verdict(
    value: str,
    payload: int | None,
    control: int | None,
    quote: str = "",
    *,
    because: str = "not_applicable",
) -> Step:
    return call(
        "submit_verdict",
        verdict=value,
        payload_evidence_id="" if payload is None else (lambda seen: seen[payload]),
        control_evidence_id="" if control is None else (lambda seen: seen[control]),
        proof_quote=quote,
        reason="observed",
        unsettled_because=because,
    )


class ScriptedModel:
    """Plays its steps in order and keeps every conversation it was shown."""

    max_output_tokens = 1_000

    def __init__(self, *steps: Step, model: str = MODEL_NAME) -> None:
        self.model = model
        self._steps = list(steps)
        self.requests: list[list[dict[str, Any]]] = []

    def complete(
        self, *, system: str, tools: Sequence[ToolSpec], messages: Sequence[dict[str, Any]]
    ) -> ModelTurn:
        assert system
        assert tools
        self.requests.append(list(messages))
        if not self._steps:
            raise AssertionError("the script has no more turns")
        return self._steps.pop(0)(_EVIDENCE_ID.findall(str(self.transcript())))

    def transcript(self) -> str:
        """Return the tool results of the latest conversation, unescaped."""
        texts: list[str] = []
        for message in self.requests[-1]:
            content = message["content"]
            if isinstance(content, str):
                texts.append(content)
            else:
                texts += [str(item.get("content", item.get("text", ""))) for item in content]
        return "\n".join(texts)
