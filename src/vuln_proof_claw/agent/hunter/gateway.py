"""The only way the hunter can reach a target.

A model decides *what* it would like to request. This module decides whether that
happens, from the request alone and never from the model's description of it. Every
request takes the same road as any other action in the project: classified, checked by
policy, approved when its risk requires it, budgeted, sent through the pinned transport,
and stored as hash-chained evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final, Literal, cast
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from sqlalchemy.orm import Session

from vuln_proof_claw.agent.budget import BudgetGate
from vuln_proof_claw.agent.endpoints import EndpointRisk, classify_endpoint
from vuln_proof_claw.agent.hunter.identities import HuntIdentities, IdentityLoginError
from vuln_proof_claw.agent.hunter.pages import PageBrowser, PageTransport
from vuln_proof_claw.agent.hunter.redaction import redact
from vuln_proof_claw.audit import record_audit_event
from vuln_proof_claw.domain.action_state import transition_action
from vuln_proof_claw.domain.autonomous import Mission
from vuln_proof_claw.domain.enums import ActionState, UsageKind
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.domain.identifiers import EvidenceId, MissionId, TaskId, new_action_id
from vuln_proof_claw.domain.models import Action, Flow, Task, UsageSample
from vuln_proof_claw.execution.http_capture import (
    HttpCaptureCoordinator,
    HttpCaptureError,
    HttpCaptureLimits,
    HttpCaptureRequest,
    HttpCaptureResponse,
    HttpCaptureTransport,
    capture_parameter_digest,
)
from vuln_proof_claw.execution.preset_approval import (
    PresetRefusedError,
    apply_preset,
    target_matches_prefix,
)
from vuln_proof_claw.persistence.autonomous_repositories import MissionRepository
from vuln_proof_claw.persistence.models import ApprovalPresetRecord
from vuln_proof_claw.persistence.repositories import (
    ActionRepository,
    EngagementRepository,
    FlowRepository,
    ScopeRepository,
    Stored,
    TaskRepository,
    UsageSampleRepository,
)
from vuln_proof_claw.policy.decision import DecisionKind, PolicyConfig, decide_action
from vuln_proof_claw.policy.risk import classify_risk
from vuln_proof_claw.policy.scope import normalize_query, normalize_target

ENGINE_NAME: Final = "hunter"
_PROBE: Final = "active_api_probe"
_EXPLOIT: Final = "exploit_attempt"
_POST: Final = "api_post_request"
_JSON: Final = "application/json"

_MAXIMUM_DECODING_ROUNDS: Final = 4
_MAXIMUM_PLAIN_VALUE_LENGTH: Final = 200
_WAIT_SLICE_SECONDS: Final = 2.0
_MAXIMUM_PAGE_REQUESTS: Final = 60

#: Characters an ordinary request is made of. An allow list, so that a payload written
#: in a way nobody anticipated is treated as a payload rather than waved through.
_ROUTE_START: Final = re.compile(r"^!?/")
_FRAGMENT_SAFE: Final = "/?:@!$&'()*+,;=-._~%"
_PLAIN_PATH: Final = re.compile(r"[\w.~/@:+=,-]*")
_PLAIN_VALUE: Final = re.compile(r"[\w.~/@:+=, -]*")
_PAYLOAD_SHAPE: Final = re.compile(
    r"\.\.|//|^/|--|^\d+\.\d+\.\d+\.\d+|localhost|"
    r"\b(?:union|select|insert|update|sleep|benchmark|waitfor|pg_sleep|having|"
    r"extractvalue|updatexml|or|and)\b\s*[\w(]*\s*[=(\s]|"
    r"^(?:javascript|data|file|gopher|dict|php|ftp|expect):",
    re.IGNORECASE,
)
#: Words that mean destruction when they appear in a parameter. Narrower than the path
#: rule, which would refuse every ``format=json``.
_DESTRUCTIVE_PARAMETER: Final = re.compile(
    r"delete|remove|drop|destroy|purge|wipe|erase|truncate|reset|revoke|"
    r"disable|deactivate|suspend|shutdown|reboot|restart|poweroff|"
    r"outfile|dumpfile|xp_cmdshell",
    re.IGNORECASE,
)


#: Fields that turn an accepted method into a different one.
_METHOD_OVERRIDE: Final = re.compile(r"_?(?:http[-_]?)?method|x-http-method(?:-override)?", re.I)
#: Sending one of these either guesses a login or changes one. Neither is ever wanted:
#: the first can lock an account and the second takes it away from its owner.
_CREDENTIAL_FIELD: Final = re.compile(
    r"pass(?:word|wd|phrase|code)|pwd|\botp\b|totp|mfa|2fa|two_?factor", re.IGNORECASE
)
#: Headers that say who is asking. Never combined with an account of ours.
_CREDENTIAL_HEADERS: Final = frozenset({"authorization", "cookie"})
_ORDINARY_HEADERS: Final = frozenset({"accept", "accept-language", "x-requested-with"})
_GRAPHQL_WRITE: Final = re.compile(r"\b(?:mutation|subscription)\b", re.IGNORECASE)

#: Whole words, unlike the shared endpoint rule, which matches inside words and would
#: read ``/assets`` as ``set`` and ``/posts`` as ``post``. A GET named like this may
#: still change something, so it needs the approval an exploit attempt needs.
_STATE_CHANGING_WORDS: Final = frozenset(
    {"set", "update", "create", "add", "insert", "put", "save", "write", "send"}
    | {"assign", "enable", "activate", "invite", "generate", "logout", "signout"}
    | {"unsubscribe", "approve", "cancel", "transfer", "pay", "execute", "run", "trigger"}
)
_WORD: Final = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


class GatewayRefusedError(Exception):
    """This one request was not sent. The run may continue with other work."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class HuntHaltedError(Exception):
    """No further request may be sent in this run."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Capture:
    """One stored response, as the model is allowed to see it."""

    evidence_id: EvidenceId
    method: str
    target: str
    query: str
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: str
    masked: int
    identity: str = ""
    request_body: str = ""
    request_headers: tuple[tuple[str, str], ...] = ()
    #: ``browser`` when this is the report of a page visit, not a response body.
    view: str = ""
    fragment: str = ""
    #: What the gateway noticed about this response, for the model to read.
    note: str = ""

    @property
    def url(self) -> str:
        return f"{self.target}?{self.query}" if self.query else self.target

    @property
    def address(self) -> str:
        """The URL with its fragment, as a browser is given it."""
        return f"{self.url}#{self.fragment}" if self.fragment else self.url


@dataclass(frozen=True, slots=True)
class _Wanted:
    """One request as the model asked for it."""

    method: str
    url: str
    identity: str = ""
    content_type: str = ""
    body: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    view: Literal["", "browser"] = ""


def _names_a_change(path: str) -> bool:
    return bool(_STATE_CHANGING_WORDS.intersection(w.lower() for w in _WORD.findall(path)))


def _require_harmless_headers(
    method: str, headers: tuple[tuple[str, str], ...]
) -> tuple[tuple[str, str], ...]:
    """Refuse headers that turn a request into another one. Return the rest, lower-cased.

    Some servers take the path from a header such as ``X-Original-URL``, so a value that
    looks like a path is held to the same rules as the path itself.
    """
    lowered = tuple((name.strip().lower(), _decoded(value.strip())) for name, value in headers)
    for name, value in lowered:
        if _METHOD_OVERRIDE.fullmatch(name):
            raise GatewayRefusedError("method_override_refused")
        if name == "authorization" and not value.lower().startswith("bearer "):
            raise GatewayRefusedError("credential_guess_refused")
        if name in _CREDENTIAL_HEADERS:
            continue
        if _DESTRUCTIVE_PARAMETER.search(value):
            raise GatewayRefusedError("destructive_parameter_refused")
        if value.startswith(("/", "http:", "https:")):
            path = urlsplit(value).path or "/"
            if classify_endpoint(method, path).risk is EndpointRisk.DESTRUCTIVE:
                raise GatewayRefusedError("destructive_path_refused")
            if method == "POST" and _CREDENTIAL_FIELD.search(path):
                raise GatewayRefusedError("credential_change_refused")
    return lowered


def _decoded(value: str) -> str:
    """Undo repeated percent-encoding, so ``%2564elete`` is read as what it becomes."""
    for _ in range(_MAXIMUM_DECODING_ROUNDS):
        following = unquote(value)
        if following == value:
            break
        value = following
    return value


def _body_pairs(content_type: str, body: str) -> list[tuple[str, str]]:
    """Return every field in a body, including repeated and nested ones.

    Repeated keys are kept because parsers disagree about which one wins. A body that
    cannot be read here is refused, since nothing can be said about what it would do.
    """
    if content_type != _JSON:
        return parse_qsl(body, keep_blank_values=True)
    pairs: list[tuple[str, str]] = []

    def collect(items: list[tuple[str, Any]]) -> None:
        for name, value in items:
            pairs.append((name, "" if isinstance(value, list) else str(value)))
            walk(value)

    def walk(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                pairs.append(("", "" if isinstance(item, list) else str(item)))
                walk(item)

    def hook(items: list[tuple[str, Any]]) -> str:
        collect(items)
        return ""

    try:
        walk([json.loads(body or "{}", object_pairs_hook=hook)])
    except (ValueError, RecursionError) as error:
        raise GatewayRefusedError("body_not_readable") from error
    return pairs


def classify_request(  # noqa: PLR0913 - every part of a request decides what it does
    target: str,
    query: str,
    *,
    method: str = "GET",
    content_type: str = "",
    body: str = "",
    headers: tuple[tuple[str, str], ...] = (),
    fragment: str = "",
) -> str:
    """Return the action type a request amounts to, or refuse it outright.

    The model is never asked. It could be wrong, or have been talked into it by text on
    the target, and what a request does depends only on what is in it.
    """
    path = _decoded(urlsplit(target).path) or "/"
    fields = parse_qsl(query, keep_blank_values=True)
    if method == "POST":
        fields += _body_pairs(content_type, body)
    if fragment:
        # "#/orders" is how single-page applications write an ordinary address.
        route, _, parameters = fragment.partition("?")
        fields.append(("", _ROUTE_START.sub("", route)))
        fields += parse_qsl(parameters, keep_blank_values=True)
    added = _require_harmless_headers(method, headers)
    pairs = [
        (_decoded(name), _decoded(value))
        for name, value in fields
    ]
    endpoint = classify_endpoint(method, path if path.startswith("/") else f"/{path}")
    if endpoint.risk is EndpointRisk.DESTRUCTIVE:
        raise GatewayRefusedError("destructive_path_refused")
    if any(_DESTRUCTIVE_PARAMETER.search(part) for pair in pairs for part in pair):
        raise GatewayRefusedError("destructive_parameter_refused")
    if any(_METHOD_OVERRIDE.fullmatch(name) for name, _value in pairs):
        raise GatewayRefusedError("method_override_refused")
    if method == "POST":
        documents = [value for name, value in pairs if name == "query"]
        if any(_GRAPHQL_WRITE.search(document) for document in documents):
            raise GatewayRefusedError("graphql_write_refused")
        if any(
            _CREDENTIAL_FIELD.search(text)
            for text in (path, *(name for name, _value in pairs), *documents)
        ):
            raise GatewayRefusedError("credential_change_refused")
        return _POST
    ordinary = (
        not _names_a_change(path)
        and all(name in _ORDINARY_HEADERS for name, _value in added)
        and _PLAIN_PATH.fullmatch(path) is not None
        and ".." not in path
        and "//" not in path
        and all(
            len(part) <= _MAXIMUM_PLAIN_VALUE_LENGTH
            and _PLAIN_VALUE.fullmatch(part) is not None
            and _PAYLOAD_SHAPE.search(part) is None
            for pair in (*pairs, *added)
            for part in pair
        )
    )
    return _PROBE if ordinary else _EXPLOIT


def _body_text(response: HttpCaptureResponse) -> str:
    content_type = dict(response.headers).get("content-type", "")
    match = re.search(r"charset=\"?([\w-]+)", content_type, re.IGNORECASE)
    if b"\x00" in response.body[:1024] and match is None:
        return f"[binary response, {len(response.body)} bytes]"
    try:
        return response.body.decode(match.group(1) if match else "utf-8", errors="replace")
    except LookupError:
        return response.body.decode("utf-8", errors="replace")


class TargetGateway:
    """Send model-proposed requests under the mission's existing authority."""

    def __init__(  # noqa: PLR0913 - each is a separate boundary the caller must choose
        self,
        session: Session,
        mission_id: MissionId,
        transport: HttpCaptureTransport,
        *,
        run_id: str,
        role: str,
        preset_id: str | None = None,
        identities: HuntIdentities | None = None,
        browser: PageBrowser | None = None,
        limits: HttpCaptureLimits | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._session = session
        self._mission_id = mission_id
        self._coordinator = HttpCaptureCoordinator(session, transport)
        self._run_id = run_id
        self._role = role
        self._preset_id = preset_id
        self._identities = identities
        self._browser = browser
        self._limits = limits or HttpCaptureLimits()
        self._clock = clock
        self._sleep = sleep
        self._actions = ActionRepository(session)
        self._task_id: TaskId | None = None
        self._sequence = 0
        self.captures: dict[str, Capture] = {}
        self.refusals: Counter[str] = Counter()
        self.sent = 0

    @property
    def actor(self) -> str:
        return f"agent:{ENGINE_NAME}:{self._role}:{self._run_id[-8:]}"

    def require_live(self) -> Mission:
        """Return the mission, or halt. Read afresh so a kill switch acts at once."""
        self._session.expire_all()
        stored = MissionRepository(self._session).get(self._mission_id)
        if stored is None:
            raise HuntHaltedError("mission_not_found")
        mission = stored.entity
        if mission.kill_switch_engaged:
            raise HuntHaltedError("kill_switch_engaged")
        if not mission.permits_cycle(at=self._clock()):
            raise HuntHaltedError("mission_not_running")
        return mission

    def send(  # noqa: PLR0913 - the parts of one request
        self,
        method: str,
        url: str,
        *,
        identity: str = "",
        content_type: str = "",
        body: str = "",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> Capture:
        """Perform one request, or raise saying precisely why it did not happen."""
        return self._perform(_Wanted(method, url, identity, content_type, body, headers))

    def open_page(self, url: str, *, identity: str = "") -> Capture:
        """Open a page in the browser and return the report of what it did."""
        return self._perform(_Wanted("GET", url, identity, view="browser"))

    def _perform(self, wanted: _Wanted) -> Capture:
        method, identity = wanted.method, wanted.identity
        try:
            capture = self._send(wanted)
            if self._identities is None or not self._identities.looks_logged_out(
                identity, capture.target, capture.status_code, capture.headers
            ) or not identity:
                return capture
            self.log_in(identity)
            if method == "POST":
                # Whether it took effect is unknown, so it is not sent twice unasked.
                return self._noted(
                    capture,
                    "the session may have ended before this request; it has been renewed. "
                    "This response says nothing about access control. Send it again to find out",
                )
            again = self._send(wanted)
            if self._identities.looks_logged_out(
                identity, again.target, again.status_code, again.headers
            ):
                self._identities.confirm_denial(identity, again.target, again.status_code)
                return self._noted(again, "refused with a fresh session too")
            return self._noted(again, "the session had ended and was renewed first")
        except GatewayRefusedError as error:
            self.refusals[error.code] += 1
            raise

    def _noted(self, capture: Capture, note: str) -> Capture:
        noted = replace(capture, note=note)
        self.captures[capture.evidence_id] = noted
        return noted

    def log_in(self, name: str) -> None:
        """Log an identity in, counting it against the request budget like any request."""
        if self._identities is None or name not in self._identities.names:
            raise GatewayRefusedError("unknown_identity")
        if name in self._identities.failures:
            raise GatewayRefusedError("identity_login_failed")
        host = self._identities.origin[1]
        mission = self.require_live()
        for _ in range(self._identities.requests_per_login):
            mission = self._await_budget(None, host=host)
            BudgetGate(self._session, mission).record_request(host=host, at=self._clock())
        self._session.commit()
        failure = ""
        try:
            self._identities.log_in(name, at=self._clock())
        except IdentityLoginError as error:
            failure = str(error)
        self._audit(
            mission,
            "hunt.identity_login",
            {
                "identity": name,
                "attempt": self._identities.logins.get(name, 0),
                "succeeded": not failure,
                "detail": failure,
            },
        )
        self._session.commit()
        if failure:
            raise GatewayRefusedError("identity_login_failed")

    def _require_usable(self, wanted: _Wanted, target: str) -> None:
        identity, method = wanted.identity, wanted.method
        if identity:
            if any(name.strip().lower() in _CREDENTIAL_HEADERS for name, _ in wanted.headers):
                raise GatewayRefusedError("identity_with_credential_header_refused")
            if self._identities is None or identity not in self._identities.names:
                raise GatewayRefusedError("unknown_identity")
            if identity in self._identities.failures:
                raise GatewayRefusedError("identity_login_failed")
            parsed = normalize_target(target)
            if (parsed.scheme, parsed.host, parsed.port) != self._identities.origin:
                raise GatewayRefusedError("identity_not_for_this_origin")
        if (
            method == "POST"
            and self._identities is not None
            and self._identities.is_login_path(target)
        ):
            raise GatewayRefusedError("login_path_refused")

    def _send(self, wanted: _Wanted) -> Capture:
        mission = self.require_live()
        method, body = wanted.method, wanted.body
        if wanted.view and self._browser is None:
            raise GatewayRefusedError("browser_not_enabled")
        if method not in {"GET", "HEAD", "POST"}:
            raise GatewayRefusedError("method_not_supported")
        if method != "POST" and (body or wanted.content_type):
            raise GatewayRefusedError("body_only_allowed_on_post")
        try:
            parts = urlsplit(wanted.url)
            target = str(normalize_target(wanted.url))
            query = normalize_query(parts.query)
            fragment = quote(parts.fragment, safe=_FRAGMENT_SAFE) if wanted.view else ""
        except (DomainValidationError, ValueError) as error:
            raise GatewayRefusedError("invalid_url") from error
        self._require_usable(wanted, target)
        action_type = classify_request(
            target,
            query,
            method=method,
            content_type=wanted.content_type,
            body=body,
            headers=wanted.headers,
            fragment=fragment,
        )
        try:
            draft = HttpCaptureRequest(
                action_id=new_action_id(),
                method=cast('Literal["GET", "HEAD", "POST"]', method),
                target=target,
                query=query,
                body=body,
                content_type=wanted.content_type,
                identity=wanted.identity,
                extra_headers=wanted.headers,
                view=wanted.view,
                fragment=fragment,
            )
        except DomainValidationError as error:
            raise GatewayRefusedError("invalid_request") from error

        pending = self._propose(mission, action_type, draft)
        mission = self._await_budget(pending, host=normalize_target(target).host)
        queued = self._authorize(pending)
        now = self._clock()
        BudgetGate(self._session, mission).record_request(
            host=normalize_target(target).host, at=now
        )
        self._session.commit()

        request = replace(draft, action_id=queued.id)
        coordinator, page = self._coordinator, None
        if request.view:
            page = self._page_transport(mission, request, at=now)
            coordinator = HttpCaptureCoordinator(self._session, page)
        try:
            result = coordinator.capture(request, limits=self._limits, at=now)
        except HttpCaptureError as error:
            self._session.rollback()
            self._cancel(self._stored(queued))
            raise GatewayRefusedError(str(error) or "capture_refused") from error
        UsageSampleRepository(self._session).add(
            UsageSample(
                engagement_id=mission.engagement_id,
                kind=UsageKind.TARGET_COMMAND,
                recorded_at=now,
                action_id=queued.id,
                engine=ENGINE_NAME,
            )
        )
        for moment in [] if page is None else page.sent_at[1:]:
            # The first was charged before the visit, like any other request.
            BudgetGate(self._session, mission).record_request(
                host=normalize_target(target).host, at=moment or now
            )
        self._session.commit()
        if result.evidence is None or result.response is None:
            raise GatewayRefusedError(result.error_code or "capture_failed")

        self.sent += 1
        shown, masked_body = redact(_body_text(result.response))
        headers = tuple((name, redact(value)[0]) for name, value in result.response.headers)
        capture = Capture(
            evidence_id=result.evidence.metadata.evidence_id,
            method=method,
            target=target,
            query=query,
            status_code=result.response.status_code,
            headers=headers,
            body=shown,
            masked=masked_body,
            identity=wanted.identity,
            request_body=body,
            request_headers=request.extra_headers,
            view=request.view,
            fragment=request.fragment,
        )
        self.captures[capture.evidence_id] = capture
        return capture

    def _page_transport(
        self, mission: Mission, request: HttpCaptureRequest, *, at: datetime
    ) -> PageTransport:
        """Return a browser visit held to this mission's scope, rate, and approval."""
        scope = ScopeRepository(self._session).get(mission.engagement_id)
        if self._browser is None or scope is None:  # pragma: no cover - checked before
            raise HuntHaltedError("engagement_scope_unavailable")
        preset = (
            None
            if self._preset_id is None
            else self._session.get(ApprovalPresetRecord, self._preset_id)
        )
        prefixes = (
            tuple(preset.target_prefixes)
            if preset is not None and preset.enabled and _EXPLOIT in preset.action_types
            else ()
        )

        def admits(method: str, url: str) -> bool:
            """Return whether the page may make this request on its own."""
            try:
                target = str(normalize_target(url))
                query = normalize_query(urlsplit(url).query)
                if method not in {"GET", "HEAD"}:
                    return False
                if (target, query) == (request.target, request.query):
                    return True
                kind = classify_request(target, query)
            except (GatewayRefusedError, DomainValidationError, ValueError):
                return False
            if kind == _PROBE:
                return True
            return not _names_a_change(_decoded(urlsplit(target).path)) and any(
                target_matches_prefix(target, prefix) for prefix in prefixes
            )

        left = BudgetGate(self._session, mission).sustained_requests(at=at)
        return PageTransport(
            self._browser,
            scope,
            self._identities,
            admits=admits,
            interval_seconds=60 / mission.budget.requests_per_minute_per_domain,
            maximum_requests=min(_MAXIMUM_PAGE_REQUESTS, left + 1),
        )

    def _propose(
        self, mission: Mission, action_type: str, request: HttpCaptureRequest
    ) -> Stored[Action]:
        """Record the action and take it as far as policy alone can."""
        now = self._clock()
        self._sequence += 1
        action = Action(
            id=request.action_id,
            engagement_id=mission.engagement_id,
            task_id=self._ensure_task(mission, at=now),
            action_type=action_type,
            normalized_target=request.target,
            parameter_digest=capture_parameter_digest(request),
            query=request.query,
            risk_level=classify_risk(action_type),
            idempotency_key=f"hunt:{self._run_id}:{self._role}:{self._sequence}",
            created_at=now,
        )
        self._actions.add(action)
        stored_engagement = EngagementRepository(self._session).get(mission.engagement_id)
        scope = ScopeRepository(self._session).get(mission.engagement_id)
        if stored_engagement is None or scope is None:
            raise HuntHaltedError("engagement_scope_unavailable")
        engagement = stored_engagement.entity
        decision = decide_action(
            action,
            scope=scope,
            config=PolicyConfig(
                maximum_risk=engagement.maximum_risk,
                auto_execute_l1=engagement.auto_execute_l1,
                destructive_actions_enabled=engagement.destructive_actions_enabled,
            ),
            at=now,
        )
        self._audit(
            mission,
            "policy.decision",
            {
                "action_id": action.id,
                "kind": decision.kind.value,
                "reason": decision.reason,
                "risk_level": decision.risk_level.value,
                "method": request.method,
                "identity": request.identity,
                "view": request.view,
                "header_names": [name for name, _value in request.extra_headers],
                "body_sha256": (
                    hashlib.sha256(request.body.encode()).hexdigest() if request.body else ""
                ),
            },
        )
        stored = self._move(self._stored(action), ActionState.POLICY_CHECK)
        if decision.kind is DecisionKind.DENY:
            self._move(stored, ActionState.DENIED)
            self._session.commit()
            raise GatewayRefusedError(decision.reason)
        if decision.kind is DecisionKind.APPROVAL_REQUIRED:
            stored = self._move(stored, ActionState.PENDING_APPROVAL)
        self._session.commit()
        return stored

    def _await_budget(self, stored: Stored[Action] | None, *, host: str) -> Mission:
        """Wait out the per-minute rate; stop on any ceiling that waiting cannot fix."""
        while True:
            try:
                mission = self.require_live()
            except HuntHaltedError:
                self._cancel(stored)
                raise
            decision = BudgetGate(self._session, mission).permits_request(
                host=host, at=self._clock()
            )
            if decision.allowed:
                return mission
            if decision.reason != "domain_rate_limit_reached":
                self._cancel(stored)
                raise HuntHaltedError(decision.reason)
            # Release the transaction before sleeping so the wait never holds a lock.
            self._session.commit()
            self._sleep(_WAIT_SLICE_SECONDS)

    def _authorize(self, stored: Stored[Action]) -> Action:
        """Queue the action, spending one approval from the operator's preset if needed.

        Without a preset that covers the exact action, it is cancelled rather than left
        in the approval queue: this run will not come back for it, and approving a
        request that nothing will send would mislead the approver.
        """
        if stored.entity.state is not ActionState.PENDING_APPROVAL:
            return self._move(stored, ActionState.QUEUED).entity
        preset = (
            None
            if self._preset_id is None
            else self._session.get(ApprovalPresetRecord, self._preset_id)
        )
        if preset is None or preset.engagement_id != stored.entity.engagement_id:
            self._cancel(stored)
            raise GatewayRefusedError("approval_required")
        try:
            saved, _approval = apply_preset(
                self._session, stored, preset, actor=self.actor, at=self._clock()
            )
        except PresetRefusedError as error:
            self._cancel(stored)
            raise GatewayRefusedError(error.code) from error
        return saved.entity

    def _ensure_task(self, mission: Mission, *, at: datetime) -> TaskId:
        if self._task_id is None:
            flow = Flow(
                engagement_id=mission.engagement_id,
                objective=f"hunt {self._run_id}: {self._role}",
                created_at=at,
            )
            FlowRepository(self._session).add(flow)
            task = Task(flow_id=flow.id, title=f"{self._role} requests", created_at=at)
            TaskRepository(self._session).add(task)
            self._task_id = task.id
        return self._task_id

    def _stored(self, action: Action) -> Stored[Action]:
        self._session.flush()
        stored = self._actions.get(action.id)
        if stored is None:  # pragma: no cover - the row was just written
            raise HuntHaltedError("action_not_persisted")
        return stored

    def _move(self, stored: Stored[Action], state: ActionState) -> Stored[Action]:
        moved = transition_action(stored.entity, state, at=self._clock())
        return self._actions.save(moved, expected_version=stored.version)

    def _cancel(self, stored: Stored[Action] | None) -> None:
        if stored is not None:
            self._move(stored, ActionState.CANCELLED)
        self._session.commit()

    def _audit(self, mission: Mission, event_type: str, payload: dict[str, object]) -> None:
        record_audit_event(
            self._session,
            mission.engagement_id,
            event_type,
            self.actor,
            payload,
            at=self._clock(),
        )


__all__ = [
    "ENGINE_NAME",
    "Capture",
    "GatewayRefusedError",
    "HuntHaltedError",
    "TargetGateway",
    "classify_request",
]
