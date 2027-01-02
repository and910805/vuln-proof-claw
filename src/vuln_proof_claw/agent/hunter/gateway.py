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
import secrets
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final, Literal, cast
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from sqlalchemy.orm import Session

from vuln_proof_claw.agent.budget import BudgetGate
from vuln_proof_claw.agent.endpoints import EndpointRisk, classify_endpoint
from vuln_proof_claw.agent.hunter.identities import (
    NEW_PASSWORD,
    HuntIdentities,
    IdentityLoginError,
    login_attempt_body,
)
from vuln_proof_claw.agent.hunter.outside import names_outside_host
from vuln_proof_claw.agent.hunter.pages import PageBrowser, PageTransport
from vuln_proof_claw.agent.hunter.redaction import redact
from vuln_proof_claw.agent.hunter.rights import RIGHTS_NOTE, rights_change
from vuln_proof_claw.audit import record_audit_event
from vuln_proof_claw.domain.action_state import transition_action
from vuln_proof_claw.domain.autonomous import Mission
from vuln_proof_claw.domain.enums import ActionState, UsageKind
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.domain.identifiers import (
    EvidenceId,
    MissionId,
    TaskId,
    new_action_id,
    new_identifier,
)
from vuln_proof_claw.domain.models import Action, Flow, Task, UsageSample
from vuln_proof_claw.execution.http_capture import (
    BODY_METHODS,
    MULTIPART_BOUNDARY,
    MULTIPART_TYPE,
    HttpCaptureCoordinator,
    HttpCaptureError,
    HttpCaptureLimits,
    HttpCaptureRequest,
    HttpCaptureResponse,
    HttpCaptureResult,
    HttpCaptureTransport,
    HttpMethod,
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
#: Each method that writes has its own action type, so approving one never approves another.
_WRITES: Final = {"POST": "api_post_request", "PATCH": "api_patch_request"}
_UPLOAD: Final = "file_upload"
_SIGNUP: Final = "account_signup"
_LOGIN_TEST: Final = "password_test"
_FOUND_LOGIN: Final = "found_login"
_JSON: Final = "application/json"
#: Wrong passwords for one account: by one role, and in the whole run. Each is followed by a
#: correct login, so that failures never add up to a lockout.
_WRONG_LOGINS_PER_ROLE: Final = 2
_WRONG_LOGINS_PER_RUN: Final = 8
_INVENTED_LOGINS_PER_ROLE: Final = 3
#: Accounts that products are shipped with. Written here so that the model cannot guess more.
DEFAULT_LOGINS: Final = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("administrator", "administrator"),
    ("root", "root"),
    ("user", "user"),
    ("test", "test"),
    ("guest", "guest"),
    ("demo", "demo"),
)
#: Logins at one address with credentials that were not supplied: for one name, and in all.
_FOUND_LOGINS_PER_NAME: Final = 4
_FOUND_LOGINS_PER_ADDRESS: Final = 20
_SHORTEST_FOUND_PASSWORD: Final = 4
_LOGIN_ADDRESS: Final = re.compile(r"log[-_]?in|sign[-_]?in|auth|session|token", re.IGNORECASE)
#: A response this late can show that an input made the target wait.
_SLOW_MS: Final = 3_000
_TOO_MANY: Final = 429
_SERVER_ERROR: Final = 500

_MAXIMUM_DECODING_ROUNDS: Final = 4
_MAXIMUM_PLAIN_VALUE_LENGTH: Final = 200
_WAIT_SLICE_SECONDS: Final = 2.0
_MAXIMUM_PAGE_REQUESTS: Final = 60
_BURST_SIZES: Final = range(2, 11)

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
#: Where a password belongs to an account that does not exist yet.
_SIGNUP_PATH: Final = re.compile(r"sign[-_]?up|regist|enrol|onboard|join|invit", re.IGNORECASE)
#: A file that a server might run, by any part of its name, and text that makes it run.
_RUNNABLE_NAME: Final = re.compile(
    r"\.(?:ph(?:p\d?|tml|ar|ps)|jspx?|jspf|jhtml|aspx?|as[acmhx]x?|cer|cshtml|cgi|p[ly]|rb|sh|"
    r"bash|exe|dll|so|jar|war|ps1|bat|cmd|vbs|hta|config|htaccess|ini|ya?ml)(?:\.|$|[;:\x00 ])|"
    r"^\.|[/\\]",
    re.IGNORECASE,
)
_RUNNABLE_TEXT: Final = re.compile(r"<\?(?!xml\b)|<%|<jsp:|^#!", re.IGNORECASE)
_PART: Final = re.compile(
    r'Content-Disposition: form-data; name="([^"]*)"(?:; filename="([^"]*)"\r\n'
    r"Content-Type: [^\r\n]*)?\r\n\r\n(.*)\r\n",
    re.DOTALL,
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
#: States in which an action of ours can still be called off.
_OPEN: Final = frozenset({ActionState.PENDING_APPROVAL, ActionState.QUEUED})
_WORD: Final = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


_SOURCE_NAME: Final = (
    r"\.(?:tsx?|jsx?|mjs|cjs|py|rb|php|java|kt|go|cs|rs|exs?|vue|svelte|erb|ejs|hbs|twig|"
    r"jinja2?|map|json|ya?ml|toml|lock|csproj)\b"
)
#: A value that reaches for one of the application's own files: by climbing out of a folder,
#: by an absolute path, by a file address, or from code that opens files.
_SOURCE_READ: Final = re.compile(
    rf"(?:\.\.[\\/]|(?<![\w:/.])/(?:[\w.@()\[\]-]+/)+|file:/*)[^\s'\"`?&]*{_SOURCE_NAME}|"
    rf"\b(?:read\w*|open\w*|cat|head|tail|less|require|include|import)\b.{{0,120}}{_SOURCE_NAME}",
    re.IGNORECASE,
)


_SHARED_OBJECT: Final = frozenset({"__proto__", "prototype"})
#: ``__proto__`` and one name under it.
_SHARED_AND_ITS_PROPERTY: Final = 2
#: Replacing one of these for every object stops the whole application until a restart.
_BUILT_IN: Final = frozenset(
    {
        "constructor",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "then",
        "toJSON",
        "toLocaleString",
        "toString",
        "valueOf",
    }
)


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
    #: ``group:position/size`` when it was sent at the same moment as others.
    burst: str = ""
    #: What the gateway noticed about this response, for the model to read.
    note: str = ""
    #: How long the target took. Zero when it was not measured.
    elapsed_ms: int = 0

    @property
    def slow(self) -> str:
        """Return a line that a quote may be taken from, or nothing if it was not slow."""
        return f"[took at least {_SLOW_MS} ms]" if self.elapsed_ms >= _SLOW_MS else ""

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
    #: Written here and never by the model: a login with a wrong password.
    login_test: bool = False
    #: Written here as well: a login with credentials that were found or are a default.
    found_login: bool = False


@dataclass(frozen=True, slots=True)
class Upload:
    """One file and the fields sent with it."""

    field: str
    filename: str
    media_type: str
    content: str
    fields: tuple[tuple[str, str], ...] = ()

    def rendered(self) -> str:
        """Return the body, or refuse a value that would end a part early."""
        values = (self.field, self.filename, self.media_type, *(k for k, _ in self.fields))
        if any(mark in value for value in values for mark in ('"', "\r", "\n")) or any(
            MULTIPART_BOUNDARY in text for text in (self.content, *(v for _, v in self.fields))
        ):
            raise GatewayRefusedError("body_not_readable")
        parts = [
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'
            for name, value in self.fields
        ]
        parts.append(
            f'Content-Disposition: form-data; name="{self.field}"; filename="{self.filename}"\r\n'
            f"Content-Type: {self.media_type}\r\n\r\n{self.content}\r\n"
        )
        mark = f"--{MULTIPART_BOUNDARY}"
        return "".join(f"{mark}\r\n{part}" for part in parts) + f"{mark}--\r\n"


def _upload_pairs(body: str) -> list[tuple[str, str]]:
    """Return the fields of an upload, refusing a file that the target could run."""
    pairs: list[tuple[str, str]] = []
    opening, *parts, closing = body.split(f"--{MULTIPART_BOUNDARY}")
    if opening or closing != "--\r\n":
        raise GatewayRefusedError("body_not_readable")
    for part in parts:
        match = _PART.fullmatch(part.removeprefix("\r\n"))
        if match is None:
            raise GatewayRefusedError("body_not_readable")
        name, filename, content = match[1], match[2], match[3]
        if filename is not None:
            if _RUNNABLE_NAME.search(_decoded(filename)) or _RUNNABLE_TEXT.search(content):
                raise GatewayRefusedError("runnable_upload_refused")
            pairs.append(("", filename))
        pairs.append((name, content))
    return pairs


def _only_creates_an_account(
    path: str, pairs: Iterable[tuple[str, str]], documents: list[str]
) -> bool:
    """Return whether every credential in a body is the password of a new account of ours."""
    return (
        _SIGNUP_PATH.search(path) is not None
        and _CREDENTIAL_FIELD.search(path) is None
        and not documents
        and all(value == NEW_PASSWORD for name, value in pairs if _CREDENTIAL_FIELD.search(name))
    )


def _classified(method: str, path: str) -> EndpointRisk:
    """Classify by name as well as by method.

    The shared rule stops at the method for a PATCH, which would hide a path that says it
    deletes something.
    """
    return classify_endpoint("POST" if method in BODY_METHODS else method, path).risk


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
            if _classified(method, path) is EndpointRisk.DESTRUCTIVE:
                raise GatewayRefusedError("destructive_path_refused")
            if method in BODY_METHODS and _CREDENTIAL_FIELD.search(path):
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
    if content_type == MULTIPART_TYPE:
        return _upload_pairs(body)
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


def _fields_sent(content_type: str, body: str) -> list[tuple[str, str]]:
    """Return the fields of a body that was already sent, or none if it has no fields."""
    try:
        return _body_pairs(content_type, body)
    except GatewayRefusedError:
        return []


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
    if method in BODY_METHODS:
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
    if _classified(method, path if path.startswith("/") else f"/{path}") is (
        EndpointRisk.DESTRUCTIVE
    ):
        raise GatewayRefusedError("destructive_path_refused")
    if any(_DESTRUCTIVE_PARAMETER.search(part) for pair in pairs for part in pair):
        raise GatewayRefusedError("destructive_parameter_refused")
    if any(_METHOD_OVERRIDE.fullmatch(name) for name, _value in pairs):
        raise GatewayRefusedError("method_override_refused")
    if _replaces_a_built_in(name for name, _value in pairs):
        raise GatewayRefusedError("built_in_overwrite_refused")
    if any(_reaches_inside_a_shared_object(name) for name, _value in pairs) or (
        method in BODY_METHODS and content_type == _JSON and _shares_an_object(body)
    ):
        raise GatewayRefusedError("shared_object_value_refused")
    if method in BODY_METHODS:
        documents = [value for name, value in pairs if name == "query"]
        if any(_GRAPHQL_WRITE.search(document) for document in documents):
            raise GatewayRefusedError("graphql_write_refused")
        if any(
            _CREDENTIAL_FIELD.search(text)
            for text in (path, *(name for name, _value in pairs), *documents)
        ):
            if method != "POST" or not _only_creates_an_account(path, pairs, documents):
                raise GatewayRefusedError("credential_change_refused")
            return _SIGNUP
        return _UPLOAD if content_type == MULTIPART_TYPE else _WRITES[method]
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


def _reads_source(wanted: _Wanted) -> bool:
    """Return whether the request tries to read the application's own files."""
    parts = urlsplit(wanted.url)
    given = [(name, value) for name, value in wanted.headers]
    given += parse_qsl(parts.query, keep_blank_values=True)
    if wanted.method in BODY_METHODS:
        given += _body_pairs(wanted.content_type, wanted.body)
    path = _decoded(parts.path)
    texts = [_decoded(text) for pair in given for text in pair] + ([path] if ".." in path else [])
    return any(_SOURCE_READ.search(text) for text in texts)


def _replaces_a_built_in(names: Iterable[str]) -> bool:
    """Return whether the fields would replace a function that every object relies on.

    Showing that a shared object can be written to only needs a name nobody uses.
    """
    parts = {part for name in names for part in re.split(r"[.\[\]]+", name)}
    # "constructor.prototype" is a way to reach the shared object, not a replacement.
    targets = _BUILT_IN - ({"constructor"} if "prototype" in parts else set())
    return bool(parts & _SHARED_OBJECT and parts & targets)


def _reaches_inside_a_shared_object(name: str) -> bool:
    """Return whether a field such as ``__proto__[a][b]`` puts an object on every object."""
    parts = [part for part in re.split(r"[.\[\]]+", name) if part]
    shared = [index for index, part in enumerate(parts) if part in _SHARED_OBJECT]
    return bool(shared) and len(parts) - shared[0] > _SHARED_AND_ITS_PROPERTY


def _shares_an_object(body: str) -> bool:
    """Return whether a JSON body gives every object a property that is itself an object.

    Code that walks over the properties of an object then walks into this one as well. One
    such request made every database query of a lab application fail until it was restarted.
    A plain text value shows the same weakness.
    """

    class Fields(list[tuple[str, Any]]):
        """The members of one JSON object, repeated names included."""

    def unsafe(value: Any) -> bool:
        if not isinstance(value, Fields):
            return isinstance(value, list) and any(unsafe(item) for item in value)
        return any(
            (
                name in _SHARED_OBJECT
                and isinstance(inner, Fields)
                and any(isinstance(item, list) for _name, item in inner)
            )
            or unsafe(inner)
            for name, inner in value
        )

    try:
        return unsafe(json.loads(body or "{}", object_pairs_hook=Fields))
    except (ValueError, RecursionError) as error:
        raise GatewayRefusedError("body_not_readable") from error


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
        refuse_source: bool = False,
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
        self._refuse_source = refuse_source
        self._limits = limits or HttpCaptureLimits()
        self._clock = clock
        self._sleep = sleep
        self._actions = ActionRepository(session)
        self._task_id: TaskId | None = None
        self._login_tests: Counter[str] = Counter()
        self._sequence = 0
        self.captures: dict[str, Capture] = {}
        self.refusals: Counter[str] = Counter()
        self.sent = 0
        #: Method and path of everything asked for, including what was refused.
        self.attempted: set[tuple[str, str]] = set()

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

    def send_together(  # noqa: PLR0913 - the parts of one request
        self,
        method: str,
        url: str,
        *,
        bodies: Sequence[str],
        identity: str = "",
        content_type: str = "",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> list[Capture | str]:
        """Send one request per body at the same moment. Return a capture or an error for each.

        Every request is classified, approved, budgeted and stored on its own. If one of
        them may not be sent, none is.
        """
        wanted = _Wanted(method, url, identity, content_type, "", headers)
        self._note_attempt(wanted)
        try:
            results = self._send_together(wanted, bodies)
            ended = self._identities is not None and any(
                isinstance(item, Capture)
                and self._identities.looks_logged_out(
                    identity, item.target, item.status_code, item.headers
                )
                for item in results
            )
            if not identity or not ended:
                return results
            self.log_in(identity)
            return [
                self._noted(
                    item,
                    "the session may have ended before this; it has been renewed. Send them "
                    "again to find out",
                )
                if isinstance(item, Capture)
                else item
                for item in results
            ]
        except GatewayRefusedError as error:
            self.refusals[error.code] += 1
            raise

    def _note_attempt(self, wanted: _Wanted) -> None:
        try:
            self.attempted.add((wanted.method, urlsplit(wanted.url).path or "/"))
        except ValueError:
            return

    def _perform(self, wanted: _Wanted) -> Capture:
        method, identity = wanted.method, wanted.identity
        self._note_attempt(wanted)
        try:
            capture = self._send(wanted)
            if self._identities is None or not self._identities.looks_logged_out(
                identity, capture.target, capture.status_code, capture.headers
            ) or not identity:
                return capture
            self.log_in(identity)
            if method in BODY_METHODS:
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

    def try_login(self, account: str) -> Capture:
        """Log in with a wrong password, as a supplied account or as one that cannot exist.

        For seeing whether the two are answered differently. Nobody else's account is ever
        tried, and a supplied one is logged in correctly right after.
        """
        identities = self._identities
        try:
            if identities is None or identities.login is None:
                raise GatewayRefusedError("no_login_configured")
            if identities.login.csrf_field is not None:
                raise GatewayRefusedError("login_test_not_supported")
            if account and (account not in identities.names or self._withheld(account)):
                raise GatewayRefusedError("unknown_identity")
            allowed = _WRONG_LOGINS_PER_ROLE if account else _INVENTED_LOGINS_PER_ROLE
            used = identities.wrong_logins.get(account, 0)
            if self._login_tests[account] >= allowed or (
                account and used >= _WRONG_LOGINS_PER_RUN
            ):
                raise GatewayRefusedError("login_test_limit_reached")
        except GatewayRefusedError as error:
            self.refusals[error.code] += 1
            raise
        invented = f"nobody-{new_identifier()[-12:]}@example.com"
        wanted = _Wanted(
            "POST",
            f"{identities.base_url.rstrip('/')}{identities.login.path}",
            content_type=identities.login.content_type,
            body=login_attempt_body(identities.login, account, invented),
            login_test=True,
        )
        capture = self._perform(wanted)
        self._login_tests[account] += 1
        identities.wrong_logins[account] = used + 1
        if account:
            self.log_in(account)
        return capture

    def log_in_found(  # noqa: PLR0913 - the parts of one login form
        self,
        url: str,
        *,
        username_field: str,
        password_field: str,
        content_type: str,
        username: str = "",
        password: str = "",
        evidence_id: str = "",
    ) -> tuple[str, list[Capture]]:
        """Log in with an account the target gave away, or with the usual defaults.

        Returns the name to use from now on, or nothing, and every response: first the one
        to credentials that cannot exist, which is what a failed login looks like here.
        """
        try:
            pairs = self._found_pairs(url, username, password, evidence_id)
            names = (username_field, password_field)
            invented = (f"nobody-{secrets.token_hex(4)}", f"wrong-{secrets.token_hex(6)}")
            failed = self._found_login(url, names, content_type, invented, "found-none")
            if self._identities is not None:
                self._identities.sessions.adopt("found-none", None)
            responses = [failed]
            for pair in pairs:
                name = self._try_found(url, names, content_type, pair, responses)
                if name or responses[-1].status_code >= _TOO_MANY:
                    return name, responses
            return "", responses
        except GatewayRefusedError as error:
            self.refusals[error.code] += 1
            raise

    def _found_pairs(
        self, url: str, username: str, password: str, evidence_id: str
    ) -> list[tuple[str, str]]:
        """Return the credentials that may be tried at this address."""
        identities = self._identities
        try:
            path = _decoded(urlsplit(url).path)
            parsed = normalize_target(url)
        except (DomainValidationError, ValueError) as error:
            raise GatewayRefusedError("invalid_url") from error
        target = str(parsed)
        if identities is None:
            raise GatewayRefusedError("no_login_configured")
        if (parsed.scheme, parsed.host, parsed.port) != identities.origin:
            raise GatewayRefusedError("identity_not_for_this_origin")
        if _LOGIN_ADDRESS.search(path) is None or (
            _classified("POST", path) is EndpointRisk.DESTRUCTIVE
        ):
            raise GatewayRefusedError("not_a_login_address")
        if username or password:
            given = (username, password)
            source = self.captures.get(evidence_id)
            shown = source is not None and username in source.body and password in source.body
            if (target, *given) not in identities.worked and not (
                username and len(password) >= _SHORTEST_FOUND_PASSWORD and shown
            ):
                raise GatewayRefusedError("credentials_not_in_evidence")
            pairs = [given]
        else:
            pairs = list(DEFAULT_LOGINS)
        tried = identities.found_attempts
        room = _FOUND_LOGINS_PER_ADDRESS - sum(
            count for (address, _name), count in tried.items() if address == target
        )
        pairs = [pair for pair in pairs if tried[target, pair[0]] < _FOUND_LOGINS_PER_NAME][:room]
        if not pairs:
            raise GatewayRefusedError("found_login_limit_reached")
        return pairs

    def _try_found(
        self,
        url: str,
        names: tuple[str, str],
        content_type: str,
        pair: tuple[str, str],
        responses: list[Capture],
    ) -> str:
        """Try one pair. Return the name of the account if it logged in."""
        identities = self._identities
        if identities is None:  # pragma: no cover - checked before
            raise GatewayRefusedError("no_login_configured")
        target = responses[0].target
        known = identities.worked.get((target, *pair))
        if known is None and identities.found_attempts[target, pair[0]] >= _FOUND_LOGINS_PER_NAME:
            return ""
        name = known or f"found-{len(identities.found) + 1}"
        identities.found_attempts[target, pair[0]] += 1
        answer = self._found_login(url, names, content_type, pair, name)
        responses.append(answer)
        first = responses[0]
        differs = answer.status_code != first.status_code or dict(answer.headers).get(
            "location"
        ) != dict(first.headers).get("location")
        opened = bool(identities.sessions.cookie_header(name)) and answer.status_code < _TOO_MANY
        if not opened or not (differs or identities.holds_token(name)):
            identities.sessions.adopt(name, None)
            return ""
        identities.found[name] = f"{pair[0]} at {urlsplit(target).path}"
        identities.worked[target, pair[0], pair[1]] = name
        return name

    def _found_login(
        self,
        url: str,
        names: tuple[str, str],
        content_type: str,
        pair: tuple[str, str],
        account: str,
    ) -> Capture:
        identities = self._identities
        if identities is None:  # pragma: no cover - checked before
            raise GatewayRefusedError("no_login_configured")
        fields = dict(zip(names, pair, strict=True))
        identities.expect_session(account, str(normalize_target(url)))
        try:
            return self._perform(
                _Wanted(
                    "POST",
                    url,
                    content_type=content_type,
                    body=json.dumps(fields) if content_type == _JSON else urlencode(fields),
                    found_login=True,
                )
            )
        finally:
            identities.stop_expecting()

    def _withheld(self, identity: str) -> bool:
        """Return whether this account is kept back for the verifier."""
        return (
            self._role.startswith("hunter")
            and self._identities is not None
            and identity in self._identities.stand_ins
        )

    def _noted(self, capture: Capture, note: str) -> Capture:
        noted = replace(capture, note=note)
        self.captures[capture.evidence_id] = noted
        return noted

    def log_in(self, name: str) -> None:
        """Log an identity in, counting it against the request budget like any request."""
        if self._identities is not None and name in self._identities.found:
            raise GatewayRefusedError("found_account_not_renewed")
        if self._identities is None or name not in self._identities.names:
            raise GatewayRefusedError("unknown_identity")
        if name in self._identities.failures:
            raise GatewayRefusedError("identity_login_failed")
        host = self._identities.origin[1]
        mission = self.require_live()
        for _ in range(self._identities.requests_per_login):
            mission = self._await_budget((), host=host)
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
            if (
                self._identities is None
                or identity not in self._identities.usable
                or self._withheld(identity)
            ):
                raise GatewayRefusedError("unknown_identity")
            if identity in self._identities.failures:
                raise GatewayRefusedError("identity_login_failed")
            parsed = normalize_target(target)
            if (parsed.scheme, parsed.host, parsed.port) != self._identities.origin:
                raise GatewayRefusedError("identity_not_for_this_origin")
        if (
            method in BODY_METHODS
            and not (wanted.login_test or wanted.found_login)
            and self._identities is not None
            and self._identities.is_login_path(target)
        ):
            raise GatewayRefusedError("login_path_refused")

    def _draft(self, wanted: _Wanted, *, burst: str = "") -> tuple[str, HttpCaptureRequest]:
        """Return the request and the action type it amounts to, or refuse it."""
        method, body = wanted.method, wanted.body
        if wanted.view and self._browser is None:
            raise GatewayRefusedError("browser_not_enabled")
        if method not in {"GET", "HEAD", *BODY_METHODS}:
            raise GatewayRefusedError("method_not_supported")
        if method not in BODY_METHODS and (body or wanted.content_type):
            raise GatewayRefusedError("body_only_allowed_on_post")
        try:
            parts = urlsplit(wanted.url)
            target = str(normalize_target(wanted.url))
            query = normalize_query(parts.query)
            fragment = quote(parts.fragment, safe=_FRAGMENT_SAFE) if wanted.view else ""
        except (DomainValidationError, ValueError) as error:
            raise GatewayRefusedError("invalid_url") from error
        self._require_usable(wanted, target)
        if self._refuse_source and _reads_source(wanted):
            raise GatewayRefusedError("source_code_refused")
        action_type = (
            _LOGIN_TEST
            if wanted.login_test
            else _FOUND_LOGIN
            if wanted.found_login
            else classify_request(
                target,
                query,
                method=method,
                content_type=wanted.content_type,
                body=body,
                headers=wanted.headers,
                fragment=fragment,
            )
        )
        if action_type == _SIGNUP and wanted.identity:
            raise GatewayRefusedError("credential_change_refused")
        self._require_no_outside_host(wanted, query, fragment)
        try:
            draft = HttpCaptureRequest(
                action_id=new_action_id(),
                method=cast("HttpMethod", method),
                target=target,
                query=query,
                body=body,
                content_type=wanted.content_type,
                identity=wanted.identity,
                extra_headers=wanted.headers,
                view=wanted.view,
                fragment=fragment,
                burst=burst,
            )
        except DomainValidationError as error:
            raise GatewayRefusedError("invalid_request") from error
        return action_type, draft

    def _require_no_outside_host(self, wanted: _Wanted, query: str, fragment: str) -> None:
        """Refuse an address that would lead the target, or its users, to somebody else."""
        mission = self.require_live()
        scope = ScopeRepository(self._session).get(mission.engagement_id)
        if scope is None:
            raise HuntHaltedError("engagement_scope_unavailable")
        pairs = parse_qsl(query, keep_blank_values=True)
        if wanted.method in BODY_METHODS:
            pairs += _body_pairs(wanted.content_type, wanted.body)
        values = [_decoded(text) for pair in pairs for text in pair]
        values += [_decoded(fragment), _decoded(urlsplit(wanted.url).path)[1:]]
        headers = [(name, _decoded(value)) for name, value in wanted.headers]
        if names_outside_host(values, headers, scope):
            raise GatewayRefusedError("outside_host_refused")

    def _send_together(self, wanted: _Wanted, bodies: Sequence[str]) -> list[Capture | str]:
        mission = self.require_live()
        size = len(bodies)
        if size not in _BURST_SIZES:
            raise GatewayRefusedError("burst_size_not_allowed")
        if size > mission.budget.requests_per_minute_per_domain:
            raise GatewayRefusedError("burst_exceeds_rate")
        group = new_identifier()
        drafts = [
            self._draft(replace(wanted, body=body), burst=f"{group}:{position}/{size}")
            for position, body in enumerate(bodies, start=1)
        ]
        host = normalize_target(drafts[0][1].target).host
        actions: list[Action] = []
        try:
            pending = []
            for action_type, draft in drafts:
                # Reading the same thing many times at once is an attempt at something.
                kind = _EXPLOIT if action_type == _PROBE else action_type
                pending.append(self._propose(mission, kind, draft))
                actions.append(pending[-1].entity)
            mission = self._await_budget(pending, host=host, count=size)
            queued = [self._authorize(item) for item in pending]
        except GatewayRefusedError:
            self._cancel_open(actions)
            raise
        now = self._clock()
        for _ in queued:
            BudgetGate(self._session, mission).record_request(host=host, at=now)
        self._session.commit()
        requests = [
            replace(draft, action_id=action.id)
            for (_kind, draft), action in zip(drafts, queued, strict=True)
        ]
        try:
            results = self._coordinator.capture_together(requests, limits=self._limits, at=now)
        except HttpCaptureError as error:
            self._session.rollback()
            self._cancel_open(actions)
            raise GatewayRefusedError(str(error) or "capture_refused") from error
        for action in queued:
            self._record_usage(mission, action, at=now)
        self._session.commit()
        outcomes = [
            self._kept(request, result)
            if result.evidence is not None
            else result.error_code or "capture_failed"
            for request, result in zip(requests, results, strict=True)
        ]
        if not any(isinstance(item, Capture) for item in outcomes):
            raise GatewayRefusedError(str(outcomes[0]))
        return outcomes

    def _send(self, wanted: _Wanted) -> Capture:
        mission = self.require_live()
        action_type, draft = self._draft(wanted)
        target = draft.target
        pending = self._propose(mission, action_type, draft)
        mission = self._await_budget((pending,), host=normalize_target(target).host)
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
            started = time.monotonic()
            result = coordinator.capture(request, limits=self._limits, at=now)
            elapsed = int((time.monotonic() - started) * 1000)
        except HttpCaptureError as error:
            self._session.rollback()
            self._cancel(self._stored(queued))
            raise GatewayRefusedError(str(error) or "capture_refused") from error
        self._record_usage(mission, queued, at=now)
        for moment in [] if page is None else page.sent_at[1:]:
            # The first was charged before the visit, like any other request.
            BudgetGate(self._session, mission).record_request(
                host=normalize_target(target).host, at=moment or now
            )
        self._session.commit()
        if result.evidence is None:
            raise GatewayRefusedError(result.error_code or "capture_failed")
        return self._kept(request, result, elapsed_ms=0 if request.view else elapsed)

    def _record_usage(self, mission: Mission, action: Action, *, at: datetime) -> None:
        UsageSampleRepository(self._session).add(
            UsageSample(
                engagement_id=mission.engagement_id,
                kind=UsageKind.TARGET_COMMAND,
                recorded_at=at,
                action_id=action.id,
                engine=ENGINE_NAME,
            )
        )

    def _kept(
        self, request: HttpCaptureRequest, result: HttpCaptureResult, *, elapsed_ms: int = 0
    ) -> Capture:
        """Return a stored response as the model may see it, and remember it."""
        if result.evidence is None or result.response is None:  # pragma: no cover - checked
            raise GatewayRefusedError("capture_failed")
        self.sent += 1
        shown, masked_body = redact(_body_text(result.response))
        headers = tuple((name, redact(value)[0]) for name, value in result.response.headers)
        capture = Capture(
            evidence_id=result.evidence.metadata.evidence_id,
            method=request.method,
            target=request.target,
            query=request.query,
            status_code=result.response.status_code,
            headers=headers,
            body=shown,
            masked=masked_body,
            identity=request.identity,
            request_body=request.body,
            request_headers=request.extra_headers,
            view=request.view,
            fragment=request.fragment,
            burst=request.burst,
            elapsed_ms=elapsed_ms,
        )
        if self._changes_rights(capture, request.content_type):
            capture = replace(capture, note=RIGHTS_NOTE)
        self.captures[capture.evidence_id] = capture
        return capture

    def _changes_rights(self, capture: Capture, content_type: str) -> bool:
        """Note a request that may have given an account other rights than it had."""
        if self._identities is None or capture.method not in _WRITES:
            return False
        change = rights_change(
            method=capture.method,
            target=capture.target,
            identity=capture.identity,
            status=capture.status_code,
            fields=_fields_sent(content_type, capture.request_body),
        )
        if change:
            self._identities.rights_changes.append(change)
        return bool(change)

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
                "burst": request.burst,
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

    def requests_left(self) -> tuple[int, int]:
        """Return how many requests the mission still permits, and how many in one minute."""
        mission = self.require_live()
        left = BudgetGate(self._session, mission).sustained_requests(at=self._clock())
        return left, mission.budget.requests_per_minute_per_domain

    def _await_budget(
        self, waiting: Iterable[Stored[Action]], *, host: str, count: int = 1
    ) -> Mission:
        """Wait out the per-minute rate; stop on any ceiling that waiting cannot fix."""
        held = tuple(waiting)
        while True:
            try:
                mission = self.require_live()
            except HuntHaltedError:
                self._cancel(*held)
                raise
            gate, now = BudgetGate(self._session, mission), self._clock()
            if gate.remaining_requests(host=host, at=now) >= count:
                return mission
            decision = gate.permits_request(host=host, at=now)
            if decision.allowed and gate.sustained_requests(at=now) < count:
                raise GatewayRefusedError("burst_exceeds_budget")
            if not decision.allowed and decision.reason != "domain_rate_limit_reached":
                self._cancel(*held)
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

    def _cancel(self, *waiting: Stored[Action]) -> None:
        for stored in waiting:
            self._move(stored, ActionState.CANCELLED)
        self._session.commit()

    def _cancel_open(self, actions: Iterable[Action]) -> None:
        """Cancel whichever of these have not ended, wherever they got to."""
        current = [self._stored(action) for action in actions]
        self._cancel(*(item for item in current if item.entity.state in _OPEN))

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
    "DEFAULT_LOGINS",
    "ENGINE_NAME",
    "Capture",
    "GatewayRefusedError",
    "HuntHaltedError",
    "TargetGateway",
    "Upload",
    "classify_request",
]
