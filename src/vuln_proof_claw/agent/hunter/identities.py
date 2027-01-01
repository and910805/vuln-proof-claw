"""Let the hunter act as a supplied test account without ever holding its credentials.

A model names an identity. The password, the cookie and the token stay here: they are
added to a request as it leaves and masked out of the response before it is stored, so
neither the model nor the evidence chain sees one.
"""

from __future__ import annotations

import re
import ssl
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from threading import Barrier, BrokenBarrierError
from typing import Final
from urllib.parse import quote, urljoin, urlsplit

from pydantic import SecretStr

from vuln_proof_claw.agent.authsession import (
    AuthenticationError,
    IdentitySessions,
    ProbeError,
)
from vuln_proof_claw.config.identities import IdentityBundle, ResolvedCredential
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.execution.http_capture import (
    BODY_METHODS,
    CaptureTransportError,
    HttpCaptureLimits,
    HttpCaptureRequest,
    HttpCaptureResponse,
)
from vuln_proof_claw.execution.pinned_auth_http import PinnedAuthTransport
from vuln_proof_claw.execution.pinned_http import PinnedHttpTransport
from vuln_proof_claw.policy.scope import EngagementScope, normalize_target

SESSION_MASK: Final = "[session secret]"
#: Header of a page report that says where the browser ended up.
LANDED_ON: Final = "landed-on"
#: A shorter value would also match unrelated text and damage the evidence.
_MINIMUM_SECRET_LENGTH: Final = 6
#: Every login is a real login on the target. Past this many, something is wrong.
_MAXIMUM_LOGINS: Final = 20
_COOKIE_VALUE: Final = re.compile(r"^([^=;]+)=[^;]*")
#: A signed token issued in a response. Without its signature it cannot be used, and
#: what it claims stays readable.
_SIGNED_TOKEN: Final = re.compile(rb"\b(eyJ[\w-]{8,}\.[\w-]{8,})\.[\w-]{16,}")
_UNAUTHENTICATED: Final = 401
_REDIRECTS: Final = range(300, 400)


class IdentityLoginError(Exception):
    """The identity could not log in, so nothing can be concluded from its requests."""


def origin_of(url: str) -> tuple[str, str, int]:
    target = normalize_target(url)
    return (target.scheme, target.host, target.port)


class HuntIdentities:
    """The accounts one hunt may use, shared by the hunter and every verifier."""

    def __init__(
        self,
        scope: EngagementScope,
        bundle: IdentityBundle,
        credentials: dict[str, ResolvedCredential],
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._bundle = bundle
        self._login = bundle.login
        self.origin = origin_of(bundle.base_url)
        self.base_url = bundle.base_url
        self.sessions = IdentitySessions(
            transport=PinnedAuthTransport(
                scope,
                login_path=None if self._login is None else self._login.path,
                ssl_context=ssl_context,
            ),
            bundle=bundle,
            credentials=credentials,
            scope=scope,
        )
        self.logins: dict[str, int] = {}
        self.failures: dict[str, str] = {}
        self._confirmed_denials: set[tuple[str, str, str]] = set()

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(item.name for item in self._bundle.identities if item.credentials)

    @property
    def requests_per_login(self) -> int:
        return 2 if self._login is not None and self._login.csrf_field else 1

    def describe(self) -> list[str]:
        """Describe each account to the model: name, role, and what it owns."""
        return [
            f"- {item.name} (role: {item.role})"
            + (f", owns: {', '.join(item.owns)}" if item.owns else "")
            for item in self._bundle.identities
            if item.credentials
        ]

    def is_login_path(self, target: str) -> bool:
        return (
            self._login is not None
            and origin_of(target) == self.origin
            and urlsplit(target).path.rstrip("/").lower() == self._login.path.rstrip("/").lower()
        )

    def log_in(self, name: str, *, at: datetime) -> None:
        """Log in once. A failure is final: repeating it could lock the account."""
        if self.logins.get(name, 0) >= _MAXIMUM_LOGINS:
            self.failures[name] = "the session kept ending"
            raise IdentityLoginError(self.failures[name])
        self.logins[name] = self.logins.get(name, 0) + 1
        try:
            self.sessions.authenticate(name, at=at)
        except (
            AuthenticationError,
            ProbeError,
            CaptureTransportError,
            DomainValidationError,
        ) as error:
            self.failures[name] = str(error)
            raise IdentityLoginError(self.failures[name]) from error

    def looks_logged_out(
        self, name: str, target: str, status: int, headers: tuple[tuple[str, str], ...]
    ) -> bool:
        """Return whether a response is what an expired session looks like.

        An expired session answers every request with a refusal, which reads exactly like
        a target that checks access properly.
        """
        if (name, target, str(status)) in self._confirmed_denials:
            return False
        if status == _UNAUTHENTICATED:
            return True
        given = dict(headers)
        landed = given.get("location", "") if status in _REDIRECTS else given.get(LANDED_ON)
        if self._login is None or landed is None or self.is_login_path(target):
            return False
        location = urlsplit(urljoin(target, landed)).path
        return location.rstrip("/") in {
            self._login.path.rstrip("/"),
            self._login.token_path.rstrip("/"),
        }

    def browser_session(
        self, name: str
    ) -> tuple[tuple[tuple[str, SecretStr], ...], SecretStr | None]:
        """Return the cookies and the token to load into a browser."""
        cookies: list[tuple[str, SecretStr]] = []
        bearer: SecretStr | None = None
        for header, value in self.sessions.cookie_header(name):
            if header == "cookie":
                pairs = (pair.partition("=") for pair in value.split("; "))
                cookies += [(key, SecretStr(text)) for key, _, text in pairs]
            else:
                bearer = SecretStr(value.removeprefix("Bearer "))
        return tuple(cookies), bearer

    def confirm_denial(self, name: str, target: str, status: int) -> None:
        """Remember that a fresh session is refused here too, so it is not renewed again."""
        self._confirmed_denials.add((name, target, str(status)))


class IdentityTransport(PinnedHttpTransport):
    """The pinned transport, able to carry a body and a named identity's session."""

    identity = "pinned-identity-http/v1"

    def __init__(
        self,
        scope: EngagementScope,
        identities: HuntIdentities | None = None,
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(scope, ssl_context=ssl_context)
        self._identities = identities

    def send(
        self, request: HttpCaptureRequest, limits: HttpCaptureLimits
    ) -> HttpCaptureResponse:
        headers = self._headers_for(request)
        before = self._secrets()
        return self._received(request, self._exchange(request, limits, headers=headers), before)

    def send_together(
        self, requests: Sequence[HttpCaptureRequest], limits: HttpCaptureLimits
    ) -> list[HttpCaptureResponse | Exception]:
        """Connect every request first, then release them all at once.

        If one cannot connect, none is sent: fewer requests than asked for would answer a
        different question.
        """
        prepared = [(request, self._headers_for(request)) for request in requests]
        before = self._secrets()
        gate = Barrier(len(prepared), timeout=limits.timeout_seconds)

        def exchange(
            item: tuple[HttpCaptureRequest, tuple[tuple[str, str], ...]],
        ) -> HttpCaptureResponse | Exception:
            released = False

            def ready() -> None:
                nonlocal released
                gate.wait()
                released = True

            try:
                return self._exchange(item[0], limits, headers=item[1], ready=ready)
            except BrokenBarrierError:
                return CaptureTransportError("burst_could_not_start")
            except Exception as error:  # noqa: BLE001 - each request fails on its own
                if not released:
                    gate.abort()
                return error

        with ThreadPoolExecutor(max_workers=len(prepared)) as pool:
            outcomes = list(pool.map(exchange, prepared))
        # Sessions are not shared between threads, so they are only updated here.
        return [
            outcome
            if isinstance(outcome, Exception)
            else self._received(request, outcome, before)
            for request, outcome in zip(requests, outcomes, strict=True)
        ]

    def _headers_for(self, request: HttpCaptureRequest) -> tuple[tuple[str, str], ...]:
        if request.view:
            raise CaptureTransportError("transport_does_not_open_pages")
        headers = (*request.headers, *request.extra_headers)
        if request.method in BODY_METHODS:
            headers = (*headers, ("content-type", request.content_type))
        if request.identity:
            if self._identities is None:
                raise CaptureTransportError("identity_unavailable")
            # A session belongs to the application it was issued by. Scope may allow
            # other hosts, and none of them should be handed this account.
            if origin_of(request.target) != self._identities.origin:
                raise CaptureTransportError("identity_not_for_this_origin")
            session = self._identities.sessions.cookie_header(request.identity)
            if not session:
                raise CaptureTransportError("identity_has_no_session")
            headers = (*headers, *session)
        return headers

    def _secrets(self) -> tuple[str, ...]:
        return () if self._identities is None else tuple(self._identities.sessions.secrets())

    def _received(
        self, request: HttpCaptureRequest, response: HttpCaptureResponse, before: tuple[str, ...]
    ) -> HttpCaptureResponse:
        """Keep a renewed session and mask every session value, old and new."""
        if self._identities is None:
            return response
        sessions = self._identities.sessions
        if request.identity:
            sessions.keep_current(request.identity, response.headers)
        secrets = sorted({*before, *sessions.secrets()}, key=len, reverse=True)
        return mask_secrets(response, secrets, issued_to_identity=bool(request.identity))


def mask_secrets(
    response: HttpCaptureResponse, secrets: list[str], *, issued_to_identity: bool
) -> HttpCaptureResponse:
    body = response.body
    headers = response.headers
    for secret in secrets:
        if len(secret) < _MINIMUM_SECRET_LENGTH:
            continue
        for form in {secret, quote(secret, safe="")}:
            body = body.replace(form.encode(), SESSION_MASK.encode())
            headers = tuple(
                (name, value.replace(form, SESSION_MASK)) for name, value in headers
            )
    if issued_to_identity:
        body = _SIGNED_TOKEN.sub(rb"\1.[signature]", body)
        headers = tuple(
            (
                name,
                _COOKIE_VALUE.sub(rf"\1={SESSION_MASK}", value) if name == "set-cookie" else value,
            )
            for name, value in headers
        )
    return replace(response, body=body, headers=headers)


__all__ = [
    "LANDED_ON",
    "SESSION_MASK",
    "HuntIdentities",
    "IdentityLoginError",
    "IdentityTransport",
    "mask_secrets",
    "origin_of",
]
