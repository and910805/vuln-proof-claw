"""Open one page in a real browser and record what happened as ordinary evidence.

A page visit is a GET whose response is a report: what script on the page did, what it
asked the server for, and what it left on screen. It takes the same road as any other
request, so it is classified, approved, budgeted and hash-chained the same way.

The page may read, but not write. Requests other than GET and HEAD that it tries to make
are held back and listed, so opening a page cannot submit anything on an account's behalf.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

from pydantic import SecretStr

from vuln_proof_claw.agent.hunter.identities import (
    LANDED_ON,
    HuntIdentities,
    mask_secrets,
    origin_of,
)
from vuln_proof_claw.automation.browser import (
    BrowserRunRequest,
    BrowserRunResult,
    BrowserVisitError,
    IsolatedBrowserRunner,
    inventory,
)
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.execution.http_capture import (
    CaptureTransportError,
    HttpCaptureLimits,
    HttpCaptureRequest,
    HttpCaptureResponse,
)
from vuln_proof_claw.policy.scope import EngagementScope

_MAXIMUM_LISTED: Final = 80
_MAXIMUM_TEXT: Final = 20_000


@dataclass(frozen=True, slots=True)
class PageBrowser:
    """The operator's choices about the browser, the same for every visit."""

    ignore_https_errors: bool = False
    settle_ms: int = 2_000
    timeout_ms: int = 20_000
    maximum_pacing_seconds: float = 60.0
    runner: IsolatedBrowserRunner = field(default_factory=IsolatedBrowserRunner)


class PageTransport:
    """The capture transport for one visit."""

    identity = "hunter-browser/v1"

    def __init__(  # noqa: PLR0913 - each is a separate boundary the gateway sets
        self,
        browser: PageBrowser,
        scope: EngagementScope,
        identities: HuntIdentities | None,
        *,
        admits: Callable[[str, str], bool],
        interval_seconds: float,
        maximum_requests: int,
    ) -> None:
        self._browser = browser
        self._scope = scope
        self._identities = identities
        self._admits = admits
        self._interval = interval_seconds
        self._maximum = maximum_requests
        #: When each request left, for the budget. Filled in even when the visit fails.
        self.sent_at: list[datetime | None] = []

    def send(
        self, request: HttpCaptureRequest, limits: HttpCaptureLimits
    ) -> HttpCaptureResponse:
        if request.view != "browser":
            raise CaptureTransportError("transport_only_opens_pages")
        cookies: tuple[tuple[str, SecretStr], ...] = ()
        bearer: SecretStr | None = None
        before: tuple[str, ...] = ()
        if self._identities is not None:
            before = self._identities.sessions.secrets()
        if request.identity:
            if self._identities is None or origin_of(request.target) != self._identities.origin:
                raise CaptureTransportError("identity_not_for_this_origin")
            cookies, bearer = self._identities.browser_session(request.identity)
            if not cookies and bearer is None:
                raise CaptureTransportError("identity_has_no_session")
        address = f"{request.target}?{request.query}" if request.query else request.target
        try:
            visit = BrowserRunRequest(
                target=f"{address}#{request.fragment}" if request.fragment else address,
                scope=self._scope,
                timeout_ms=self._browser.timeout_ms,
                settle_ms=self._browser.settle_ms,
                ignore_https_errors=self._browser.ignore_https_errors,
                interval_seconds=self._interval,
                maximum_pacing_seconds=self._browser.maximum_pacing_seconds,
                cookies=cookies,
                bearer=bearer,
                admits=self._admits,
                maximum_requests=self._maximum,
                capture_content=True,
            )
            result = asyncio.run(self._browser.runner.run(visit))
        except BrowserVisitError as error:
            self.sent_at = [item.sent_at for item in error.observed_requests]
            raise CaptureTransportError("browser_visit_failed") from error
        except DomainValidationError as error:
            raise CaptureTransportError("browser_visit_refused") from error
        except RuntimeError as error:
            raise CaptureTransportError("browser_unavailable") from error
        self.sent_at = [item.sent_at for item in result.observed_requests]
        if result.status_code is None:
            raise CaptureTransportError("browser_got_no_response")
        after: tuple[str, ...] = ()
        if self._identities is not None:
            if request.identity:
                self._identities.sessions.keep_current(
                    request.identity,
                    tuple(("set-cookie", f"{name}={value}") for name, value in result.cookies),
                )
            after = self._identities.sessions.secrets()
        # Cut by characters with room for the widest encoding, so the limit always holds.
        body = page_report(result)[: limits.max_response_bytes // 4].encode()
        response = HttpCaptureResponse(
            status_code=result.status_code,
            final_target=request.target,
            headers=(
                ("content-type", "text/plain; charset=utf-8"),
                (LANDED_ON, result.final_url),
            ),
            body=body,
            duration_ms=0,
        )
        secrets = sorted({*before, *after}, key=len, reverse=True)
        return mask_secrets(response, secrets, issued_to_identity=bool(request.identity))


def _listed(title: str, lines: list[str]) -> list[str]:
    if not lines:
        return []
    more = [f"- and {len(lines) - _MAXIMUM_LISTED} more"] if len(lines) > _MAXIMUM_LISTED else []
    return [title, *(f"- {line}" for line in lines[:_MAXIMUM_LISTED]), *more, ""]


def page_report(result: BrowserRunResult) -> str:
    """Return the visit as text. What script did comes first, before anything the page wrote."""
    lines = [
        *(f"script opened a dialog: {text!r}" for text in result.dialogs),
        *([] if result.dialogs else ["no dialog was opened by script"]),
        f"address when the visit ended: {result.final_url}",
        f"title: {result.title}",
        "",
    ]
    if result.cut_short:
        lines += ["the visit was cut short by the request budget; parts of the page may be missing"]
    lines += _listed(
        "requests the page made:",
        [f"{method} {path}" for method, path in inventory(result.api_requests)],
    )
    lines += _listed(
        "requests the page tried to make, held back because they may change something:",
        list(dict.fromkeys(f"{method} {url}" for method, url in result.held_requests)),
    )
    lines += _listed(
        "requests refused because they leave the scope:",
        list(dict.fromkeys(result.blocked_requests)),
    )
    lines += _listed("console:", list(result.console))
    lines += [
        "visible text:",
        result.text[:_MAXIMUM_TEXT],
        "",
        "document after scripts ran:",
        result.html,
    ]
    return "\n".join(lines)


__all__ = ["PageBrowser", "PageTransport", "page_report"]
