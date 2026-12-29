"""Recover a target's surface by watching a browser use it.

Satisfies the same ``Reconnaissance`` protocol as
:class:`~vuln_proof_claw.agent.recon.SpaReconnaissance`, so the mission loop treats it
identically: whatever it recovers goes to the endpoint classifier, and the classifier
alone decides what may be called.

The difference is where the paths come from. Reading a bundle recovers the strings an
application was *written* with, and those are not always the strings it *sends*: on one
live target every path in the JavaScript was missing the ``/api`` prefix the client
prepends at run time, so a sweep built from them would have probed a hundred and
ninety-five endpoints that do not exist, had every one suppressed as "no handler
reached", and reported a clean result for a surface it never touched. A wrong negative
that looks tidy is worse than a crash, because nothing asks you to go back and check.

An observed request carries no such gap. It is what left the browser.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime

from vuln_proof_claw.agent.endpoints import classify_all
from vuln_proof_claw.agent.recon import ReconResult
from vuln_proof_claw.automation.browser import (
    BrowserRunRequest,
    BrowserRunResult,
    BrowserVisitError,
    IsolatedBrowserRunner,
    LoginInstruction,
    inventory,
)
from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.policy.scope import EngagementScope, evaluate_scope

_LOGGER = logging.getLogger(__name__)

_DEFAULT_TIMEOUT_MS = 30_000
_DEFAULT_SETTLE_MS = 6_000


@dataclass
class BrowserReconnaissance:
    """Drive one bounded browser visit and classify what the application requested."""

    scope: EngagementScope
    base_url: str
    timeout_ms: int = _DEFAULT_TIMEOUT_MS
    settle_ms: int = _DEFAULT_SETTLE_MS
    ignore_https_errors: bool = False
    interval_seconds: float = 2.0
    """Spacing between requests, set by the caller from the engagement's rate limit."""

    login: LoginInstruction | None = None
    """Sign in through the page before observing.

    Unauthenticated, a browser sees whatever the login screen itself fetches — on one
    target, three endpoints out of a surface of two hundred. The application only
    *uses* its API once someone is logged in, and using it is the whole point of
    watching. The credential lives in the instruction as a secret and reaches only the
    browser's own form fill; nothing here reads it, logs it, or records it.
    """

    runner: IsolatedBrowserRunner = field(default_factory=IsolatedBrowserRunner)

    def discover(self, *, at: datetime | None = None) -> ReconResult:
        """Visit the target once and report the surface it used.

        The protocol is synchronous and the browser is not, so the event loop is owned
        here. A failure is returned as an error rather than raised: the mission loop
        already treats a lost reconnaissance pass as a delay, and a browser is the part
        most likely to be missing, mis-installed, or slow.
        """
        moment = at or datetime.now(UTC)
        try:
            request = self._request()
        except Exception as error:  # noqa: BLE001 - a bad request is a reported error
            _LOGGER.warning("browser reconnaissance refused: %s", error)
            return ReconResult(base_url=self.base_url, errors=(str(error),))

        try:
            result = asyncio.run(self.runner.run(request))
        except Exception as error:  # noqa: BLE001 - recon must not fail the cycle
            _LOGGER.warning("browser reconnaissance failed: %s", error)
            return ReconResult(
                base_url=self.base_url,
                errors=(f"{type(error).__name__}: {str(error)[:160]}",),
                # A visit that failed half-way still put requests on the wire.
                sent_at=tuple(
                    sent.sent_at or moment for sent in error.observed_requests
                )
                if isinstance(error, BrowserVisitError)
                else (),
            )

        observed = result.api_requests
        errors: list[str] = []
        if result.blocked_requests:
            # Reported, not silently dropped: a page reaching outside the engagement is
            # worth an operator knowing about even though the browser refused it.
            distinct = sorted(set(result.blocked_requests))
            errors.append(
                f"{len(distinct)} out-of-scope request(s) blocked, first: {distinct[0][:120]}"
            )

        if result.blocked_websockets:
            errors.append(
                f"{len(result.blocked_websockets)} WebSocket connection(s) refused; "
                "the browser opens none"
            )
        if result.pacing_exhausted:
            errors.append("visit cut short: the request rate left no time to finish it")
        for message in errors:
            _LOGGER.warning("browser reconnaissance: %s", message)

        return ReconResult(
            base_url=self._landed_on(result),
            classifications=classify_all(inventory(observed)),
            errors=tuple(errors),
            sent_at=tuple(
                request.sent_at or moment for request in result.observed_requests
            ),
        )

    def _landed_on(self, result: BrowserRunResult) -> str:
        """Return where the visit ended, unless that is no address of the target's.

        A page that sends itself somewhere refused ends on the browser's own error page.
        """
        try:
            decision = evaluate_scope(result.final_url, self.scope, at=datetime.now(UTC))
        except DomainValidationError:
            return self.base_url
        return result.final_url if decision.allowed else self.base_url

    def _request(self) -> BrowserRunRequest:
        return BrowserRunRequest(
            target=self.base_url,
            scope=self.scope,
            login=self.login,
            timeout_ms=self.timeout_ms,
            settle_ms=self.settle_ms,
            ignore_https_errors=self.ignore_https_errors,
            interval_seconds=self.interval_seconds,
        )


__all__ = ["BrowserReconnaissance"]
