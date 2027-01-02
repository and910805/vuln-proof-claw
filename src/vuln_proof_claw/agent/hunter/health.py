"""Notice when the target itself has stopped working, and stop testing it.

A target that fails answers every test the same way, so a hunt that carries on learns
nothing, spends money on it, and records true claims as undecided. Testing may also be
what broke it. This module remembers ordinary pages that worked, asks for them again when
errors pile up, waits a limited time for the target to recover, and otherwise ends the run
with the last writes that were sent before it failed.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Final
from urllib.parse import urlsplit

from vuln_proof_claw.agent.hunter.gateway import (
    Capture,
    GatewayRefusedError,
    HuntHaltedError,
    TargetGateway,
)
from vuln_proof_claw.agent.hunter.identities import HuntIdentities
from vuln_proof_claw.execution.http_capture import BODY_METHODS

TARGET_DOWN: Final = "target_stopped_working"
_SUCCESS: Final = range(200, 300)
_BROKEN: Final = 500
#: Errors at one address are what a test of that address looks like. Errors at several, close
#: together, are not.
_RECENT: Final = 10
_ERRORS: Final = 3
_PLACES: Final = 2
_PAGES_PER_ACCOUNT: Final = 3
_LAST_WRITES: Final = 5
_SECOND_LOOK_SECONDS: Final = 3.0
_WAIT_SLICE_SECONDS: Final = 10.0
#: Each look may cost an account one login, and those are limited.
_MAXIMUM_LOOKS: Final = 10
#: The request left and no answer came back. Every other refusal is about the request.
_NO_ANSWER: Final = frozenset({"network_transport_failed", "transport_request_failed"})
#: A login that failed because the server did, not because of the credentials.
_SERVER_FAULT: Final = re.compile(r"returned 5\d\d$|^transport_request_failed$")


@dataclass(frozen=True, slots=True)
class Outage:
    """One time the target stopped working."""

    noticed_at: datetime
    failing: tuple[str, ...]
    #: The last requests before it that could have changed something, oldest first.
    writes_before: tuple[Capture, ...]
    recovered: bool

    def as_document(self) -> dict[str, object]:
        return {
            "noticed_at": self.noticed_at.isoformat(),
            "failing": list(self.failing),
            "writes_before": [
                {"evidence_id": item.evidence_id, "method": item.method, "url": item.url}
                for item in self.writes_before
            ],
            "recovered": self.recovered,
        }


class TargetHealth:
    """Watches every response of a run, whichever role asked for it."""

    def __init__(  # noqa: PLR0913 - each is a separate boundary the caller must choose
        self,
        gateway: TargetGateway,
        *,
        identities: HuntIdentities | None,
        wait_seconds: float,
        clock: Callable[[], datetime],
        sleep: Callable[[float], None],
        progress: Callable[[str], None],
    ) -> None:
        # A gateway of its own, without a preset, so that it can only ask ordinary questions.
        self._gateway = gateway
        self._identities = identities
        self._wait_seconds = wait_seconds
        self._clock = clock
        self._sleep = sleep
        self._progress = progress
        self._read: dict[str, int] = {}
        self._known: dict[str, list[Capture]] = {}
        self._recent: deque[tuple[str, bool]] = deque(maxlen=_RECENT)
        self._writes: deque[Capture] = deque(maxlen=_LAST_WRITES)
        self.outages: list[Outage] = []

    @property
    def sent(self) -> int:
        return self._gateway.sent

    @property
    def down(self) -> bool:
        return bool(self.outages) and not self.outages[-1].recovered

    def skip(self, gateway: TargetGateway) -> None:
        """Treat what this gateway was handed from another one as already read."""
        self._read[gateway.actor] = len(gateway.captures)

    def watch(self, gateway: TargetGateway) -> str:
        """Read what this gateway received since the last call.

        Returns a note for the model if the target failed and came back. Halts the run if it
        failed and did not.
        """
        before = self._read.get(gateway.actor, 0)
        new = list(gateway.captures.values())[before:]
        self._read[gateway.actor] = before + len(new)
        for capture in new:
            self._remember(capture)
        if not self._suspicious() and not self._locked_out():
            return ""
        self._recent.clear()
        failing = self._failing()
        if failing:
            self._sleep(_SECOND_LOOK_SECONDS)
            failing = self._failing()
        return self._wait(failing) if failing else ""

    def _remember(self, capture: Capture) -> None:
        path = urlsplit(capture.target).path
        self._recent.append((path, capture.status_code >= _BROKEN))
        if capture.method in BODY_METHODS:
            self._writes.append(capture)
        if (
            capture.method != "GET"
            or capture.status_code not in _SUCCESS
            or capture.view
            or capture.burst
            or capture.query
            or capture.request_headers
        ):
            return
        pages = self._known.setdefault(capture.identity, [])
        if all(capture.target != item.target for item in pages):
            # The first is the plainest page seen. Newer ones replace each other.
            del pages[1 : 2 + len(pages) - _PAGES_PER_ACCOUNT]
            pages.append(capture)

    def _suspicious(self) -> bool:
        broken = [path for path, failed in self._recent if failed]
        return len(broken) >= _ERRORS and len(set(broken)) >= _PLACES

    def _locked_out(self) -> list[str]:
        """Return the accounts that could not log in because the server failed."""
        failures = {} if self._identities is None else self._identities.failures
        return [name for name, why in failures.items() if _SERVER_FAULT.search(why)]

    def _failing(self) -> tuple[str, ...]:
        """Ask again for pages that worked. Return those that fail, if that says enough."""
        if self._identities is not None:
            # Their credentials were never refused, so they may try once more.
            for name in self._locked_out():
                del self._identities.failures[name]
        asked = 0
        failing: dict[str, str] = {}
        for identity, pages in self._known.items():
            for page in pages:
                try:
                    status = self._gateway.send("GET", page.url, identity=identity).status_code
                except GatewayRefusedError as error:
                    if error.code not in _NO_ANSWER and identity not in self._locked_out():
                        continue
                    status = _BROKEN
                asked += 1
                if status >= _BROKEN:
                    failing[page.target] = f"{page.url} as {identity or 'no login'}"
        # One page may be broken by what was stored in it. Two did not both break that way.
        enough = len(failing) >= _PLACES or (bool(failing) and asked == len(failing))
        return tuple(failing.values()) if enough else ()

    def _wait(self, failing: tuple[str, ...]) -> str:
        noticed = self._clock()
        writes = tuple(self._writes)
        self._progress(
            f"the target stopped working: {', '.join(failing)}. Waiting up to "
            f"{self._wait_seconds:.0f} seconds. Last writes before it: "
            + ("; ".join(f"{item.method} {item.url}" for item in writes) or "none")
        )
        pause = max(_WAIT_SLICE_SECONDS, self._wait_seconds / _MAXIMUM_LOOKS)
        waited = 0.0
        recovered = False
        while not recovered and waited < self._wait_seconds:
            self._sleep(pause)
            waited += pause
            recovered = not self._failing()
        self.outages.append(Outage(noticed, failing, writes, recovered))
        if not recovered:
            raise HuntHaltedError(TARGET_DOWN)
        self._recent.clear()
        self._progress("the target works again")
        return (
            "The target stopped working for a while and works again now. Errors just before this "
            "say nothing about a weakness; ask again. Do not repeat what was sent right before "
            "it: " + ("; ".join(f"{item.method} {item.url}" for item in writes) or "nothing")
        )


__all__ = ["TARGET_DOWN", "Outage", "TargetHealth"]
