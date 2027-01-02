"""Find addresses that the target never mentions, from names the model expects it to use.

A model guesses well what an application of some kind calls its parts, and badly when it has
to try the guesses one at a time: each costs a whole turn. Here it gives a list, code asks for
every entry, and only what exists comes back. There is no built-in word list.

An address is often a noun and an action, and a model that writes out whole addresses skips
most of the pairs. So it may write ``/api/{orders,users}/{import,export}``.

Every request goes through the same gateway as the model's own.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from itertools import islice
from typing import Final
from urllib.parse import urlsplit

from vuln_proof_claw.agent.hunter.checks import alike
from vuln_proof_claw.agent.hunter.gateway import Capture, GatewayRefusedError, TargetGateway

MAXIMUM_AT_ONCE: Final = 2_500
#: One call may not keep a hunt waiting longer than this at the permitted rate.
_LONGEST_MINUTES: Final = 10
#: What guessing may use of the requests the mission has left.
_BUDGET_SHARE: Final = 0.5
_LONGEST_PATH: Final = 160
_MOST_READ: Final = 10_000
_PATH: Final = re.compile(r"/[\w.~@:/-]*")
_CHOICE: Final = re.compile(r"\{([^{}]*)\}")
_NOBODY: Final = "vpc-no-such-name-4b81c6"
#: Refusals that every further guess would meet as well.
_HOPELESS: Final = frozenset({"approval_required", "preset_action_type_mismatch"})


def spelled_out(pattern: str) -> Iterator[str]:
    """Yield every address that a pattern with ``{a,b}`` choices stands for."""
    choice = _CHOICE.search(pattern)
    if choice is None:
        yield pattern
        return
    for word in choice[1].split(","):
        yield from spelled_out(
            f"{pattern[: choice.start()]}{word.strip()}{pattern[choice.end() :]}"
        )


@dataclass(slots=True)
class AddressSearch:
    """The guesses of one hunt, and what they found."""

    origin: str
    limit: int
    tried: int = 0
    found: list[Capture] = field(default_factory=list)
    #: Set at the first call, so that one call after another cannot use up the mission.
    _ceiling: int | None = None
    _asked: set[tuple[str, str]] = field(default_factory=set)
    _missing: dict[tuple[str, str], Capture | None] = field(default_factory=dict)

    @property
    def left(self) -> int:
        return max(0, self.limit - self.tried)

    def was_guess(self, method: str, path: str) -> bool:
        return (method, path.rstrip("/")) in self._asked or path.endswith(f"/{_NOBODY}")

    def look(self, gateway: TargetGateway, method: str, paths: Sequence[str]) -> str:
        """Ask for each path without a login. Return what the model should read."""
        every = (path.strip().rstrip("/") for text in paths for path in spelled_out(text))
        wanted = list(dict.fromkeys(islice(every, _MOST_READ)))
        known = {
            path.rstrip("/") for used, path in (*gateway.attempted, *self._asked) if used == method
        }
        usable = [
            path
            for path in wanted
            if path not in known
            and len(path) <= _LONGEST_PATH
            and _PATH.fullmatch(path)
            and ".." not in path
        ]
        permitted, per_minute = gateway.requests_left()
        if self._ceiling is None:
            self._ceiling = int(permitted * _BUDGET_SHARE)
            self.limit = min(self.limit, self.tried + self._ceiling)
        now = usable[
            : min(
                MAXIMUM_AT_ONCE,
                self.left,
                per_minute * _LONGEST_MINUTES,
                permitted,
            )
        ]
        # A guess is not an examination, so it must not count as one when coverage is checked.
        examined = set(gateway.attempted)
        found: list[Capture] = []
        refused = 0
        stopped = ""
        try:
            for path in now:
                self._asked.add((method, path))
                try:
                    capture = self._ask(gateway, method, path)
                    self.tried += 1
                    if self._exists(gateway, method, path, capture):
                        found.append(capture)
                except GatewayRefusedError as error:
                    refused += 1
                    if error.code in _HOPELESS:
                        stopped = error.code
                        break
        finally:
            gateway.attempted.clear()
            gateway.attempted.update(examined)
        self.found += found
        lines = [
            f"asked for {len(now)} addresses with {method}; {len(found)} exist, {refused} were "
            f"not sent, {len(wanted) - len(usable)} were known already or not a plain path, "
            f"{len(usable) - len(now)} were over the limit; {self.left} guesses left"
        ]
        if stopped:
            lines.append(f"stopped: {stopped}")
        lines += [
            f"- {method} {urlsplit(item.target).path}: HTTP {item.status_code}, "
            f"{len(item.body)} characters, evidence_id {item.evidence_id}"
            for item in found
        ]
        if found:
            lines.append("These exist but have not been examined. Examine each one.")
        return "\n".join(lines)

    def _ask(self, gateway: TargetGateway, method: str, path: str) -> Capture:
        url = f"{self.origin}{path}"
        if method == "POST":
            return gateway.send("POST", url, content_type="application/json", body="{}")
        return gateway.send("GET", url)

    def _exists(self, gateway: TargetGateway, method: str, path: str, capture: Capture) -> bool:
        """Compare with a neighbour that cannot exist, which some targets answer with 200."""
        folder = path.rpartition("/")[0]
        if (method, folder) not in self._missing:
            try:
                answer = self._ask(gateway, method, f"{folder}/{_NOBODY}")
            except GatewayRefusedError:
                self._missing[method, folder] = None
            else:
                self.tried += 1
                self._missing[method, folder] = answer
        missing = self._missing[method, folder]
        if missing is None:
            return False
        return capture.status_code != missing.status_code or not alike(capture, missing)

    def as_document(self) -> dict[str, object]:
        return {
            "tried": self.tried,
            "found": [
                {
                    "method": item.method,
                    "path": urlsplit(item.target).path,
                    "status": item.status_code,
                    "evidence_id": item.evidence_id,
                }
                for item in self.found
            ],
        }


__all__ = ["MAXIMUM_AT_ONCE", "AddressSearch", "spelled_out"]
