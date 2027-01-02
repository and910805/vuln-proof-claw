"""What a model must show before a claim is recorded, checked by code.

A model can write a convincing paragraph about a response it never received. None of
these checks read the paragraph. They ask whether the cited responses exist in this run,
whether the two are comparable, and whether the quoted proof is really in one and really
absent from the other.

Passing means the claim is worth a second look, not that it is true. That second look is
the verifier's job.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import unquote_plus, urlsplit

from vuln_proof_claw.agent.hunter.gateway import Capture
from vuln_proof_claw.domain.enums import FindingSeverity
from vuln_proof_claw.execution.http_capture import BODY_METHODS

_MINIMUM_QUOTE_LENGTH: Final = 6
#: Headers that differ between any two responses, so quoting one proves nothing.
_VOLATILE_HEADERS: Final = frozenset(
    {"date", "age", "etag", "expires", "last-modified", "set-cookie", "content-length"}
    | {"x-request-id", "x-correlation-id", "x-trace-id", "traceparent", "cf-ray", "x-runtime"}
)
_NEEDS_CONTROL: Final = frozenset({FindingSeverity.HIGH, FindingSeverity.CRITICAL})


class ClaimRejectedError(Exception):
    """The claim does not hold together. The message is written for the model."""


@dataclass(frozen=True, slots=True)
class Proof:
    """A pair of responses and the text that tells them apart."""

    payload: Capture
    control: Capture | None
    quote: str

    @property
    def quote_is_echo(self) -> bool:
        """Return whether the quote is only the request's own input coming back."""
        headers = [value for _name, value in self.payload.request_headers]
        sent = (self.payload.url, self.payload.fragment, self.payload.request_body, *headers)
        return any(self.quote in text or self.quote in unquote_plus(text) for text in sent)


def provable_text(capture: Capture) -> str:
    """Return the parts of a response a quote may be taken from."""
    lines = [f"HTTP {capture.status_code}"]
    lines += [
        f"{name}: {value}"
        for name, value in capture.headers
        if name.lower() not in _VOLATILE_HEADERS
    ]
    lines += [capture.slow] if capture.slow else []
    return "\n".join([*lines, "", capture.body])


def same_kind(first: Capture, second: Capture) -> bool:
    """Return whether both only read, or both write with the same method."""
    return first.method == second.method or not {first.method, second.method} & BODY_METHODS


def comparable(first: Capture, second: Capture) -> bool:
    """Return whether two requests differ little enough to be a payload and its control.

    Same origin and same path shape, with at most one path segment changed. Anything
    looser would let any two different pages count as a comparison. The two may be sent as
    different accounts, which is what an access control comparison is.
    """
    if not same_kind(first, second) or first.view != second.view:
        return False
    left, right = urlsplit(first.target), urlsplit(second.target)
    if (left.scheme, left.netloc) != (right.scheme, right.netloc):
        return False
    ours, theirs = left.path.split("/"), right.path.split("/")
    if len(ours) != len(theirs):
        return False
    return sum(a != b for a, b in zip(ours, theirs, strict=True)) <= 1


def check_proof(
    captures: Mapping[str, Capture],
    *,
    payload_id: str,
    control_id: str,
    quote: str,
    severity: FindingSeverity,
) -> Proof:
    """Return the proof, or raise with the one thing that is wrong with it."""
    payload = captures.get(payload_id)
    if payload is None:
        raise ClaimRejectedError(
            f"payload evidence '{payload_id}' was not captured by you in this run"
        )
    if len(quote.strip()) < _MINIMUM_QUOTE_LENGTH:
        raise ClaimRejectedError(
            f"proof_quote must be at least {_MINIMUM_QUOTE_LENGTH} characters"
        )
    if quote not in provable_text(payload):
        raise ClaimRejectedError(
            "proof_quote does not appear verbatim in the payload response; copy it exactly "
            "from the status line, a stable header, or the body"
        )
    if not control_id:
        if severity in _NEEDS_CONTROL:
            raise ClaimRejectedError(
                "high and critical claims need a control response: the same request without "
                "the payload, for a different object, or from a different account"
            )
        return Proof(payload, None, quote)
    control = captures.get(control_id)
    if control is None:
        raise ClaimRejectedError(
            f"control evidence '{control_id}' was not captured by you in this run"
        )
    if control.evidence_id == payload.evidence_id:
        raise ClaimRejectedError("payload and control must be two different responses")
    if not comparable(payload, control):
        raise ClaimRejectedError(
            "payload and control are not comparable: use the same endpoint and method, "
            "changing only the query, the body, the headers, the account, or one path segment, "
            "and open both in the browser or neither"
        )
    if quote in provable_text(control):
        raise ClaimRejectedError(
            "proof_quote also appears in the control response, so it does not show a "
            "difference"
        )
    return Proof(payload, control, quote)


__all__ = ["ClaimRejectedError", "Proof", "check_proof", "comparable", "provable_text", "same_kind"]
