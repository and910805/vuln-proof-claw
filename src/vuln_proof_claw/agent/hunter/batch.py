"""Carry out a list of requests that the model wrote down at once.

Some questions take dozens of requests that differ in one value, or a few that each need
something from the answer before. Asked one at a time, every one costs a whole turn, so a
model gives up after two or three. Here it writes the list, code sends it, and a summary
comes back.

This is not a programming language, on purpose. There is no code to run and no way around
the gateway: each request is classified, approved, budgeted and stored exactly as if the
model had sent it alone, and one that is refused stays refused.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import product
from types import MappingProxyType
from typing import Final
from urllib.parse import quote

from vuln_proof_claw.agent.hunter.gateway import Capture, GatewayRefusedError, TargetGateway

MAXIMUM_REQUESTS: Final = 300
_MOST_STEPS: Final = 10
_MOST_ROWS: Final = 60
_LONGEST_SAVED: Final = 4_000
_SHOWN_CHARACTERS: Final = 9_000
_BODY_PREVIEW: Final = 700
_MOST_MATCHES: Final = 5
_LONGEST_MATCH: Final = 300
#: Text that a pattern is tried on. A model's pattern may be slow on a long one.
_SEARCHED: Final = 100_000
_ROUNDS: Final = 8
#: A group that repeats and is repeated itself can take longer than the run.
_SLOW_PATTERN: Final = re.compile(r"\([^()]*[+*][^()]*\)[+*{]")
_RANGE: Final = re.compile(r"(-?\d{1,12})\.\.(-?\d{1,12})")
_NAME: Final = re.compile(r"[A-Za-z_]\w{0,40}")
_REFERENCE: Final = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_-]*)")
#: Nothing came back. Several in a row mean that asking on is pointless.
_NO_ANSWER: Final = frozenset({"network_transport_failed", "transport_request_failed"})
_MOST_UNANSWERED: Final = 4
#: Refusals that the same step would meet every time.
_HOPELESS: Final = frozenset({"approval_required", "preset_action_type_mismatch"})

_STEP_FIELDS: Final = MappingProxyType(
    {
        "method": str,
        "url": str,
        "identity": str,
        "body_type": str,
        "body": str,
        "headers": list,
        "save": dict,
    }
)
_METHODS: Final = ("GET", "HEAD", "POST", "PATCH")
_BODY_TYPES: Final = MappingProxyType(
    {"none": "", "json": "application/json", "form": "application/x-www-form-urlencoded"}
)


class BatchError(Exception):
    """The list cannot be carried out as written. The message is for the model."""


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _signed(text: str) -> str:
    """Return the HS256 signature over ``key:text``, as a token carries it."""
    key, _, message = text.partition(":")
    return _base64url(hmac.new(key.encode(), message.encode(), hashlib.sha256).digest())


_FUNCTIONS: Final[Mapping[str, Callable[[str], str]]] = MappingProxyType(
    {
        "url": lambda text: quote(text, safe=""),
        "hex": lambda text: text.encode().hex(),
        "b64": lambda text: base64.b64encode(text.encode()).decode(),
        "b64url": lambda text: _base64url(text.encode()),
        "md5": lambda text: hashlib.md5(text.encode(), usedforsecurity=False).hexdigest(),
        "sha1": lambda text: hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest(),
        "sha256": lambda text: hashlib.sha256(text.encode()).hexdigest(),
        "hs256": _signed,
    }
)


def filled(text: str, values: Mapping[str, str]) -> str:
    """Put values in place of ``${name}`` and results in place of ``${function:text}``.

    Anything else that looks like a reference is left alone, because ``${7*7}`` is itself
    something a tester may want to send.
    """
    for _ in range(_ROUNDS):
        changed = _filled_once(text, values)
        if changed == text:
            break
        text = changed
    return text


def _filled_once(text: str, values: Mapping[str, str]) -> str:
    done: list[str] = []
    position = 0
    while (start := _REFERENCE.search(text, position)) is not None:
        name, after = start[1], start.end()
        done.append(text[position : start.start()])
        if text.startswith("}", after) and name in values:
            done.append(values[name])
            position = after + 1
            continue
        end = _closing(text, after) if text.startswith(":", after) else None
        if name in _FUNCTIONS and end is not None:
            inner = filled(text[after + 1 : end], values)
            done.append(_FUNCTIONS[name](inner))
            position = end + 1
            continue
        done.append(text[start.start() : after])
        position = after
    return "".join([*done, text[position:]])


def _closing(text: str, start: int) -> int | None:
    """Return where the brace that is open at ``start`` closes."""
    depth = 1
    for index in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        if depth == 0:
            return index
    return None


@dataclass(frozen=True, slots=True)
class _Step:
    method: str
    url: str
    identity: str
    content_type: str
    body: str
    headers: tuple[str, ...]
    save: tuple[tuple[str, re.Pattern[str]], ...]


@dataclass(slots=True)
class _Row:
    """One request and what came of it."""

    values: dict[str, str]
    step: int
    capture: Capture | None = None
    refused: str = ""
    saved: dict[str, str] = field(default_factory=dict)
    missed: list[str] = field(default_factory=list)
    matches: list[str] = field(default_factory=list)

    @property
    def alike(self) -> tuple[object, ...]:
        """Return what rows must share to be shown as one."""
        if self.capture is None:
            return (self.step, self.refused)
        size = len(self.capture.body)
        for value in self.values.values():
            # A page that repeats the value differs only by it.
            size -= len(value) * self.capture.body.count(value) if value else 0
        return (
            self.step,
            self.capture.status_code,
            size,
            self.capture.slow,
            tuple(self.matches),
            tuple(self.missed),
            dict(self.capture.headers).get("location", ""),
        )


@dataclass(frozen=True, slots=True)
class Batch:
    """A checked list of steps and the values they are repeated for."""

    steps: tuple[_Step, ...]
    values: dict[str, list[str]]
    show: re.Pattern[str] | None

    @property
    def size(self) -> int:
        count = len(self.steps)
        for options in self.values.values():
            count *= len(options)
        return count

    def combinations(self) -> Iterator[dict[str, str]]:
        for chosen in product(*self.values.values()):
            yield dict(zip(self.values, chosen, strict=True))


def read_batch(script: str) -> Batch:
    """Check everything that can be checked before the first request leaves."""
    try:
        given = json.loads(script)
    except ValueError as error:
        raise BatchError(f"the script is not valid JSON: {error}") from error
    if not isinstance(given, dict) or not set(given) <= {"values", "steps", "show"}:
        raise BatchError("the script is an object with 'steps' and, if needed, 'values' and 'show'")
    steps = given.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= _MOST_STEPS:
        raise BatchError(f"'steps' is a list of 1 to {_MOST_STEPS} requests")
    values = given.get("values") or {}
    if not isinstance(values, dict):
        raise BatchError("'values' is an object that gives each name a list or a range")
    batch = Batch(
        steps=tuple(_read_step(step) for step in steps),
        values={name: _options(name, options) for name, options in values.items()},
        show=_pattern(given["show"], "show") if given.get("show") else None,
    )
    if batch.size > MAXIMUM_REQUESTS:
        raise BatchError(f"that is {batch.size} requests; at most {MAXIMUM_REQUESTS} at once")
    return batch


def _options(name: str, given: object) -> list[str]:
    """Return the values of one name, written out or as ``1..50``."""
    if _NAME.fullmatch(name) is None or name in _FUNCTIONS:
        raise BatchError(f"'{name}' cannot be used as a name")
    if isinstance(given, str) and (bounds := _RANGE.fullmatch(given)) is not None:
        first, last = int(bounds[1]), int(bounds[2])
        if not 0 <= last - first < MAXIMUM_REQUESTS:
            raise BatchError(f"the range for '{name}' is empty or too long")
        return [str(number) for number in range(first, last + 1)]
    if (
        not isinstance(given, list)
        or not given
        or not all(isinstance(item, str | int | float) for item in given)
    ):
        raise BatchError(f"'{name}' needs a list of texts or a range such as \"1..50\"")
    return [item if isinstance(item, str) else json.dumps(item) for item in given]


def _pattern(given: object, where: str) -> re.Pattern[str]:
    if not isinstance(given, str) or _SLOW_PATTERN.search(given):
        raise BatchError(f"'{where}' must be a pattern without a repeated group inside another")
    try:
        return re.compile(given)
    except re.error as error:
        raise BatchError(f"'{where}' is not a valid pattern: {error}") from error


def _read_step(given: object) -> _Step:
    if not isinstance(given, dict) or "url" not in given:
        raise BatchError("each step is an object with at least 'url'")
    for name, value in given.items():
        if name not in _STEP_FIELDS or not isinstance(value, _STEP_FIELDS[name]):
            raise BatchError(f"a step may have {', '.join(_STEP_FIELDS)}; '{name}' is wrong")
    body_type = given.get("body_type") or ("form" if given.get("body") else "none")
    if body_type not in _BODY_TYPES:
        raise BatchError(f"'body_type' is one of {', '.join(_BODY_TYPES)}")
    method = str(given.get("method", "GET")).upper()
    if method not in _METHODS:
        raise BatchError(f"'method' is one of {', '.join(_METHODS)}")
    headers = given.get("headers", [])
    if not all(isinstance(line, str) and line.partition(":")[2].strip() for line in headers):
        raise BatchError("each header is written as 'Name: value'")
    save = []
    for name, pattern in given.get("save", {}).items():
        if _NAME.fullmatch(name) is None or name in _FUNCTIONS:
            raise BatchError(f"'{name}' cannot be used as a name")
        save.append((name, _pattern(pattern, f"save.{name}")))
    return _Step(
        method=method,
        url=given["url"],
        identity=given.get("identity", ""),
        content_type=_BODY_TYPES[body_type],
        body=given.get("body", ""),
        headers=tuple(headers),
        save=tuple(save),
    )


def run_batch(gateway: TargetGateway, batch: Batch) -> str:
    """Send the list in order and return what the model should read."""
    permitted, _per_minute = gateway.requests_left()
    if batch.size > permitted:
        raise BatchError(f"that is {batch.size} requests; {permitted} are left in this run")
    rows: list[_Row] = []
    stopped = ""
    unanswered = 0
    hopeless: set[int] = set()
    for values in batch.combinations():
        known = dict(values)
        for number, step in enumerate(batch.steps, start=1):
            if number in hopeless:
                continue
            row = _send(gateway, step, number, values, known, batch.show)
            rows.append(row)
            if row.refused in _HOPELESS:
                hopeless.add(number)
            unanswered = unanswered + 1 if row.refused in _NO_ANSWER else 0
            if unanswered >= _MOST_UNANSWERED:
                stopped = "stopped: the target did not answer several requests in a row"
                break
        if stopped or len(hopeless) == len(batch.steps):
            break
    return "\n".join([*_summary(batch, rows), *([stopped] if stopped else [])])


def _send(  # noqa: PLR0913, PLR0917 - one request and everything it may refer to
    gateway: TargetGateway,
    step: _Step,
    number: int,
    values: dict[str, str],
    known: dict[str, str],
    show: re.Pattern[str] | None,
) -> _Row:
    """Send one request. What it saves is added to ``known``."""
    row = _Row(values, number)
    lines = (filled(line, known).partition(":") for line in step.headers)
    try:
        row.capture = gateway.send(
            step.method,
            filled(step.url, known),
            identity=filled(step.identity, known),
            content_type=step.content_type,
            body=filled(step.body, known),
            headers=tuple((name.strip(), value.strip()) for name, _, value in lines),
        )
    except GatewayRefusedError as error:
        row.refused = error.code
        return row
    text = _searchable(row.capture)
    for name, pattern in step.save:
        found = pattern.search(text)
        if found is None:
            row.missed.append(name)
            continue
        known[name] = (found[1] if pattern.groups else found[0] or "")[:_LONGEST_SAVED]
        row.saved[name] = known[name]
    if show is not None:
        found_all = (match[1] if show.groups else match[0] for match in show.finditer(text))
        row.matches = [
            item[:_LONGEST_MATCH]
            for item, _ in zip(filter(None, found_all), range(_MOST_MATCHES), strict=False)
        ]
    return row


def _searchable(capture: Capture) -> str:
    headers = "\n".join(f"{name}: {value}" for name, value in capture.headers)
    return f"{headers}\n\n{capture.body[:_SEARCHED]}"


def _summary(batch: Batch, rows: Sequence[_Row]) -> list[str]:
    """Show rows that came out alike once, with the first as their example."""
    groups: dict[tuple[object, ...], list[_Row]] = {}
    for row in rows:
        groups.setdefault(row.alike, []).append(row)
    sent = sum(row.capture is not None for row in rows)
    lines = [
        f"{sent} of {batch.size} requests were answered, with {len(groups)} different outcomes. "
        "Requests with the same outcome are listed once."
    ]
    left = _SHOWN_CHARACTERS
    for group in list(groups.values())[:_MOST_ROWS]:
        text = _described(group, batch, preview=min(left, _BODY_PREVIEW))
        left = max(0, left - len(text))
        lines.append(text)
    if len(groups) > _MOST_ROWS:
        lines.append(f"{len(groups) - _MOST_ROWS} more outcomes are not listed; ask for fewer.")
    return lines


def _described(group: Sequence[_Row], batch: Batch, *, preview: int) -> str:
    row = group[0]
    named = ", ".join(f"{name}={value[:80]}" for name, value in row.values.items())
    step = f"step {row.step}" if len(batch.steps) > 1 else ""
    title = "; ".join(part for part in (step, named) if part) or "request"
    if len(group) > 1:
        others = [", ".join(item.values.values())[:40] for item in group[1:]]
        some = " | ".join(others[:12]) + (" | ..." if len(others) > 12 else "")  # noqa: PLR2004
        title += f" (and {len(others)} more the same: {some})"
    if row.capture is None:
        return f"- {title}\n  not completed: {row.refused}"
    capture = row.capture
    sender = f" as {capture.identity}" if capture.identity else ""
    where = dict(capture.headers).get("location")
    lines = [
        f"- {title}",
        f"  evidence_id: {capture.evidence_id}",
        f"  {capture.method} {capture.address[:300]}{sender}: HTTP {capture.status_code}, "
        f"{len(capture.body)} characters, {capture.elapsed_ms} ms"
        + (f", location {where}" if where else ""),
    ]
    if capture.slow:
        lines.append(f"  {capture.slow}")
    if capture.note:
        lines.append(f"  note: {capture.note}")
    lines += [f"  saved {name}: {value[:120]}" for name, value in row.saved.items()]
    lines += [f"  no match for {name}" for name in row.missed]
    if batch.show is not None:
        lines.append(f"  shown: {' | '.join(row.matches) or 'no match'}")
    if (batch.show is None or not row.matches) and preview > 0:
        lines.append(f"  <target_response>\n{capture.body[:preview]}\n  </target_response>")
    return "\n".join(lines)


__all__ = ["MAXIMUM_REQUESTS", "Batch", "BatchError", "filled", "read_batch", "run_batch"]
