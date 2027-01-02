"""Compare what the target showed with what was asked of it, before a hunt may end.

A model that says it is finished is reporting a feeling. This module reads the responses
already captured, lists the addresses in them that were never requested, and lists what
was only ever requested while logged in. It sends nothing and judges nothing: whether an
address matters is still the model's decision, but it has to make one.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, fields
from typing import Final
from urllib.parse import unquote, urlsplit

from vuln_proof_claw.agent.hunter.gateway import Capture
from vuln_proof_claw.agent.jsdiscovery import extract_calls
from vuln_proof_claw.execution.http_capture import BODY_METHODS

_MAXIMUM_LISTED: Final = 40
_SUCCESS: Final = range(200, 300)
_LONGEST_PATH: Final = 160

_QUOTED_PATH: Final = re.compile(
    r"""["'`](?:https?://(?P<host>[\w.:\[\]-]+))?(?P<path>/[A-Za-z_.][^"'`\s<>\\]{1,300})["'`]"""
)
_PAGE_REQUEST: Final = re.compile(r"^- (?P<method>[A-Z]{3,7}) (?P<url>\S+)$", re.MULTILINE)
_FETCH: Final = re.compile(
    r"""["'`](?P<path>/[^"'`\s]{1,300})["'`]\s*,\s*\{[^{}]{0,120}?method\s*:\s*["'`](?P<method>\w+)"""
)
_PLAIN: Final = re.compile(r"/[\w./~@{}:$\[\]-]*")
_ASSET: Final = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webmanifest)$",
    re.IGNORECASE,
)
_ASSET_FOLDER: Final = re.compile(r"^/(?:_next|_nuxt|static|assets|build|dist)/")
#: A place on the server's disk, as a stack trace or an error message names it.
_ON_DISK: Final = re.compile(
    r"^/(?:usr|etc|var|proc|sys|opt|home|root|tmp|lib|bin|srv)/|\.(?:py|rb|php|ts|tsx|go|java|cs)$"
)
#: A segment that stands for one object: a placeholder, a number, or a generated identifier.
_OBJECT: Final = re.compile(
    r"\$?\{.*\}|\[.*\]|:\w+|\d+|[0-9a-f]{8}-[0-9a-f-]{20,}|(?=[\w-]*\d)[\w-]{16,}", re.IGNORECASE
)


@dataclass(frozen=True, slots=True)
class Coverage:
    """What is left to decide about, each entry as the model should read it."""

    never_requested: tuple[str, ...] = ()
    never_written: tuple[str, ...] = ()
    never_without_login: tuple[str, ...] = ()

    @property
    def gaps(self) -> tuple[str, ...]:
        return (*self.never_requested, *self.never_written, *self.never_without_login)

    def divided(self, parts: int) -> list[Coverage]:
        """Split the gaps among several testers, keeping neighbouring addresses together."""
        places = sorted({_place(item) for item in self.gaps})
        owner = {place: index * parts // len(places) for index, place in enumerate(places)}
        shares = [
            Coverage(
                **{
                    item.name: tuple(
                        gap for gap in getattr(self, item.name) if owner[_place(gap)] == index
                    )
                    for item in fields(self)
                }
            )
            for index in range(parts)
        ]
        return [share for share in shares if share.gaps]


def _place(gap: str) -> str:
    """Return the part of the application that a listed gap belongs to."""
    return "/".join(gap.rpartition(" ")[2].split("/")[:3])


def shape_of(path: str) -> str:
    """Return the path with every object identifier replaced by ``{}``."""
    parts = unquote(path).rstrip("/").split("/")
    return "/".join("{}" if _OBJECT.fullmatch(part) else part for part in parts) or "/"


def _usable(path: str) -> str | None:
    path = re.sub(r"\$\{[^{}]*\}", "{}", path)
    path = re.split(r"[?#]", path, maxsplit=1)[0]
    if (
        len(path) > _LONGEST_PATH
        or _PLAIN.fullmatch(path) is None
        or _ASSET.search(path)
        or _ASSET_FOLDER.match(path)
        or _ON_DISK.search(path)
    ):
        return None
    return shape_of(path)


def _shown(capture: Capture) -> Iterable[tuple[str, str]]:
    """Yield each address a response mentions, with its method or an empty string."""
    origin = urlsplit(capture.target).netloc
    for match in _QUOTED_PATH.finditer(capture.body):
        if match["host"] in {None, origin}:
            yield "", match["path"]
    for match in _FETCH.finditer(capture.body):
        yield match["method"].upper(), match["path"]
    for call in extract_calls(capture.body):
        yield call.method, call.path
    for match in _PAGE_REQUEST.finditer(capture.body) if capture.view else ():
        parts = urlsplit(match["url"])
        if parts.netloc in {"", origin}:
            yield match["method"], parts.path


def coverage_of(
    captures: Collection[Capture],
    attempted: Collection[tuple[str, str]],
    *,
    has_accounts: bool,
    dismissed: str = "",
    found: Iterable[tuple[str, str]] = (),
) -> Coverage:
    """Return the gaps, leaving out what was refused and what ``dismissed`` mentions.

    ``attempted`` holds the method and path of every request the model asked for, sent or
    not. A refused one has been decided about, by the gateway. ``found`` holds addresses that
    exist although no response mentions them.
    """
    tried = {shape_of(path) for _method, path in attempted}
    written = {shape_of(path) for method, path in attempted if method in BODY_METHODS}
    seen: dict[str, set[str]] = {}
    for capture in captures:
        own = shape_of(urlsplit(capture.target).path)
        for method, raw in _shown(capture):
            path = _usable(raw)
            # An error page often repeats the address it was asked for. That is no mention.
            if path is not None and not (path == own and capture.status_code not in _SUCCESS):
                seen.setdefault(path, set()).add(method)
    for method, raw in found:
        seen.setdefault(shape_of(raw), set()).add(method)

    def open_question(shape: str) -> bool:
        return shape == "/" or shape.replace("{}", "") not in re.sub(
            r"\{[^{}]*\}|\[[^\[\]]*\]|:\w+", "", dismissed
        )

    def listed(items: Iterable[str]) -> tuple[str, ...]:
        # Interfaces first: they are where a missing check is most often found.
        return tuple(sorted(items, key=lambda item: ("/api" not in item, item)))[:_MAXIMUM_LISTED]

    unwritten = {
        f"{method} {path}"
        for path, methods in seen.items()
        for method in methods & BODY_METHODS
        if path in tried and path not in written and open_question(path)
    }
    guarded = {
        shape_of(urlsplit(item.target).path)
        for item in captures
        if item.identity and item.status_code in _SUCCESS and not item.view
    } - {shape_of(urlsplit(item.target).path) for item in captures if not item.identity}
    return Coverage(
        never_requested=listed(
            path for path in seen if path not in tried and path != "/" and open_question(path)
        ),
        never_written=listed(unwritten),
        never_without_login=listed(
            path for path in guarded if has_accounts and open_question(path)
        ),
    )


#: General classes of weakness, in the order of common web testing guides. Not written for
#: any one target.
_REVIEW: Final = (
    "what a deployment leaves behind: environment files, version control folders, backups, "
    "source maps, debug and health endpoints, and secrets inside pages and scripts you have; "
    "that one is published can be reported without reading it",
    "addresses that no page mentions, next to the ones you know and named in the same way",
    "how the server answers a foreign Origin, and whether it allows credentials for it",
    "how accounts begin and end: sign-up, invitations, reset flows, token signatures, and "
    "whether a session still works after logout or a change of role",
    "whether login, sign-up and reset answer differently for an account that exists",
    "extra fields that a write accepts but the page never sends, such as a role or an owner",
    "whether someone who may grant a role or approve something can grant more than they have, "
    "or use what is still waiting for approval",
    "values the page would not allow: negative, zero, very large, out of order, or repeated",
    "limits that several requests at the same moment could pass",
    "input that reaches a query, a template, a command, a file path, another server, a "
    "redirect, a header or a shared cache",
    "script that trusts the address, a message from another window, or stored content",
)


def reminder(coverage: Coverage, *, first: bool, seen: Sequence[str] = ()) -> str:
    """Return what the model is told instead of ``done``."""
    lines = [
        "not finished yet. This list was made by code from the responses you received.",
        *seen,
    ]
    groups = (
        ("Known to exist, never examined ({} is an identifier):", coverage.never_requested),
        ("Used for writing by the page, but you only read it:", coverage.never_written),
        ("Answered an account, never requested without a login:", coverage.never_without_login),
    )
    for title, items in groups:
        if items:
            lines += [title, *(f"- {item}" for item in items)]
    if first:
        lines += [
            "Also go through these once, and test those that apply and that you have not tested:",
            *(f"- {item}" for item in _REVIEW),
        ]
    lines.append(
        "Examine what could matter, then call finish again. Put what you leave out in "
        "'untested' by its path, with the reason. Do the same for an observation you do not "
        "report; if it has no path, name the check."
    )
    return "\n".join(lines)


def review() -> str:
    """Return what a tester of one part is told the first time it says it is finished."""
    return "\n".join(
        [
            "not finished yet. Go through these once for your part, and test those that apply and "
            "that you have not tested:",
            *(f"- {item}" for item in _REVIEW),
            "Then call finish again. Put what you leave out in 'untested' by its path, with the "
            "reason.",
        ]
    )


__all__ = ["Coverage", "coverage_of", "reminder", "review", "shape_of"]
