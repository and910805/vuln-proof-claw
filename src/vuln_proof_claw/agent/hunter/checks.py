"""The questions that have a fixed answer, asked by code at every endpoint.

A model tests what it happens to think of, and at the endpoint it happens to be looking
at. Whether a foreign origin is let in, whether an unsigned token is accepted, or whether
a deployment left its settings behind does not need judgement, only patience. This module
asks, and hands what it saw to the model with the evidence. It never reports a finding:
what an observation means, and whether it matters, is still decided by the hunter and
then tested by the verifier.

Every request goes through the same gateway as the model's own.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from difflib import SequenceMatcher
from typing import Final
from urllib.parse import quote, urljoin, urlsplit

from vuln_proof_claw.agent.hunter import tokens
from vuln_proof_claw.agent.hunter.coverage import shape_of
from vuln_proof_claw.agent.hunter.gateway import Capture, GatewayRefusedError, TargetGateway
from vuln_proof_claw.agent.hunter.identities import HuntIdentities

FOREIGN_ORIGIN: Final = "https://origin-check.example"
_ELSEWHERE: Final = "redirect-check.example"
_NOWHERE: Final = "/vpc-no-such-page-7f3a91"

_SUCCESS: Final = range(200, 300)
_REDIRECTS: Final = range(300, 400)
_DENIED: Final = frozenset({401, 403})
_OK: Final = 200

_MAXIMUM_ORIGINS: Final = 40
_MAXIMUM_REDIRECTS: Final = 20
_MAXIMUM_GUARDED: Final = 25
_MAXIMUM_SCRIPTS: Final = 8
_MAXIMUM_SECRETS: Final = 15
_SAME_PAGE: Final = 0.7
_COMPARED: Final = 2_000
_SHORT_SESSION: Final = 16

#: Names a settings file goes by, with and without its leading dot, because web roots that
#: hide dot files still serve the other spelling.
_SETTINGS: Final = tuple(
    f"/{dot}env{suffix}"
    for dot in (".", "")
    for suffix in ("", ".local", ".production", ".development", ".bak", ".old")
)
_LEFT_BEHIND: Final = (
    *_SETTINGS,
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.DS_Store",
    "/.htpasswd",
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/db.sqlite3",
    "/backup.zip",
    "/backup.tar.gz",
    "/config.json",
    "/config.yml",
    "/config.php.bak",
    "/web.config",
    "/WEB-INF/web.xml",
    "/appsettings.json",
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/actuator",
    "/actuator/env",
    "/debug/pprof/",
    "/server-status",
    "/phpinfo.php",
    "/info.php",
    "/metrics",
    "/trace.axd",
    "/elmah.axd",
    "/rails/info/routes",
    "/telescope",
    "/_profiler",
)
_REDIRECT_FIELDS: Final = (
    *("next", "url", "redirect", "redirect_url", "redirect_uri", "return", "returnTo"),
    *("return_to", "returnUrl", "return_url", "continue", "dest", "destination", "to"),
    *("target", "goto", "forward"),
)
_REDIRECTORS: Final = ("/goto", "/redirect", "/go", "/out", "/link", "/away", "/login")
_CARRIES_ADDRESS: Final = re.compile(
    rf"""["'`](?P<path>/[\w./-]{{1,120}})\?[^"'`\s]{{0,200}}?\b(?:{"|".join(_REDIRECT_FIELDS)})="""
)
_SCRIPT: Final = re.compile(r"""["'(\s=](?P<path>(?:https?:/)?/?[\w./~@()%\[\]-]+\.m?js)\b""")

_KEY_SHAPES: Final = re.compile(
    r"AKIA[0-9A-Z]{16}|gh[pousr]_\w{30,}|xox[abprs]-[\w-]{10,}|AIza[\w-]{35}|"
    r"\b[a-z]{2,6}_(?:live|test|prod)_[\w-]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY|"
    r"\b[a-z][a-z+]{2,12}://[^\s:/@\"']+:[^\s:/@\"']+@"
)
_NAMED_SECRET: Final = re.compile(
    r"(?P<name>[\w.-]*(?:secret|passw(?:or)?d|passwd|pwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|token|\bpass)[\w.-]*)(?:\\*[\"']|&quot;)?\s*[:=]\s*"
    r"(?:\\*[\"'`]|&quot;)(?P<value>[^\"'`\s\\<>&]{6,200})(?:\\*[\"'`]|&quot;)",
    re.IGNORECASE,
)
_BASE64: Final = re.compile(r"""["'`](?:Basic )?(?P<text>[A-Za-z0-9+/]{11,200}={0,2})["'`]""")
_ACCOUNT_PAIR: Final = re.compile(r"[\w.@-]{2,64}:[\x21-\x7e]{3,100}")
#: Values a program uses, not values it hides.
_NOT_SECRET: Final = re.compile(
    r"(?:current|new|old|confirm)?-?_?(?:password|token|secret|text|string|hidden|submit|null|"
    r"undefined|true|false|required|invalid)|\[.*|/.*|\{.*|\$.*|(?:#|--).*",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class Observation:
    """Something code saw. Not a finding."""

    check: str
    text: str
    evidence_ids: tuple[str, ...] = ()

    @property
    def paths(self) -> tuple[str, ...]:
        """Return the paths it names."""
        words = (urlsplit(word).path for word in self.text.split())
        return tuple(path for path in words if path.startswith("/"))

    def as_document(self) -> dict[str, object]:
        return {"check": self.check, "text": self.text, "evidence_ids": list(self.evidence_ids)}

    def __str__(self) -> str:
        cited = f" [{', '.join(self.evidence_ids)}]" if self.evidence_ids else ""
        return f"{self.check}: {self.text}{cited}"


class FixedChecks:
    """Run each check once through the gateway of the hunter."""

    def __init__(  # noqa: PLR0913 - each is a separate boundary the caller must choose
        self,
        gateway: TargetGateway,
        entry_url: str,
        *,
        identities: HuntIdentities | None = None,
        no_source: bool = False,
        clock: Callable[[], datetime],
        progress: Callable[[str], None] = lambda _message: None,
    ) -> None:
        self._gateway = gateway
        self._entry = entry_url
        self._identities = identities
        self._no_source = no_source
        self._clock = clock
        self._progress = progress
        #: Checks that could not be carried out, and why. Silence would read as a clean result.
        self.not_run: dict[str, str] = {}

    def before(self) -> list[Observation]:
        """Look for what a deployment leaves behind. Needs nothing to be known yet."""
        return self._collect({"left behind": self._left_behind})

    def after(self) -> list[Observation]:
        """Ask the rest of the questions about everything the hunt has seen."""
        return self._collect(
            {
                "secret in a public page": self._secrets,
                "source map": self._source_maps,
                "foreign origin": self._foreign_origin,
                "redirect": self._redirects,
                "forged token": self._forged_tokens,
                "session value": self._session_values,
            }
        )

    def _collect(
        self, checks: dict[str, Callable[[], Iterator[tuple[str, tuple[str, ...]]]]]
    ) -> list[Observation]:
        seen: list[Observation] = []
        for name, check in checks.items():
            try:
                for text, evidence in check():
                    seen.append(Observation(name, text, evidence))
                    self._progress(f"fixed check: {seen[-1]}")
            except GatewayRefusedError as error:
                self.not_run[name] = error.code
                self._progress(f"fixed check not completed: {name}: {error.code}")
        return seen

    def _ask(
        self, url: str, *headers: tuple[str, str], identity: str = "", method: str = "GET"
    ) -> Capture | None:
        """Send one request. Nothing comes back if this one in particular could not be sent.

        A missing approval ends the whole check, because every other request would be
        refused for the same reason.
        """
        try:
            return self._gateway.send(method, url, identity=identity, headers=headers)
        except GatewayRefusedError as error:
            if error.code.startswith(("approval", "preset", "risk")):
                raise
            return None

    def _url(self, path: str) -> str:
        return urljoin(self._entry, path)

    def _reads(self) -> list[Capture]:
        return [
            item
            for item in self._gateway.captures.values()
            if item.method == "GET" and not item.view and not item.request_headers
        ]

    def _left_behind(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        nothing = self._ask(self._url(_NOWHERE))
        if nothing is None:
            self.not_run["left behind"] = "no_answer"
            return
        for path in _LEFT_BEHIND:
            found = self._ask(self._url(path))
            if found is not None and found.status_code == _OK and not alike(found, nothing):
                kind = dict(found.headers).get("content-type", "no type")
                yield (
                    f"{path} exists ({kind}, {len(found.body)} characters)",
                    (found.evidence_id, nothing.evidence_id),
                )

    def _secrets(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        told: set[str] = set()
        for capture in list(self._gateway.captures.values()):
            if capture.identity or capture.status_code not in _SUCCESS or capture.request_body:
                continue
            for name, value in secrets_in(capture.body):
                if value in told:
                    continue
                told.add(value)
                yield (
                    f"{capture.target} shows anyone {name}, starting '{value[:6]}'",
                    (capture.evidence_id,),
                )
                if len(told) >= _MAXIMUM_SECRETS:
                    return

    def _source_maps(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        scripts: dict[str, None] = {}
        origin = urlsplit(self._entry).netloc
        for capture in list(self._gateway.captures.values()):
            for match in _SCRIPT.finditer(capture.body):
                url = urljoin(capture.target, match["path"])
                if urlsplit(url).netloc == origin:
                    scripts[url] = None
        for url in list(scripts)[:_MAXIMUM_SCRIPTS]:
            head = self._ask(f"{url}.map", method="HEAD")
            if head is None or head.status_code != _OK:
                continue
            given = dict(head.headers)
            if "html" in given.get("content-type", ""):
                continue
            # The start of the file shows what it is. The rest is the source itself.
            partial = given.get("accept-ranges", "") == "bytes"
            start = self._ask(f"{url}.map", ("Range", "bytes=0-200")) if partial else None
            if start is None and not self._no_source:
                start = self._ask(f"{url}.map")
            if start is not None and '"version"' not in start.body[:_COMPARED]:
                continue
            yield (
                f"{url}.map is published",
                ((start or head).evidence_id,),
            )
            return

    def _foreign_origin(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        once: dict[str, Capture] = {}
        for item in self._reads():
            shape = shape_of(urlsplit(item.target).path)
            if item.status_code in _SUCCESS and (shape not in once or item.identity):
                once[shape] = item
        ordered = sorted(once.values(), key=lambda item: "/api" not in item.target)
        for item in ordered[:_MAXIMUM_ORIGINS]:
            answer = self._ask(item.url, ("Origin", FOREIGN_ORIGIN), identity=item.identity)
            given = {} if answer is None else dict(answer.headers)
            if answer is None or given.get("access-control-allow-origin") != FOREIGN_ORIGIN:
                continue
            credentials = given.get("access-control-allow-credentials", "").lower() == "true"
            yield (
                f"{item.target} lets any origin read it"
                f"{' with credentials' if credentials else ', without credentials'}; quote "
                f"'access-control-allow-origin: {FOREIGN_ORIGIN}'",
                (answer.evidence_id, item.evidence_id),
            )

    def _redirects(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        paths: dict[str, None] = {}
        for item in list(self._gateway.captures.values()):
            if item.status_code in _REDIRECTS and item.query and item.method == "GET":
                paths[urlsplit(item.target).path] = None
            for match in _CARRIES_ADDRESS.finditer(item.body):
                paths[match["path"]] = None
        for path in _REDIRECTORS:
            paths.setdefault(path, None)
        destination = quote(f"https://{_ELSEWHERE}/", safe="")
        query = "&".join(f"{name}={destination}" for name in _REDIRECT_FIELDS)
        for path in list(paths)[:_MAXIMUM_REDIRECTS]:
            answer = self._ask(f"{self._url(path)}?{query}")
            if answer is None or answer.status_code not in _REDIRECTS:
                continue
            location = dict(answer.headers).get("location", "")
            if urlsplit(urljoin(answer.target, location)).hostname == _ELSEWHERE:
                yield (
                    f"{path} redirects to any site (one of these fields decides: "
                    f"{', '.join(_REDIRECT_FIELDS)}); find out which and send that one alone",
                    (answer.evidence_id,),
                )

    def _guarded(self) -> list[Capture]:
        """Return one refusal for each endpoint that turns people away."""
        refused: dict[str, Capture] = {}
        asked = {item.target for item in self._reads() if not item.identity}
        for item in self._reads():
            if item.status_code in _DENIED and not item.identity:
                refused.setdefault(shape_of(urlsplit(item.target).path), item)
        for item in self._reads():
            shape = shape_of(urlsplit(item.target).path)
            if (
                len(refused) < _MAXIMUM_GUARDED
                and item.identity
                and shape not in refused
                and item.target not in asked
            ):
                answer = self._ask(item.url)
                if answer is not None and answer.status_code in _DENIED:
                    refused[shape] = answer
        return list(refused.values())[:_MAXIMUM_GUARDED]

    def _forged_tokens(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        """Send tokens that no careful target accepts to everything that needs a login."""
        held = [] if self._identities is None else self._identities.tokens()
        now = self._clock()
        cookies = tuple(dict.fromkeys(item.cookie for item in held if item.cookie))
        claims = tokens.elevated(
            held[0].claims if held else {"sub": "1", "id": 1, "role": "user"}, at=now
        )
        kinds = {
            "with no signature (alg none)": tokens.unsigned(claims),
            "signed with a key made up here": tokens.signed(claims, "vpc-made-up-key"),
        }
        shown = (value for item in self._reads() for _name, value in secrets_in(item.body))
        known = [*tokens.COMMON_KEYS, *shown]
        for item in held:
            key = tokens.signing_key(item, known)
            if key is not None:
                kinds["signed with the target's own key, which was guessed or is published"] = (
                    tokens.signed(claims, key, algorithm=str(item.header["alg"]))
                )
                break
        for refusal in self._guarded():
            for kind, token in kinds.items():
                accepted = self._accepted(refusal, token, cookies)
                if accepted is not None:
                    place = "a cookie" if "cookie" in dict(accepted.request_headers) else "Bearer"
                    yield (
                        f"{refusal.target} refuses a request without a login but accepts a "
                        f"forged administrator token {kind}, sent as {place}",
                        (accepted.evidence_id, refusal.evidence_id),
                    )
                    break

    def _accepted(
        self, refusal: Capture, token: str, cookies: Sequence[str]
    ) -> Capture | None:
        places = [("Authorization", f"Bearer {token}")]
        if cookies:
            places.append(("Cookie", "; ".join(f"{name}={token}" for name in cookies)))
        for place in places:
            answer = self._ask(refusal.url, place)
            if answer is not None and answer.status_code in _SUCCESS:
                return answer
        return None

    def _session_values(self) -> Iterator[tuple[str, tuple[str, ...]]]:
        """Describe session values that look guessable. The values stay where they are."""
        issued = {} if self._identities is None else self._identities.issued
        for cookie, values in issued.items():
            lengths = sorted({len(value) for value in values})
            if all(value.isdigit() for value in values):
                yield f"cookie '{cookie}' is a plain number", ()
            elif lengths[-1] < _SHORT_SESSION:
                yield f"cookie '{cookie}' is only {lengths[-1]} characters long", ()
            elif len(lengths) > 1 and all(value.isalnum() for value in values):
                yield (
                    f"cookie '{cookie}' changes length between logins ({lengths[0]} to "
                    f"{lengths[-1]}), as values made from ordinary random numbers do",
                    (),
                )


def alike(first: Capture, second: Capture) -> bool:
    """Return whether two answers are the same page, apart from the address in it."""
    if dict(first.headers).get("content-type") != dict(second.headers).get("content-type"):
        return False
    if first.status_code != second.status_code:
        return False
    left, right = first.body[:_COMPARED], second.body[:_COMPARED]
    return SequenceMatcher(None, left, right, autojunk=False).ratio() > _SAME_PAGE


def _unwrapped(body: str) -> Iterable[str]:
    """Return what the base64 texts in a page say, when they say something."""
    for match in _BASE64.finditer(body):
        text = match["text"]
        try:
            decoded = base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("ascii")
        except (ValueError, binascii.Error):
            continue
        if decoded.isprintable():
            yield decoded


def secrets_in(body: str) -> Iterator[tuple[str, str]]:
    """Yield a description and a value for each thing in a page that looks like a secret."""
    for match in _KEY_SHAPES.finditer(body):
        yield "a value shaped like a key", match.group(0)
    for match in _NAMED_SECRET.finditer(body):
        if _NOT_SECRET.fullmatch(match["value"]) is None:
            yield f"a value named '{match['name'][-60:]}'", match["value"]
    for decoded in _unwrapped(body):
        if _KEY_SHAPES.search(decoded) or _ACCOUNT_PAIR.fullmatch(decoded):
            yield "a base64 text that decodes to a key or an account", decoded


def observed(observations: Sequence[Observation], not_run: dict[str, str]) -> list[str]:
    """Return what the checks saw, as the model should read it."""
    lines: list[str] = []
    if observations:
        lines += [
            "Seen by fixed checks made by code. They are observations, not findings. Decide what "
            "each one is worth, complete the evidence, and report those that matter and that you "
            "have not reported. The identifiers in brackets can be cited:",
            *(f"- {item}" for item in observations),
        ]
    if not_run:
        lines.append(
            "Not completed: " + ", ".join(f"{name} ({why})" for name, why in not_run.items())
        )
    return lines


__all__ = ["FOREIGN_ORIGIN", "FixedChecks", "Observation", "alike", "observed", "secrets_in"]
