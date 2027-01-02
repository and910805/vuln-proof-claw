"""Disposable Playwright browser sessions with host and secret isolation.

The browser's value here is not that it renders a page. It is that an application
driving itself makes the requests it actually makes, so the surface can be *observed*
rather than inferred by reading minified JavaScript. Every recovery method that works
by parsing a bundle fails the same way — it only understands the idioms it was written
against, and a target built differently returns nothing while looking like it has
nothing. A recorded request has no idiom.

What is observed is still only a candidate surface. Nothing here probes, judges, or
promotes anything: the requests go to the same endpoint classifier as every other
discovery source, and the classifier decides what may be called.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable, Coroutine
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from importlib import import_module
from typing import Any, Final
from urllib.parse import urlsplit

from pydantic import SecretStr

from vuln_proof_claw.domain.errors import DomainValidationError
from vuln_proof_claw.policy.scope import EngagementScope, evaluate_scope

_MAX_SELECTOR_LENGTH = 256
_MIN_TIMEOUT_MS = 1_000
_MAX_TIMEOUT_MS = 60_000
_POLL_SECONDS: Final = 0.1
#: How long a settling page may wait for answers. A long poll never gets one.
_ANSWER_SECONDS: Final = 10.0

#: Chromium flags for the traffic request interception never sees.
#:
#: A WebSocket handshake does not pass through the interception layer, and a worker's
#: cannot be reached from the page either, so every socket is sent to a proxy that does
#: not exist. HTTP and HTTPS stay direct, as they are for every other transport here;
#: the bypass entry removes Chromium's implicit exemption for loopback. WebRTC is
#: confined to the same dead proxy.
_CONFINEMENT_ARGS: Final = (
    "--proxy-server=http=direct://;https=direct://;socks=socks5://127.0.0.1:9",
    "--proxy-bypass-list=<-loopback>",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    # Speculation rules prefetch and prerender without passing through interception, and
    # no supported switch turns them off. This one leaves their queue no room to start.
    "--enable-features=PrefetchSchedulerTesting:"
    "kPrefetchSchedulerTestingActiveSetSizeLimitForBase/0/"
    "kPrefetchSchedulerTestingActiveSetSizeLimitForBurst/0",
)
_PRELOAD_CHECK_SECONDS: Final = 1.0
_PRELOAD_CHECK_ATTEMPTS: Final = 4
_PRELOAD_CHECK_PAGE: Final = (
    '<script type="speculationrules">{"prefetch": [{"source": "list", '
    '"eagerness": "immediate", "urls": ["/preloaded"]}]}</script>'
)
#: WebTransport speaks QUIC, which is neither intercepted nor proxied, and has no switch.
_REMOVE_WEBTRANSPORT: Final = "delete globalThis.WebTransport"
_MAXIMUM_NOTES: Final = 20
_NOTE_CHARACTERS: Final = 500
_VISIBLE_TEXT: Final = "document.body ? document.body.innerText : ''"


@dataclass(frozen=True, slots=True)
class LoginInstruction:
    login_url: str
    username_selector: str
    password_selector: str
    submit_selector: str
    username: SecretStr
    password: SecretStr

    continue_selector: str | None = None
    """Clicked after signing in, when the application does not land you in the console.

    Some products stop at a chooser — pick an identity, then proceed. Observed without
    this step, a run records the sign-in and the handful of calls that chooser makes,
    and reports them as the application's surface.

    Naming it matters here more than anywhere else: on this engagement that screen puts
    a change-password button beside the one that proceeds, and the rules forbid changing
    a shared account's password. Anything that found its way forward by clicking what
    looked right would eventually click that.
    """

    open_selector: str | None = None
    """Clicked before the fields are filled, when the form is behind something.

    A landing page with a single button that reveals the real form is common, and
    without this the fill fails on elements that are not there yet — which reads as a
    broken selector rather than a form that had not been opened.

    One click, named explicitly. The agent never explores a page by clicking: on this
    engagement the same application carries a change-password form, and the rules
    forbid changing a shared account's password. Every element this touches is one an
    operator named.
    """

    def __post_init__(self) -> None:
        parsed = urlsplit(self.login_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise DomainValidationError("login_url must be an absolute HTTP URL")
        selectors = [self.username_selector, self.password_selector, self.submit_selector]
        selectors.extend(
            value
            for value in (self.open_selector, self.continue_selector)
            if value is not None
        )
        for value in selectors:
            if not value.strip() or len(value) > _MAX_SELECTOR_LENGTH:
                raise DomainValidationError("login selectors must contain 1-256 characters")


@dataclass(frozen=True, slots=True)
class BrowserRunRequest:
    target: str
    allowed_hosts: frozenset[str] = frozenset()
    """Hosts a run without an engagement may reach. Ignored in favour of ``scope``."""

    allowed_ports: frozenset[int] = frozenset({80, 443})
    login: LoginInstruction | None = None
    timeout_ms: int = 15_000
    settle_ms: int = 2_000
    """How long to let the application keep calling after the page has loaded.

    A single-page application fetches its real data after DOMContentLoaded, so
    returning the moment the document is ready observes the boot requests and misses
    the ones worth having.
    """

    navigate_after_login: bool = False
    """Load ``target`` again once signed in.

    Off by default, because a single-page application keeps its access token in memory
    and a fresh navigation discards it: the app reloads, finds no session, and routes
    straight back to the login screen. Observed that way, a run records the handful of
    calls made between signing in and being thrown out, and reports them as the
    application's whole surface.

    Signing in already leaves the browser where the application decided to put you, so
    there is normally nowhere to navigate to.
    """

    ignore_https_errors: bool = False
    """Accept a certificate that does not verify.

    Published test systems routinely carry self-signed certificates, and refusing them
    means the target cannot be examined at all. Off by default, and what it costs is
    the same as everywhere else: what is observed through such a connection attests to
    what this machine received, not necessarily to what the target sent.
    """

    scope: EngagementScope | None = None
    """The engagement every request is held to, redirects and subresources included.

    Give this whenever there is an engagement. ``allowed_hosts`` and ``allowed_ports``
    can only say where a request may go; they cannot express a denied host, a path, a
    scheme, or the authorization window.
    """

    interval_seconds: float = 0.0
    """Least time between two requests leaving the browser. Zero does not pace."""

    maximum_pacing_seconds: float = 240.0
    """How long requests may be held back, in total, before the visit is cut short.

    A page that polls would otherwise be paced for ever. Once this is spent nothing
    further leaves the browser, and what was observed until then is the result, unless
    it was spent before signing in could finish: that visit fails.
    """

    cookies: tuple[tuple[str, SecretStr], ...] = ()
    """Cookies of an existing session, set for the target's origin and hidden from script."""

    bearer: SecretStr | None = field(default=None, repr=False)
    """Token added to requests for the target's origin that carry no authorization."""

    admits: Callable[[str, str], bool] | None = None
    """Asked for the method and URL of every in-scope request. False holds it back."""

    maximum_requests: int | None = None
    """Requests after which nothing further leaves the browser."""

    capture_content: bool = False
    """Return the visible text, the document and the session cookies as well."""

    def __post_init__(self) -> None:
        parsed = urlsplit(self.target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise DomainValidationError("browser target must be an absolute HTTP URL")
        if self.scope is not None and self.allowed_hosts:
            raise DomainValidationError("give either scope or allowed_hosts, not both")
        if self.interval_seconds < 0 or self.maximum_pacing_seconds < 0:
            raise DomainValidationError("browser pacing must not be negative")
        object.__setattr__(
            self,
            "allowed_hosts",
            frozenset(host.lower().rstrip(".") for host in self.allowed_hosts),
        )
        self._require_in_scope("browser target", self.target)
        if self.login is not None:
            self._require_in_scope("login", self.login.login_url)
        if not _MIN_TIMEOUT_MS <= self.timeout_ms <= _MAX_TIMEOUT_MS:
            raise DomainValidationError("browser timeout must be between 1 and 60 seconds")

    @property
    def enforced_scope(self) -> EngagementScope:
        """The scope this run is held to, built from the host list when none was given."""
        if self.scope is not None:
            return self.scope
        return EngagementScope.create(
            allowed_hostnames=tuple(self.allowed_hosts),
            allowed_ports=tuple(self.allowed_ports),
            allowed_schemes=("http", "https"),
        )

    def _require_in_scope(self, label: str, url: str) -> None:
        decision = evaluate_scope(url, self.enforced_scope, at=datetime.now(UTC))
        if not decision.allowed:
            raise DomainValidationError(
                f"{label} {decision.reason.replace('_', ' ')}: outside the session scope"
            )


@dataclass(frozen=True, slots=True)
class ObservedRequest:
    """One request the application made of its own accord.

    ``carried_body`` rather than the body itself: what a request *was* is enough to
    classify an endpoint, and a login's body is a credential. Recording the shape and
    not the contents keeps this safe to write into evidence.
    """

    method: str
    url: str
    resource_type: str
    carried_body: bool
    sent_at: datetime | None = None
    """When the browser issued it, taken as it was issued.

    Recorded rather than derived from the run's start and end, because the budget
    ledger charges each request to the minute it actually left and a time inferred
    from the span would be a plausible-looking invention.
    """

    @property
    def path(self) -> str:
        parsed = urlsplit(self.url)
        return f"{parsed.path}?{parsed.query}" if parsed.query else (parsed.path or "/")


#: Resource types a browser fetches to render rather than to call an API. Excluded
#: because an inventory of stylesheets and fonts is noise that buries the endpoints.
_NOT_API: Final = frozenset(
    {"stylesheet", "image", "font", "media", "manifest", "other", "preflight"}
)


@dataclass(frozen=True, slots=True)
class BrowserRunResult:
    final_url: str
    title: str
    status_code: int | None
    screenshot: bytes
    blocked_requests: tuple[str, ...]
    observed_requests: tuple[ObservedRequest, ...] = ()
    blocked_websockets: tuple[str, ...] = ()
    """Sockets pages tried to open. None is ever connected, in scope or not: what
    travels over one can be neither checked, paced, nor charged to the budget."""

    pacing_exhausted: bool = False
    """The visit was cut short because the request rate left no room to finish it."""

    cut_short: bool = False
    """The same, or because ``maximum_requests`` was reached."""

    held_requests: tuple[tuple[str, str], ...] = ()
    """Method and URL of the requests that ``admits`` held back."""

    dialogs: tuple[str, ...] = ()
    """Message of each alert, confirm or prompt. Only running script can open one."""

    console: tuple[str, ...] = ()
    text: str = ""
    html: str = ""
    cookies: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    """Cookies of the target's origin when the visit ended. Credentials: never store them."""

    @property
    def api_requests(self) -> tuple[ObservedRequest, ...]:
        """The observed requests that look like calls rather than page furniture."""
        return tuple(
            request
            for request in self.observed_requests
            if request.resource_type not in _NOT_API
        )


def inventory(requests: tuple[ObservedRequest, ...]) -> tuple[tuple[str, str], ...]:
    """Reduce observations to the (method, path) pairs the classifier takes.

    Deduplicated, order preserved: an application that polls one endpoint sixty times
    has one endpoint, and an inventory that says sixty misrepresents the surface.
    """
    seen: dict[tuple[str, str], None] = {}
    for request in requests:
        seen.setdefault((request.method.upper(), request.path), None)
    return tuple(seen)


class BrowserVisitError(RuntimeError):
    """A visit failed part-way, after some requests had already left.

    They are carried because the budget has to be charged for them regardless.
    """

    def __init__(self, message: str, observed_requests: tuple[ObservedRequest, ...]) -> None:
        super().__init__(message)
        self.observed_requests = observed_requests


class _RequestGate:
    """Decide, one request at a time, what may leave the browser and when.

    Interception is enabled on the browser itself rather than through Playwright's
    ``route``. A route handler is called for the first URL of a redirect chain only, so
    an in-scope address answering 302 would carry the browser anywhere; here every hop
    is paused in its own right, as are requests from popups and workers.
    """

    def __init__(self, session: Any, request: BrowserRunRequest) -> None:
        self._session = session
        self._scope = request.enforced_scope
        self._interval = request.interval_seconds
        self._pacing_left = request.maximum_pacing_seconds
        self._admits = request.admits
        self._left = request.maximum_requests
        self._bearer = request.bearer
        self._origin = _origin(request.target)
        self._turn = asyncio.Lock()
        self._next_at = 0.0
        self._waiting = 0
        self._unanswered: set[Any] = set()
        self._closed = False
        self._tasks: set[asyncio.Task[None]] = set()
        self.pacing_exhausted = False
        self.requests_exhausted = False
        self.blocked: list[str] = []
        self.held: list[tuple[str, str]] = []
        self.observed: list[ObservedRequest] = []

    async def open(self) -> None:
        self._session.on("Fetch.requestPaused", self._on_paused)
        await self._session.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})

    def watch(self, context: Any) -> None:
        """Keep track of the requests that have not been answered yet."""
        context.on("request", self._asked)
        context.on("requestfinished", self._answered)
        context.on("requestfailed", self._answered)

    def _asked(self, request: Any) -> None:
        self._unanswered.add(request)

    def _answered(self, request: Any) -> None:
        self._unanswered.discard(request)

    def close(self) -> None:
        """Let nothing further out."""
        self._closed = True

    def _on_paused(self, event: dict[str, Any]) -> None:
        task = asyncio.ensure_future(self._answer(event))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _answer(self, event: dict[str, Any]) -> None:
        outgoing = event["request"]
        allowed = urlsplit(outgoing["url"]).scheme in {"about", "blob", "data"}
        observation = None
        if not allowed and await self._admit(outgoing["method"], outgoing["url"]):
            allowed = True
            observation = _observation(event)
            self.observed.append(observation)
        if allowed:
            try:
                await self._session.send(
                    "Fetch.continueRequest",
                    {"requestId": event["requestId"], **self._authorized(outgoing)},
                )
            except Exception as error:  # noqa: BLE001 - the browser may have gone
                # The page gave this request up while it was held, so it never left. Any
                # other failure is ambiguous, and stays charged.
                if observation is not None and "Invalid InterceptionId" in str(error):
                    self.observed = [item for item in self.observed if item is not observation]
        else:
            # The browser may have gone, or have cancelled the request, in the meantime.
            with suppress(Exception):
                await self._session.send(
                    "Fetch.failRequest",
                    {"requestId": event["requestId"], "errorReason": "BlockedByClient"},
                )

    def _authorized(self, outgoing: dict[str, Any]) -> dict[str, Any]:
        """Add the session's token, to its own origin only and never over the page's own."""
        headers = dict(outgoing.get("headers", {}))
        if (
            self._bearer is None
            or _origin(outgoing["url"]) != self._origin
            or "authorization" in {name.lower() for name in headers}
        ):
            return {}
        headers["Authorization"] = f"Bearer {self._bearer.get_secret_value()}"
        return {"headers": [{"name": name, "value": value} for name, value in headers.items()]}

    async def _admit(self, method: str, url: str) -> bool:
        if not self._in_scope(url):
            return False
        if self._admits is not None and not self._admits(method, url):
            self.held.append((method, url))
            return False
        self._waiting += 1
        try:
            async with self._turn:
                delay = self._next_at - time.monotonic()
                if delay > self._pacing_left:
                    self.pacing_exhausted = True
                    self.close()
                if self._left == 0:
                    self.requests_exhausted = True
                    self.close()
                if self._closed:
                    return False
                if self._left is not None:
                    self._left -= 1
                if delay > 0:
                    self._pacing_left -= delay
                    await asyncio.sleep(delay)
                    # The authorization window may have ended, or the visit, meanwhile.
                    if self._closed or not self._in_scope(url):
                        return False
                self._next_at = time.monotonic() + self._interval
                return True
        finally:
            self._waiting -= 1

    def _in_scope(self, url: str) -> bool:
        try:
            allowed = evaluate_scope(url, self._scope, at=datetime.now(UTC)).allowed
        except ValueError:
            # A URL the policy cannot normalize is one it cannot vouch for.
            allowed = False
        if not allowed:
            self.blocked.append(url)
        return allowed

    async def patiently[T](self, step: Awaitable[T], *, timeout_ms: int) -> T:
        """Await a browser step, not counting time this gate itself held requests."""
        task = asyncio.ensure_future(step)
        remaining = timeout_ms / 1_000
        while True:
            started = time.monotonic()
            done, _ = await asyncio.wait({task}, timeout=min(_POLL_SECONDS, remaining))
            if done:
                return task.result()
            if not self._waiting:
                remaining -= time.monotonic() - started
            if remaining <= 0:
                task.cancel()
                raise TimeoutError(f"browser step exceeded {timeout_ms} ms")

    async def settle(self, settle_ms: int) -> None:
        """Wait until the application has had ``settle_ms`` with nothing held or unanswered.

        Without the second condition, a slow answer is missing from what was observed and
        the page looks as if it never had one.
        """
        quiet = 0.0
        patience = _ANSWER_SECONDS
        while quiet < settle_ms / 1_000:
            nap = min(_POLL_SECONDS, settle_ms / 1_000 - quiet)
            await asyncio.sleep(nap)
            if self._waiting:
                quiet = 0.0
            elif self._unanswered and patience > 0:
                patience -= nap
                quiet = 0.0
            else:
                quiet += nap


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parsed = urlsplit(url)
    default = {"http": 80, "https": 443}.get(parsed.scheme)
    return (parsed.scheme, parsed.hostname, parsed.port or default)


def _observation(event: dict[str, Any]) -> ObservedRequest:
    outgoing = event["request"]
    headers = {name.lower() for name in outgoing.get("headers", {})}
    preflight = outgoing["method"] == "OPTIONS" and "access-control-request-method" in headers
    return ObservedRequest(
        method=outgoing["method"],
        url=outgoing["url"],
        # A preflight is the browser asking permission, not the application calling.
        resource_type="preflight" if preflight else event["resourceType"].lower(),
        carried_body=bool(outgoing.get("hasPostData")),
        sent_at=datetime.now(UTC),
    )


async def _open_check_page(context: Any, address: str) -> None:
    """Open our own page, again if a network interface of this machine came or went.

    Chromium then drops what it is loading, even from loopback. Only this page is opened
    again: no request has reached the target yet, so nothing can be sent twice. It gets a
    new tab, because the error page still loading in the old one would interrupt it.
    """
    for attempt in range(1, _PRELOAD_CHECK_ATTEMPTS + 1):
        try:
            await (await context.new_page()).goto(address)
        except Exception as error:
            if "ERR_NETWORK_CHANGED" in str(error) and attempt < _PRELOAD_CHECK_ATTEMPTS:
                continue
            raise RuntimeError(
                f"the browser could not be checked before use: {type(error).__name__}: {error}"
            ) from error
        return


async def _require_no_preloading(browser: Any) -> None:
    """Refuse a browser that preloads, tried on a page of our own on loopback.

    The switch that stops it is internal to Chromium. A release that dropped it would let
    a target's speculation rules reach refused addresses with nothing here noticing.
    """
    preloaded = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            if (await reader.readuntil(b"\r\n\r\n")).startswith(b"GET /preloaded"):
                preloaded.set()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                b"Content-Length: %d\r\n\r\n" % len(_PRELOAD_CHECK_PAGE)
                + _PRELOAD_CHECK_PAGE.encode()
            )
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    context = None
    try:
        context = await browser.new_context()
        port = server.sockets[0].getsockname()[1]
        await _open_check_page(context, f"http://127.0.0.1:{port}/")
        with suppress(TimeoutError):
            await asyncio.wait_for(preloaded.wait(), _PRELOAD_CHECK_SECONDS)
    finally:
        if context is not None:
            await context.close()
        server.close()
    if preloaded.is_set():
        raise RuntimeError(
            "this Chromium preloads pages outside request interception, so it cannot be "
            "held to the engagement scope; use another Chromium build"
        )


class _PageNotes:
    """What script on the page did that leaves no trace in the document."""

    def __init__(self) -> None:
        self.dialogs: list[str] = []
        self.console: list[str] = []

    async def dialog(self, dialog: Any) -> None:
        # A page load that is interrupted by leaving it is not script speaking.
        if dialog.type != "beforeunload" and len(self.dialogs) < _MAXIMUM_NOTES:
            self.dialogs.append(dialog.message[:_NOTE_CHARACTERS])
        with suppress(Exception):
            await dialog.dismiss()

    def message(self, message: Any) -> None:
        self._note(f"{message.type}: {message.text}")

    def error(self, error: Any) -> None:
        self._note(f"uncaught: {error.error}")

    def _note(self, text: str) -> None:
        if len(self.console) < _MAXIMUM_NOTES:
            self.console.append(text[:_NOTE_CHARACTERS])


async def _content(page: Any, context: Any, target: str) -> dict[str, Any]:
    return {
        "text": await page.evaluate(_VISIBLE_TEXT),
        "html": await page.content(),
        "cookies": tuple(
            (item["name"], item["value"]) for item in await context.cookies(target)
        ),
    }


class IsolatedBrowserRunner:
    """Use a fresh Chromium process/context for exactly one bounded run."""

    async def run(self, request: BrowserRunRequest) -> BrowserRunResult:
        try:
            async_playwright = import_module("playwright.async_api").async_playwright
        except ImportError as error:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "Playwright is not installed; install vuln-proof-claw[browser]"
            ) from error

        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=True,
                args=["--disable-dev-shm-usage", "--no-first-run", *_CONFINEMENT_ARGS],
            )
            context: Any | None = None
            try:
                await _require_no_preloading(browser)
                # Before the target is opened, and fatal if refused: a browser that cannot be
                # held to the scope does not get to make a request.
                gate = _RequestGate(await browser.new_browser_cdp_session(), request)
                await gate.open()
                context = await browser.new_context(
                    accept_downloads=False,
                    ignore_https_errors=request.ignore_https_errors,
                    service_workers="block",
                )
                # The gate keeps the time; Playwright's own clock would count the
                # seconds a request spends waiting for its turn.
                context.set_default_timeout(0)
                await context.add_init_script(_REMOVE_WEBTRANSPORT)
                if request.cookies:
                    await context.add_cookies(
                        [
                            {
                                "name": name,
                                "value": value.get_secret_value(),
                                "url": request.target,
                                "httpOnly": True,
                            }
                            for name, value in request.cookies
                        ]
                    )
                gate.watch(context)
                notes = _PageNotes()
                context.on("dialog", notes.dialog)
                context.on("console", notes.message)
                context.on("weberror", notes.error)
                sockets: list[str] = []

                async def refuse_socket(socket: Any) -> None:
                    sockets.append(socket.url)
                    await socket.close()

                await context.route_web_socket(re.compile(""), refuse_socket)
                try:
                    page = await context.new_page()
                    result = await self._visit(page, request, gate, sockets)
                    if request.capture_content:
                        found = await gate.patiently(
                            _content(page, context, request.target), timeout_ms=request.timeout_ms
                        )
                        result = replace(result, **found)
                    return replace(
                        result, dialogs=tuple(notes.dialogs), console=tuple(notes.console)
                    )
                except Exception as error:
                    raise BrowserVisitError(
                        f"{type(error).__name__}: {error}", tuple(gate.observed)
                    ) from error
            finally:
                if context is not None:
                    await context.close()
                await browser.close()

    @staticmethod
    async def _visit(
        page: Any, request: BrowserRunRequest, gate: _RequestGate, sockets: list[str]
    ) -> BrowserRunResult:
        async def step(action: Coroutine[Any, Any, Any]) -> Any:
            return await gate.patiently(action, timeout_ms=request.timeout_ms)

        login = request.login
        if login is not None:
            await step(page.goto(login.login_url, wait_until="domcontentloaded"))
            if login.open_selector is not None:
                await step(page.locator(login.open_selector).first.click())
                await gate.settle(request.settle_ms)
            await step(
                page.locator(login.username_selector).fill(login.username.get_secret_value())
            )
            await step(
                page.locator(login.password_selector).fill(login.password.get_secret_value())
            )
            await step(page.locator(login.submit_selector).click())
            await step(page.wait_for_load_state("domcontentloaded"))
            # A single-page application signs in over XHR and never navigates,
            # so the load state settles at once and the token has not been
            # stored yet. Leaving here would navigate away mid-login and then
            # observe an anonymous session that looks like a logged-in one.
            await gate.settle(request.settle_ms)
            if login.continue_selector is not None:
                await step(page.locator(login.continue_selector).first.click())
                await gate.settle(request.settle_ms)
        response = None
        if login is None or request.navigate_after_login:
            response = await step(page.goto(request.target, wait_until="domcontentloaded"))
        # A single-page application fetches its data after the document is
        # ready; returning here would record the boot requests and miss the API.
        await gate.settle(request.settle_ms)
        # Rendering the full page can trigger lazy loads. The observation is over.
        gate.close()
        return BrowserRunResult(
            final_url=page.url,
            title=await step(page.title()),
            status_code=response.status if response is not None else None,
            screenshot=await step(page.screenshot(full_page=True)),
            blocked_requests=tuple(gate.blocked),
            observed_requests=tuple(gate.observed),
            blocked_websockets=tuple(sockets),
            pacing_exhausted=gate.pacing_exhausted,
            cut_short=gate.pacing_exhausted or gate.requests_exhausted,
            held_requests=tuple(gate.held),
        )
