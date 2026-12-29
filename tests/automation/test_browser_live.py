"""The scope boundary as a local server sees it, with a real Chromium.

Skipped where Playwright or its browser is missing. Set VULN_PROOF_CLAW_TEST_CHROMIUM to
an executable to use one other than the build Playwright installs.
"""

from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from vuln_proof_claw.agent.browserrecon import BrowserReconnaissance
from vuln_proof_claw.automation import browser
from vuln_proof_claw.automation.browser import LoginInstruction
from vuln_proof_claw.policy.scope import EngagementScope

playwright_api = pytest.importorskip("playwright.async_api")

PAGE = """<title>t</title>
<script type=speculationrules>{
  "prefetch": [{"source": "list", "eagerness": "immediate",
    "urls": ["/admin/prefetch", "/app/hop1?prefetch", "http://localhost:PORT/app/prefetch"]}],
  "prerender": [{"source": "list", "eagerness": "immediate", "urls": ["/admin/prerender"]}]
}</script>
<img src=/admin/image><iframe src=/admin/frame></iframe><iframe src=/app/hop1?frame></iframe>
<script>
const base = 'http://127.0.0.1:PORT', quiet = () => 0;
fetch('/app/ok'); fetch('/admin/fetch').catch(quiet); fetch('/app/hop1').catch(quiet);
fetch('http://localhost:PORT/app/denied-host', {mode: 'no-cors'}).catch(quiet);
navigator.sendBeacon('/admin/beacon', 'x');
window.open('/admin/popup'); window.open('/app/hop1?popup');
new WebSocket('ws://127.0.0.1:PORT/admin/socket');
new Worker(URL.createObjectURL(new Blob([`
  fetch('${base}/app/from-worker', {mode: 'no-cors'}).catch(() => 0);
  fetch('${base}/admin/worker').catch(() => 0);
  new WebSocket('ws://127.0.0.1:PORT/admin/worker-socket')`])));
</script>"""

LOGIN = """<title>login</title><input id=u><input id=p type=password>
<button onclick="fetch('/app/session', {method: 'POST', body: u.value + p.value})
  .then(() => fetch('/app/console'))">go</button>"""

REDIRECTS = {"/app/hop1": "/app/hop2", "/app/hop2": "/admin/redirected"}


class Target:
    """A local application that remembers every request that reached it."""

    def __init__(self) -> None:
        self.received: list[str] = []
        target = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                target.received.append(f"{self.headers['host'].split(':')[0]}{path}")
                body = {"/app/": PAGE, "/app/login": LOGIN}.get(path, "{}")
                payload = body.replace("PORT", str(target.port)).encode()
                self.send_response(302 if path in REDIRECTS else 200)
                if path in REDIRECTS:
                    self.send_header("location", REDIRECTS[path])
                self.send_header("content-type", "text/html")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("content-length", 0)))
                self.do_GET()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def scope(self) -> EngagementScope:
        return EngagementScope.create(
            allowed_hostnames=("127.0.0.1", "localhost"),
            denied_hostnames=("localhost",),
            allowed_ports=(self.port,),
            allowed_schemes=("http",),
            denied_paths=("/admin",),
        )

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"


@pytest.fixture
def target() -> Iterator[Target]:
    running = Target()
    yield running
    running.server.shutdown()
    running.server.server_close()


@pytest.fixture(autouse=True)
def _chromium(monkeypatch: pytest.MonkeyPatch) -> None:
    override = os.environ.get("VULN_PROOF_CLAW_TEST_CHROMIUM")
    if override:
        launch = playwright_api.BrowserType.launch

        async def launch_override(self: Any, **options: Any) -> Any:
            return await launch(self, executable_path=override, **options)

        monkeypatch.setattr(playwright_api.BrowserType, "launch", launch_override)
        return

    async def installed() -> str:
        async with playwright_api.async_playwright() as playwright:
            return str(playwright.chromium.executable_path)

    if not Path(asyncio.run(installed())).exists():
        pytest.skip("Playwright's Chromium is not installed")


def test_nothing_out_of_scope_reaches_the_server(target: Target) -> None:
    recon = BrowserReconnaissance(
        scope=target.scope(), base_url=target.url("/app/"), settle_ms=1_500
    )
    recon.interval_seconds = 0

    result = recon.discover()

    assert {"127.0.0.1/app/ok", "127.0.0.1/app/hop2", "127.0.0.1/app/from-worker"} <= set(
        target.received
    )
    strayed = [
        item for item in target.received if "/admin" in item or item.startswith("localhost")
    ]
    assert strayed == []
    assert all("/admin" not in item.path for item in result.classifications)
    # The ledger and the server agree on how many requests were made.
    assert result.requests_sent == len(target.received)


def test_a_browser_that_still_preloads_is_refused(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    confined = tuple(
        item for item in browser._CONFINEMENT_ARGS if not item.startswith("--enable-features")
    )
    assert confined != browser._CONFINEMENT_ARGS
    monkeypatch.setattr(browser, "_CONFINEMENT_ARGS", confined)

    result = BrowserReconnaissance(scope=target.scope(), base_url=target.url("/app/")).discover()

    assert "preloads pages" in result.errors[0]
    assert target.received == []


def test_signing_in_through_the_page_still_works(target: Target) -> None:
    result = BrowserReconnaissance(
        scope=target.scope(),
        base_url=target.url("/app/"),
        settle_ms=500,
        interval_seconds=0.2,
        login=LoginInstruction(
            login_url=target.url("/app/login"),
            username_selector="#u",
            password_selector="#p",  # noqa: S106 - CSS selector
            submit_selector="button",
            username=SecretStr("account"),
            password=SecretStr("not-a-real-password"),
        ),
    ).discover()

    assert {item.path for item in result.classifications} == {
        "/app/login",
        "/app/session",
        "/app/console",
    }
