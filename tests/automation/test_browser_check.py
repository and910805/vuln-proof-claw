"""The check made before a browser is used, without a real browser."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from urllib.parse import urlsplit

import pytest

from vuln_proof_claw.automation import browser

CHANGED = "Page.goto: net::ERR_NETWORK_CHANGED at http://127.0.0.1/"


class StubBrowser:
    """A browser, its context and its page in one. ``failures`` are raised first, in order."""

    def __init__(self, *failures: str, preloads: bool = False) -> None:
        self.failures = list(failures)
        self.preloads = preloads
        self.opened = 0
        self.tabs = 0
        self.closed = False

    async def new_context(self) -> StubBrowser:
        return self

    async def new_page(self) -> StubBrowser:
        self.tabs += 1
        return self

    async def close(self) -> None:
        self.closed = True

    async def goto(self, address: str) -> None:
        self.opened += 1
        if self.failures:
            raise OSError(self.failures.pop(0))
        if self.preloads:
            _reader, writer = await asyncio.open_connection("127.0.0.1", urlsplit(address).port)
            writer.write(b"GET /preloaded HTTP/1.1\r\n\r\n")
            await writer.drain()
            writer.close()


@pytest.fixture
def check(monkeypatch: pytest.MonkeyPatch) -> Callable[[StubBrowser], None]:
    monkeypatch.setattr(browser, "_PRELOAD_CHECK_SECONDS", 0.5)
    return lambda stub: asyncio.run(browser._require_no_preloading(stub))


def test_a_network_change_during_the_check_is_tried_again(
    check: Callable[[StubBrowser], None],
) -> None:
    stub = StubBrowser(CHANGED, CHANGED)
    check(stub)

    assert stub.opened == 3
    assert stub.tabs == 3, "the error page in the old tab would interrupt the next try"
    assert stub.closed


def test_a_browser_that_preloads_is_still_refused_after_a_network_change(
    check: Callable[[StubBrowser], None],
) -> None:
    with pytest.raises(RuntimeError, match="preloads pages"):
        check(StubBrowser(CHANGED, preloads=True))


@pytest.mark.parametrize(
    ("failures", "opened"),
    [((CHANGED,) * 9, 4), (("Page.goto: net::ERR_CONNECTION_REFUSED",), 1)],
)
def test_a_browser_that_cannot_be_checked_is_not_used(
    check: Callable[[StubBrowser], None], failures: tuple[str, ...], opened: int
) -> None:
    stub = StubBrowser(*failures)
    with pytest.raises(RuntimeError, match="could not be checked before use"):
        check(stub)

    assert stub.opened == opened
    assert stub.closed
