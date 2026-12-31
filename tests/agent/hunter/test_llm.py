"""The real SDK against a local stand-in for the provider's API."""

from __future__ import annotations

import json
from collections.abc import Generator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

import pytest

from vuln_proof_claw.agent.hunter.llm import AnthropicModel, ModelCallError, price_of
from vuln_proof_claw.agent.hunter.tools import HUNTER_TOOLS

anthropic = pytest.importorskip("anthropic")

_USAGE = {
    "input_tokens": 100,
    "cache_creation_input_tokens": 0,
    "cache_read_input_tokens": 1000,
    "output_tokens": 10,
}


def _events(stop_reason: str, usage: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "type": "message_start",
            "message": {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": "claude-opus-5-6",
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {**_USAGE, "output_tokens": 1},
            },
        },
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "tool_use", "id": "toolu_1", "name": "finish", "input": {}},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {
                "type": "input_json_delta",
                "partial_json": '{"summary": "s", "untested": []}',
            },
        },
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": usage,
        },
        {"type": "message_stop"},
    ]


@contextmanager
def _api(
    *, status: int = 200, stop_reason: str = "tool_use", usage: dict[str, Any] | None = None
) -> Generator[tuple[Any, list[dict[str, Any]]], None, None]:
    received: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            received.append(
                {
                    "body": json.loads(self.rfile.read(length)),
                    "beta": self.headers.get("anthropic-beta", ""),
                }
            )
            if status == 200:
                payload = "".join(
                    f"event: {event['type']}\ndata: {json.dumps(event)}\n\n"
                    for event in _events(stop_reason, usage or _USAGE)
                ).encode()
                content_type = "text/event-stream"
            else:
                payload = b'{"type":"error","error":{"type":"x","message":"quoted secret"}}'
                content_type = "application/json"
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    client = anthropic.Anthropic(
        api_key="test-value", base_url=f"http://127.0.0.1:{server.server_port}", max_retries=0
    )
    try:
        yield client, received
    finally:
        client.close()
        server.shutdown()
        server.server_close()


def _complete(model: AnthropicModel) -> Any:
    return model.complete(
        system="s", tools=HUNTER_TOOLS, messages=[{"role": "user", "content": "go"}]
    )


def test_request_shape_and_accounting() -> None:
    with _api() as (client, received):
        turn = _complete(AnthropicModel(client=client))

    [request] = received
    body = request["body"]
    assert body["model"] == "claude-opus-5-6"
    assert body["cache_control"] == {"type": "ephemeral"}
    assert body["output_config"] == {"effort": "high"}
    assert body["fallbacks"] == "default"
    assert "server-side-fallback" in request["beta"]
    assert all(tool["strict"] for tool in body["tools"])
    assert "tool_choice" not in body
    assert turn.stop_reason == "tool_use"
    assert turn.tool_calls[0].arguments == {"summary": "s", "untested": []}
    assert turn.usage.cost_micros == 100 * 4 + 200 + 10 * 20
    assert turn.usage.priced


def test_fallback_can_be_declined() -> None:
    with _api() as (client, received):
        _complete(AnthropicModel(client=client, allow_fallback=False))

    assert "fallbacks" not in received[0]["body"]


def test_each_attempt_is_priced_at_its_own_model() -> None:
    attempt = {"cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    usage = {
        **_USAGE,
        "iterations": [
            {
                **attempt,
                "type": "message",
                "model": "claude-opus-5-6",
                "input_tokens": 100,
                "output_tokens": 0,
            },
            {
                **attempt,
                "type": "fallback_message",
                "model": "claude-opus-4-8",
                "input_tokens": 100,
                "output_tokens": 10,
            },
        ],
    }
    with _api(usage=usage) as (client, _received):
        turn = _complete(AnthropicModel(client=client))

    assert turn.usage.cost_micros == 400 + 500 + 250


def test_errors_carry_the_status_but_not_the_providers_text() -> None:
    with _api(status=401) as (client, _received), pytest.raises(ModelCallError) as raised:
        _complete(AnthropicModel(client=client))

    assert str(raised.value) == "AuthenticationError:401"


def test_unknown_model_is_priced_high_and_marked() -> None:
    price, known = price_of("some-future-model")

    assert not known
    assert price.output >= 50
