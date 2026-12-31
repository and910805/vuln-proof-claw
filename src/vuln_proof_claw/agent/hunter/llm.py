"""The model boundary: one call in, one accounted-for turn out.

Everything provider-specific lives here. The rest of the hunter sees a stop reason, a
list of tool calls, and what the call cost, so it can be driven by a scripted model in
tests and by another provider later without touching any safety decision.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import import_module
from types import MappingProxyType
from typing import Any, Final, Protocol

DEFAULT_MODEL: Final = "claude-opus-5-6"
DEFAULT_MAX_OUTPUT_TOKENS: Final = 16_000
_FALLBACK_BETA: Final = "server-side-fallback-2026-07-01"
_CACHE_WRITE_MULTIPLIER: Final = 1.25


class ModelCallError(Exception):
    """The model could not be reached or answered with something unusable."""


@dataclass(frozen=True, slots=True)
class ModelPrice:
    """US dollars per million tokens, which is also micro-dollars per token."""

    input: float
    output: float
    cache_read: float


#: First-party list prices. A model missing from this table is charged at the highest
#: price in it, so a spending cap still stops the run; the run is marked unpriced.
PRICES: Final = MappingProxyType(
    {
        "claude-opus-5-6": ModelPrice(4.0, 20.0, 0.20),
        "claude-opus-5-5": ModelPrice(4.0, 20.0, 0.20),
        "claude-opus-4-8": ModelPrice(5.0, 25.0, 0.50),
        "claude-sonnet-5-6": ModelPrice(2.0, 10.0, 0.10),
        "claude-fable-5-2": ModelPrice(8.0, 40.0, 0.20),
        "claude-mythos-5-2": ModelPrice(8.0, 40.0, 0.20),
    }
)
_HIGHEST_PRICE: Final = ModelPrice(10.0, 50.0, 1.0)


@dataclass(frozen=True, slots=True)
class ModelUsage:
    """What one call consumed. The four token counts never overlap."""

    input_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    output_tokens: int = 0
    cost_micros: int = 0
    priced: bool = True

    @property
    def prompt_tokens(self) -> int:
        """Return the full prompt size, cached or not."""
        return self.input_tokens + self.cache_write_tokens + self.cache_read_tokens

    @property
    def new_tokens(self) -> int:
        """Return the tokens processed for the first time, which budgets count.

        Every turn re-reads the whole conversation from cache. Counting those reads
        would charge the same text once per turn and exhaust a daily budget on length
        rather than on work.
        """
        return self.input_tokens + self.cache_write_tokens + self.output_tokens

    def plus(self, other: ModelUsage) -> ModelUsage:
        return ModelUsage(
            self.input_tokens + other.input_tokens,
            self.cache_write_tokens + other.cache_write_tokens,
            self.cache_read_tokens + other.cache_read_tokens,
            self.output_tokens + other.output_tokens,
            self.cost_micros + other.cost_micros,
            self.priced and other.priced,
        )


def price_of(model: str) -> tuple[ModelPrice, bool]:
    """Return the price of a model and whether it is actually known."""
    known = PRICES.get(model)
    return (known, True) if known is not None else (_HIGHEST_PRICE, False)


def priced_usage(
    model: str, *, input_tokens: int, cache_write: int, cache_read: int, output_tokens: int
) -> ModelUsage:
    """Attach a cost to raw token counts, rounding up."""
    price, known = price_of(model)
    cost = (
        input_tokens * price.input
        + cache_write * price.input * _CACHE_WRITE_MULTIPLIER
        + cache_read * price.cache_read
        + output_tokens * price.output
    )
    return ModelUsage(
        input_tokens, cache_write, cache_read, output_tokens, math.ceil(cost), known
    )


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool offered to the model, with a closed JSON Schema for its input."""

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    arguments: object


@dataclass(frozen=True, slots=True)
class ModelTurn:
    """One model response.

    ``content`` is opaque and must be sent back exactly as received: it can hold
    reasoning blocks that are only valid inside the conversation that produced them.
    """

    stop_reason: str
    content: Any
    tool_calls: tuple[ToolCall, ...]
    usage: ModelUsage
    model: str
    refusal_category: str | None = None


class ModelClient(Protocol):
    """Anything that can take the next turn of a conversation."""

    @property
    def model(self) -> str: ...

    @property
    def max_output_tokens(self) -> int: ...

    def complete(
        self,
        *,
        system: str,
        tools: Sequence[ToolSpec],
        messages: Sequence[dict[str, Any]],
    ) -> ModelTurn: ...


class AnthropicModel:
    """Call Claude through the official SDK.

    Credentials are resolved by the SDK from the environment or a stored sign-in. They
    are never read, logged, or persisted here.
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        effort: str = "high",
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
        allow_fallback: bool = True,
        client: Any = None,
    ) -> None:
        try:
            self._sdk: Any = import_module("anthropic")
        except ModuleNotFoundError as error:
            raise ModelCallError(
                "the model SDK is not installed; install vuln-proof-claw[ai]"
            ) from error
        try:
            self._client = client if client is not None else self._sdk.Anthropic()
        except self._sdk.AnthropicError as error:
            raise ModelCallError(f"model_client_unavailable:{type(error).__name__}") from error
        self._model = model
        self._effort = effort
        self._max_output_tokens = max_output_tokens
        self._allow_fallback = allow_fallback

    @property
    def model(self) -> str:
        return self._model

    @property
    def max_output_tokens(self) -> int:
        return self._max_output_tokens

    def complete(
        self,
        *,
        system: str,
        tools: Sequence[ToolSpec],
        messages: Sequence[dict[str, Any]],
    ) -> ModelTurn:
        options: dict[str, Any] = {}
        if self._allow_fallback:
            options = {"betas": [_FALLBACK_BETA], "fallbacks": "default"}
        try:
            with self._client.beta.messages.stream(
                model=self._model,
                max_tokens=self._max_output_tokens,
                system=system,
                tools=[
                    {
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.input_schema,
                        "strict": True,
                    }
                    for tool in tools
                ],
                messages=list(messages),
                thinking={"type": "adaptive"},
                output_config={"effort": self._effort},
                cache_control={"type": "ephemeral"},
                **options,
            ) as stream:
                message = stream.get_final_message()
        except (self._sdk.AnthropicError, ValueError, TypeError) as error:
            # The SDK's message can quote the request. The type and status are enough to
            # act on and carry nothing from the conversation.
            status = getattr(error, "status_code", None)
            suffix = f":{status}" if status is not None else ""
            raise ModelCallError(f"{type(error).__name__}{suffix}") from error
        return _turn_from_message(message, requested=self._model)


def _turn_from_message(message: Any, *, requested: str) -> ModelTurn:
    details = message.stop_details
    return ModelTurn(
        stop_reason=str(message.stop_reason),
        content=message.content,
        tool_calls=tuple(
            ToolCall(block.id, block.name, block.input)
            for block in message.content
            if block.type == "tool_use"
        ),
        usage=_usage_of(message.usage, served=message.model or requested),
        model=message.model or requested,
        refusal_category=None if details is None else getattr(details, "category", None),
    )


def _usage_of(usage: Any, *, served: str) -> ModelUsage:
    """Price each attempt at its own model's rate.

    When a fallback answers, the top-level counts do not describe what the first model
    consumed. The per-attempt list does, so it is preferred whenever it is present.
    """
    attempts = getattr(usage, "iterations", None) or [usage]
    total = ModelUsage()
    for attempt in attempts:
        total = total.plus(
            priced_usage(
                getattr(attempt, "model", None) or served,
                input_tokens=attempt.input_tokens or 0,
                cache_write=attempt.cache_creation_input_tokens or 0,
                cache_read=attempt.cache_read_input_tokens or 0,
                output_tokens=attempt.output_tokens or 0,
            )
        )
    return total


__all__ = [
    "DEFAULT_MODEL",
    "AnthropicModel",
    "ModelCallError",
    "ModelClient",
    "ModelTurn",
    "ModelUsage",
    "ToolCall",
    "ToolSpec",
    "price_of",
    "priced_usage",
]
