"""Drive one model conversation to a named ending.

The ending matters as much as the findings. A refused, truncated, or unaffordable run
produces the same empty list as a target with nothing wrong, so every way a run can stop
has its own outcome and only one of them means the work was completed.
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Protocol

from vuln_proof_claw.agent.hunter.gateway import HuntHaltedError
from vuln_proof_claw.agent.hunter.llm import (
    ModelCallError,
    ModelClient,
    ModelTurn,
    ToolCall,
    ToolSpec,
)

_SCHEMA_RETRIES: Final = 2
_TRUNCATION_RETRIES: Final = 2
_CUT_OFF: Final = (
    "Your reply was longer than one reply may be and was cut off. The tool calls answered "
    "here were carried out. Anything after them was not received. Send the rest again, at "
    "most four calls in one reply."
)
_CONTINUE_NUDGE: Final = (
    "You stopped without ending the task. If the work is complete, call the tool that ends "
    "it. Otherwise continue with your next tool call."
)


class Outcome(StrEnum):
    """How a conversation ended. Only ``FINISHED`` means the work was completed."""

    FINISHED = "finished"
    REFUSED = "refused"
    COST_EXHAUSTED = "cost_exhausted"
    TOKENS_EXHAUSTED = "tokens_exhausted"
    MAX_TURNS = "max_turns"
    OUTPUT_TRUNCATED = "output_truncated"
    SCHEMA_FAILED = "schema_failed"
    ENDED_WITHOUT_FINISH = "ended_without_finish"
    UNEXPECTED_STOP = "unexpected_stop"
    API_ERROR = "api_error"
    HALTED = "halted"
    NO_REQUESTS = "no_requests"


@dataclass(frozen=True, slots=True)
class ToolReply:
    """The result of one tool call. ``ends`` closes the conversation."""

    text: str
    is_error: bool = False
    ends: bool = False


@dataclass(frozen=True, slots=True)
class LoopResult:
    outcome: Outcome
    turns: int
    detail: str = ""


class SpendingMeter(Protocol):
    """Decides whether another call is affordable, and records what it cost."""

    def refusal(self, *, prompt_estimate: int, max_output: int) -> Outcome | None: ...

    def record(self, turn: ModelTurn) -> None: ...

    def release(self) -> None: ...

    def remaining(self) -> str: ...


@dataclass(frozen=True, slots=True)
class ModelRequest:
    """One call that a conversation is waiting for."""

    model: ModelClient
    system: str
    tools: Sequence[ToolSpec]
    messages: Sequence[dict[str, Any]]

    def complete(self) -> ModelTurn:
        return self.model.complete(system=self.system, tools=self.tools, messages=self.messages)


#: A conversation that stops wherever it needs the model. Whoever drives it makes the call,
#: so that several conversations can wait at the same time while everything else they do
#: still happens one step after another.
Conversation = Generator[ModelRequest, ModelTurn, LoopResult]


def run_loop(conversation: Conversation) -> LoopResult:
    """Drive one conversation to its end."""
    try:
        request = next(conversation)
        while True:
            try:
                turn = request.complete()
            except ModelCallError as error:
                request = conversation.throw(error)
            else:
                request = conversation.send(turn)
    except StopIteration as ended:
        result: LoopResult = ended.value
        return result


def converse(  # noqa: PLR0911, PLR0912, PLR0913 - one return per named ending
    model: ModelClient,
    *,
    system: str,
    tools: Sequence[ToolSpec],
    opening: str,
    handle: Callable[[ToolCall], ToolReply],
    meter: SpendingMeter,
    max_turns: int,
    require_live: Callable[[], object],
) -> Conversation:
    """Go on until the model ends the task or something else ends it first.

    The conversation only ever grows. Rewriting earlier turns would invalidate the
    prompt cache on every call, which is what makes long agent runs expensive, and
    would break reasoning blocks that are bound to the text before them.
    """
    messages: list[dict[str, Any]] = [{"role": "user", "content": opening}]
    prompt_estimate = _estimate(system, opening)
    schema_failures = 0
    truncations = 0
    nudged = False
    for turn_index in range(1, max_turns + 1):
        try:
            require_live()
        except HuntHaltedError as error:
            return LoopResult(Outcome.HALTED, turn_index - 1, error.code)
        blocked = meter.refusal(
            prompt_estimate=prompt_estimate, max_output=model.max_output_tokens
        )
        if blocked is not None:
            return LoopResult(blocked, turn_index - 1)
        try:
            turn = yield ModelRequest(model, system, tools, tuple(messages))
        except ModelCallError as error:
            meter.release()
            return LoopResult(Outcome.API_ERROR, turn_index - 1, str(error))
        meter.record(turn)
        prompt_estimate = turn.usage.prompt_tokens + turn.usage.output_tokens

        match turn.stop_reason:
            case "tool_use":
                nudged = False
                truncations = 0
                messages.append({"role": "assistant", "content": turn.content})
                try:
                    results, ended = _answer(turn.tool_calls, handle)
                except HuntHaltedError as error:
                    return LoopResult(Outcome.HALTED, turn_index, error.code)
                if ended:
                    return LoopResult(Outcome.FINISHED, turn_index)
                note = f"[{max_turns - turn_index} turns left; {meter.remaining()}]"
                messages.append(
                    {"role": "user", "content": [*results, {"type": "text", "text": note}]}
                )
                prompt_estimate += _estimate(*(str(item["content"]) for item in results))
            case "end_turn":
                if nudged:
                    return LoopResult(Outcome.ENDED_WITHOUT_FINISH, turn_index)
                nudged = True
                if turn.content:
                    messages.append({"role": "assistant", "content": turn.content})
                messages.append({"role": "user", "content": _CONTINUE_NUDGE})
            case "pause_turn":
                messages.append({"role": "assistant", "content": turn.content})
            case "schema_enforcement_failed":
                # Nothing from this response may be used, so the same request is resent.
                schema_failures += 1
                if schema_failures > _SCHEMA_RETRIES:
                    return LoopResult(Outcome.SCHEMA_FAILED, turn_index)
            case "refusal":
                return LoopResult(
                    Outcome.REFUSED, turn_index, turn.refusal_category or "unspecified"
                )
            case "max_tokens" if truncations < _TRUNCATION_RETRIES:
                truncations += 1
                try:
                    results = _keep_whole_calls(turn, messages, handle)
                except HuntHaltedError as error:
                    return LoopResult(Outcome.HALTED, turn_index, error.code)
                messages.append(
                    {"role": "user", "content": [*results, {"type": "text", "text": _CUT_OFF}]}
                )
                prompt_estimate += _estimate(*(str(item["content"]) for item in results))
            case "max_tokens" | "model_context_window_exceeded":
                return LoopResult(Outcome.OUTPUT_TRUNCATED, turn_index, turn.stop_reason)
            case other:
                return LoopResult(Outcome.UNEXPECTED_STOP, turn_index, other)
    return LoopResult(Outcome.MAX_TURNS, max_turns)


def _keep_whole_calls(
    turn: ModelTurn, messages: list[dict[str, Any]], handle: Callable[[ToolCall], ToolReply]
) -> list[dict[str, Any]]:
    """Carry out the calls that arrived whole and drop the one that was being written.

    The last call may be incomplete in a way that still parses, so it is never used. With
    no whole call before it, nothing of the reply is kept. An ending is not honoured: the
    reply it came in was not finished.
    """
    whole = turn.tool_calls[:-1]
    if not whole:
        return []
    last = turn.tool_calls[-1].id
    content = list(turn.content)
    cut = next(index for index, block in enumerate(content) if _field(block, "id") == last)
    messages.append({"role": "assistant", "content": content[:cut]})
    return _answer(whole, handle)[0]


def _field(block: Any, name: str) -> object:
    return block.get(name) if isinstance(block, dict) else getattr(block, name, None)


def _answer(
    calls: Sequence[ToolCall], handle: Callable[[ToolCall], ToolReply]
) -> tuple[list[dict[str, Any]], bool]:
    """Run every call in order and return all results together."""
    results: list[dict[str, Any]] = []
    ended = False
    for call in calls:
        reply = handle(call)
        ended = ended or reply.ends
        results.append(
            {
                "type": "tool_result",
                "tool_use_id": call.id,
                "content": reply.text,
                "is_error": reply.is_error,
            }
        )
    return results, ended


def _estimate(*texts: str) -> int:
    """Estimate tokens on the high side; Chinese text runs close to one per character."""
    return sum(len(text) for text in texts) // 2


__all__ = [
    "Conversation",
    "LoopResult",
    "ModelRequest",
    "Outcome",
    "SpendingMeter",
    "ToolReply",
    "converse",
    "run_loop",
]
