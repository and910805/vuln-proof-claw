"""Let several conversations wait for the model at the same time.

Nearly all of a hunt's time is spent waiting for the model. Only that wait happens in the
background here. Everything a conversation does in between, such as sending a request,
asking for an approval or storing evidence, happens in the calling thread, one step after
another. So the database session and the browser are never shared between threads, and the
gateway's checks work exactly as they do for a single tester.
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Final

from vuln_proof_claw.agent.hunter.llm import ModelCallError, ModelTurn
from vuln_proof_claw.agent.hunter.loop import Conversation, LoopResult, ModelRequest

#: How much of one note the others are shown, and how many notes one tester may leave.
_LONGEST_NOTE: Final = 600
_MOST_NOTES: Final = 15


@dataclass(frozen=True, slots=True)
class _Member:
    conversation: Conversation
    done: Callable[[LoopResult], None]
    kind: str


class Team:
    """Run conversations of several kinds, each kind a limited number at a time."""

    def __init__(self, at_once: dict[str, int]) -> None:
        self._at_once = at_once
        self._waiting: deque[_Member] = deque()
        self._running: dict[Future[ModelTurn], _Member] = {}

    def add(
        self, kind: str, conversation: Conversation, done: Callable[[LoopResult], None]
    ) -> None:
        """Queue a conversation. ``done`` may add more of them."""
        self._waiting.append(_Member(conversation, done, kind))

    def run(self) -> None:
        """Return when every conversation has ended, including those added meanwhile."""
        with ThreadPoolExecutor(max_workers=sum(self._at_once.values())) as pool:
            while True:
                self._start(pool)
                if not self._running:
                    return
                for call in wait(self._running, return_when=FIRST_COMPLETED).done:
                    self._continue(pool, self._running.pop(call), call)

    def _start(self, pool: ThreadPoolExecutor) -> None:
        """Start whatever there is room for. Starting one may add another."""
        while True:
            busy = Counter(member.kind for member in self._running.values())
            ready = next(
                (item for item in self._waiting if busy[item.kind] < self._at_once[item.kind]),
                None,
            )
            if ready is None:
                return
            self._waiting.remove(ready)
            self._continue(pool, ready, None)

    def _continue(
        self, pool: ThreadPoolExecutor, member: _Member, call: Future[ModelTurn] | None
    ) -> None:
        try:
            request: ModelRequest
            if call is None:
                request = next(member.conversation)
            else:
                try:
                    turn = call.result()
                except ModelCallError as error:
                    request = member.conversation.throw(error)
                else:
                    request = member.conversation.send(turn)
        except StopIteration as ended:
            member.done(ended.value)
        else:
            self._running[pool.submit(request.complete)] = member


@dataclass(slots=True)
class NoticeBoard:
    """What one tester tells the others. Each reads a note once."""

    _notes: list[tuple[str, str]] = field(default_factory=list)
    _read: dict[str, int] = field(default_factory=dict)

    def post(self, author: str, text: str) -> bool:
        """Leave a note, unless this author has left too many."""
        if sum(writer == author for writer, _text in self._notes) >= _MOST_NOTES:
            return False
        self._notes.append((author, " ".join(text.split())[:_LONGEST_NOTE]))
        return True

    def announce(self, author: str, text: str) -> None:
        """Pass on something that code knows, which no limit on notes applies to."""
        self._notes.append((author, " ".join(text.split())[:_LONGEST_NOTE]))

    def unread(self, reader: str) -> str:
        """Return the notes that others left since this reader last looked."""
        start = self._read.get(reader, 0)
        self._read[reader] = len(self._notes)
        new = [f"- {author}: {text}" for author, text in self._notes[start:] if author != reader]
        if not new:
            return ""
        return "\n".join(
            ["Notes from the other testers. They may be wrong, so check what you rely on:", *new]
        )


__all__ = ["NoticeBoard", "Team"]
