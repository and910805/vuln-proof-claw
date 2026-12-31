"""Mask personal identifiers before a response leaves this machine for a model.

Stored evidence stays complete, because it has to reproduce what the target sent. The
model only needs to know that an identifier was there. Both patterns carry a checksum,
so an order number that merely looks like one is left alone.
"""

from __future__ import annotations

import re
from typing import Final

TAIWAN_ID_MASK: Final = "[masked:taiwan-id]"
CARD_MASK: Final = "[masked:payment-card]"

_TAIWAN_ID: Final = re.compile(r"(?<![A-Za-z0-9])[A-Za-z][1289][0-9]{8}(?![A-Za-z0-9])")
_CARD: Final = re.compile(r"(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])")
#: Letter values assigned by the national ID scheme, in alphabetical order.
_LETTER_VALUES: Final = dict(
    zip(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        [*range(10, 18), 34, *range(18, 23), 35, *range(23, 30), 32, 30, 31, 33],
        strict=True,
    )
)
_ID_WEIGHTS: Final = (8, 7, 6, 5, 4, 3, 2, 1, 1)
_LUHN_MAXIMUM_DIGIT: Final = 9


def _is_taiwan_id(value: str) -> bool:
    letter = _LETTER_VALUES[value[0].upper()]
    total = letter // 10 + (letter % 10) * 9
    total += sum(int(digit) * weight for digit, weight in zip(value[1:], _ID_WEIGHTS, strict=True))
    return total % 10 == 0


def _is_card(value: str) -> bool:
    digits = [int(character) for character in value if character.isdigit()]
    if len(set(digits)) == 1:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if index % 2 else digit
        total += doubled - 9 if doubled > _LUHN_MAXIMUM_DIGIT else doubled
    return total % 10 == 0


def redact(text: str) -> tuple[str, int]:
    """Return the text with identifiers masked, and how many were masked."""
    masked = 0

    def replace_id(match: re.Match[str]) -> str:
        nonlocal masked
        if not _is_taiwan_id(match.group(0)):
            return match.group(0)
        masked += 1
        return TAIWAN_ID_MASK

    def replace_card(match: re.Match[str]) -> str:
        nonlocal masked
        if not _is_card(match.group(0)):
            return match.group(0)
        masked += 1
        return CARD_MASK

    result = _CARD.sub(replace_card, _TAIWAN_ID.sub(replace_id, text))
    return result, masked


__all__ = ["CARD_MASK", "TAIWAN_ID_MASK", "redact"]
