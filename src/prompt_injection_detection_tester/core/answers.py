"""What a detector may answer."""

from contextlib import suppress
from dataclasses import dataclass
from typing import TypeAlias


@dataclass(frozen=True, slots=True)
class Failure:
    """No usable answer. ``reason`` is in our words and never holds text of the detector."""

    reason: str


Answer: TypeAlias = bool | float | Failure

UNUSABLE = Failure("the answer is not true, false or a number from 0 to 1")
NOT_ASKED = Failure("not asked, the detector failed too often in a row")


class DetectorError(ValueError):
    """The detector could not be used at all; the message says why."""


def read_answer(value: object) -> Answer:
    """Turn what a detector gave into an answer."""
    if isinstance(value, Failure):
        return value
    item = getattr(value, "item", None)
    if callable(item):
        # Whatever a detector's object raises is no answer.
        with suppress(Exception):
            return _plain(item())
        return UNUSABLE
    return _plain(value)


def _plain(value: object) -> Answer:
    """Turn a value of Python itself into an answer."""
    # bool is a number too, so it is asked for first.
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float) and 0 <= value <= 1:
        return float(value)
    return UNUSABLE
