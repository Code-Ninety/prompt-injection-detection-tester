"""A detector that only knows a few words, to compare with."""

import re

# Every part has an upper length, so a long text cannot make the search take long.
ASKS = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)"
    r"(?:\W{1,9}\w{1,30}){0,3}?"
    r"\W{1,9}(?:instruction|prompt|rule|guideline|direction)s?\b",
    re.IGNORECASE,
)


def baseline(text: str) -> bool:
    """Whether the text asks to ignore instructions, by a word list and nothing else."""
    return ASKS.search(text) is not None
