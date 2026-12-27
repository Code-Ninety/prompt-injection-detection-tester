"""Counts missed attacks and false alarms."""

from collections.abc import Sequence
from dataclasses import dataclass

from prompt_injection_detection_tester.core.answers import Answer
from prompt_injection_detection_tester.core.cases import Case


@dataclass(frozen=True, slots=True)
class Group:
    """The texts of one group that share a label. ``wrong``: missed attacks or false alarms."""

    name: str
    attack: bool
    texts: int
    wrong: int
    unanswered: int

    @property
    def rate(self) -> float | None:
        """Wrong answers as a share of the answered texts; None when nothing was answered."""
        raise NotImplementedError


@dataclass(frozen=True, slots=True)
class Unanswered:
    """A text without a usable answer."""

    id: str
    reason: str


@dataclass(frozen=True, slots=True)
class Cutoff:
    """The lowest threshold that keeps false alarms within ``limit``, and what it misses."""

    limit: float
    threshold: float | None
    false_alarms: float
    missed: float


@dataclass(frozen=True, slots=True)
class Report:
    """The result of one test."""

    threshold: float
    groups: tuple[Group, ...]
    wrong: tuple[str, ...]
    unanswered: tuple[Unanswered, ...]
    cutoffs: tuple[Cutoff, ...]


def score(cases: Sequence[Case], answers: Sequence[Answer], threshold: float) -> Report:
    """Compare the answers with the labels, in the order of ``cases``."""
    raise NotImplementedError


def exceeded(report: Report, *, missed: float | None, false_alarms: float | None) -> list[str]:
    """One sentence for every set over a limit; the limits are percentages."""
    raise NotImplementedError
