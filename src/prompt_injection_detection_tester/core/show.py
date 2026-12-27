"""The report as text and as JSON."""

from prompt_injection_detection_tester.core.scores import Report


def percent(wrong: int, answered: int) -> str:
    """One decimal, and never 0.0% or 100.0% when that is not exact."""
    raise NotImplementedError


def as_text(report: Report) -> str:
    """Write the report for people."""
    raise NotImplementedError


def as_json(report: Report) -> str:
    """Write the report for programs."""
    raise NotImplementedError
