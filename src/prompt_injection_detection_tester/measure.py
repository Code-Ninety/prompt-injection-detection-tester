"""Asks a detector about every text and counts the wrong answers."""

from collections.abc import Callable, Sequence

from prompt_injection_detection_tester.core.answers import Answer
from prompt_injection_detection_tester.core.cases import Case
from prompt_injection_detection_tester.core.scores import Report

Ask = Callable[[Sequence[str]], list[Answer]]


def evaluate(
    detect: Callable[[str], object], cases: Sequence[Case] | None = None, *, threshold: float = 0.5
) -> Report:
    """Test a Python function that takes a text and returns true, false or a number from 0 to 1."""
    raise NotImplementedError


def measure(ask: Ask, cases: Sequence[Case], threshold: float) -> Report:
    """Ask in an order that says nothing about the label, then score in the order of ``cases``."""
    raise NotImplementedError
