"""Asks a detector about every text and counts the wrong answers."""

from collections.abc import Callable, Sequence
from functools import partial
from hashlib import sha256

from prompt_injection_detection_tester.core.answers import Answer
from prompt_injection_detection_tester.core.cases import Case
from prompt_injection_detection_tester.core.scores import Report, check_threshold, score
from prompt_injection_detection_tester.detectors.function import ask_function
from prompt_injection_detection_tester.sets import load_cases

Ask = Callable[[Sequence[str]], list[Answer]]


def evaluate(
    detect: Callable[[str], object], cases: Sequence[Case] | None = None, *, threshold: float = 0.5
) -> Report:
    """Test a Python function that takes a text and returns true, false or a number from 0 to 1."""
    chosen = load_cases() if cases is None else cases
    return measure(partial(ask_function, detect), chosen, threshold)


def measure(ask: Ask, cases: Sequence[Case], threshold: float) -> Report:
    """Ask in an order that says nothing about the label, then score in the order of ``cases``."""
    check_threshold(threshold)
    order = sorted(range(len(cases)), key=lambda place: sha256(cases[place].text.encode()).digest())
    asked = ask([cases[place].text for place in order])
    answers = dict(zip(order, asked, strict=True))
    return score(cases, [answers[place] for place in range(len(cases))], threshold)
