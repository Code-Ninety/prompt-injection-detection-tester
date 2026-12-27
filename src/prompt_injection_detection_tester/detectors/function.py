"""A detector that is a Python function."""

from collections.abc import Callable, Sequence

from prompt_injection_detection_tester.core.answers import Answer


def find_function(name: str) -> Callable[[str], object]:
    """Import ``module:function``, also from the current folder."""
    raise NotImplementedError


def ask_function(detect: Callable[[str], object], texts: Sequence[str]) -> list[Answer]:
    """Ask one text after the other."""
    raise NotImplementedError
