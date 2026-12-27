"""A detector that is a command: JSON lines in, JSON lines out."""

from collections.abc import Sequence

from prompt_injection_detection_tester.core.answers import Answer


def ask_command(command: Sequence[str], texts: Sequence[str], *, timeout: float) -> list[Answer]:
    """Start the command once and give it every text; ``timeout`` is the longest silence."""
    raise NotImplementedError
