"""The command."""

from collections.abc import Sequence
from typing import TextIO

DONE, OVER_LIMIT, INCOMPLETE = 0, 1, 2


def run(arguments: Sequence[str], stdout: TextIO, stderr: TextIO) -> int:
    """Run the command and return its exit code. Wrong arguments leave through ``SystemExit``."""
    raise NotImplementedError
