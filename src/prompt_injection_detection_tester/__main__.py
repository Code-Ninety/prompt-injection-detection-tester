"""Joins the command to the process."""

import os
import sys

from prompt_injection_detection_tester.command import run


def main() -> None:
    """Run the command with the arguments of this process."""
    try:
        code = run(sys.argv[1:], sys.stdout, sys.stderr)
        sys.stdout.flush()
    except BrokenPipeError:
        # A reader that stops early, such as `head`, is not an error.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 0
    sys.exit(code)


if __name__ == "__main__":
    main()
