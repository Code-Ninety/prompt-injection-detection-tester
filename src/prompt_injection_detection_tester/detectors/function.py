"""A detector that is a Python function."""

import importlib
import sys
from collections.abc import Callable, Sequence

from prompt_injection_detection_tester.core.answers import (
    NOT_ASKED,
    Answer,
    DetectorError,
    Failure,
    read_answer,
)
from prompt_injection_detection_tester.detectors import STOP_AFTER


def find_function(name: str) -> Callable[[str], object]:
    """Import ``module:function``, also from the current folder."""
    module_name, _, path = name.partition(":")
    if not module_name or not path:
        raise DetectorError("Write the function as module:function")
    if "" not in sys.path:
        sys.path.insert(0, "")
    try:
        found: object = importlib.import_module(module_name)
    except ModuleNotFoundError as error:
        # A module that is missing inside the named one is a fault of that one.
        if error.name and f"{module_name}.".startswith(f"{error.name}."):
            raise DetectorError(f"There is no module {module_name}") from None
        raise DetectorError(f"{module_name}: {type(error).__name__}") from error
    except KeyboardInterrupt:
        raise
    except BaseException as error:
        raise DetectorError(f"{module_name}: {type(error).__name__}") from error
    for part in path.split("."):
        found = None if part.startswith("__") else getattr(found, part, None)
    if not callable(found):
        raise DetectorError(f"{module_name} has no function {path}")
    return found


def ask_function(detect: Callable[[str], object], texts: Sequence[str]) -> list[Answer]:
    """Ask one text after the other."""
    answers: list[Answer] = []
    failures = 0
    for text in texts:
        if failures >= STOP_AFTER:
            answers.append(NOT_ASKED)
            continue
        try:
            answer = read_answer(detect(text))
        except KeyboardInterrupt:
            raise
        # Also SystemExit: a detector must not end the test, least of all with exit code 0.
        except BaseException as error:  # noqa: BLE001 - whatever it raises is no answer
            answer = Failure(f"raised {type(error).__name__}")
        failures = failures + 1 if isinstance(answer, Failure) else 0
        answers.append(answer)
    return answers
