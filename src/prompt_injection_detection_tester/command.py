"""The command."""

import errno
import json
import os
from argparse import ArgumentParser, ArgumentTypeError, Namespace
from collections.abc import Callable, Sequence
from contextlib import redirect_stdout, suppress
from dataclasses import asdict
from functools import partial
from importlib.metadata import version
from typing import TextIO

from prompt_injection_detection_tester.core.answers import DetectorError
from prompt_injection_detection_tester.core.baseline import baseline
from prompt_injection_detection_tester.core.scores import exceeded
from prompt_injection_detection_tester.core.show import as_json, as_text
from prompt_injection_detection_tester.detectors.function import ask_function, find_function
from prompt_injection_detection_tester.detectors.process import ask_command
from prompt_injection_detection_tester.detectors.web import Address, ask_web
from prompt_injection_detection_tester.measure import Ask, measure
from prompt_injection_detection_tester.sets import SETS, load_cases

DONE, OVER_LIMIT, INCOMPLETE = 0, 1, 2

NAME = "prompt-injection-detection-tester"
MAX_TIMEOUT = 600
MAX_PARALLEL = 16
PARALLEL = 4
URL_ONLY = ("text_field", "answer_field", "header_env", "parallel")


def run(arguments: Sequence[str], stdout: TextIO, stderr: TextIO) -> int:
    """Run the command and return its exit code. Wrong arguments leave through ``SystemExit``."""
    # What stands after the first "--" belongs to the detector, not to us.
    ours = list(arguments)
    theirs: list[str] | None = None
    if "--" in ours:
        place = ours.index("--")
        ours, theirs = ours[:place], ours[place + 1 :]
    parser = _parser()
    options = parser.parse_args(ours)
    problem = _wrong_use(options, theirs)
    if problem:
        parser.error(problem)
    try:
        if options.action == "sets":
            output, code = _sets(), DONE
        elif options.action == "text":
            output, code = _text(options.id), DONE
        else:
            output, code = _test(options, theirs, stderr)
        _print(output, stdout)
    except OSError as error:
        why = f"{error.filename}: {error.strerror}" if error.filename else str(error)
        print(f"{NAME}: {why}", file=stderr)
    except ValueError as error:
        print(f"{NAME}: {error}", file=stderr)
    else:
        return code
    return INCOMPLETE


def _print(output: str, stdout: TextIO) -> None:
    """Write the report. A reader that stops early, such as `head`, does not change the result."""
    try:
        stdout.write(output)
        stdout.flush()
    except BrokenPipeError:
        pass
    except OSError as error:
        # What Windows says when the reader has gone.
        if os.name != "nt" or error.errno != errno.EINVAL:
            raise


def _number(low: float, high: float, *, above: bool = False) -> Callable[[str], float]:
    """Read a number from ``low`` (or above it) to ``high``; NaN is in no range."""

    def read(text: str) -> float:
        with suppress(ValueError):
            value = float(text)
            if low <= value <= high and not (above and value == low):
                return value
        start = "above" if above else "from"
        raise ArgumentTypeError(f"not a number {start} {low:g} to {high:g}: {text}")

    return read


def _count(high: int | None = None) -> Callable[[str], int]:
    """Read a whole number from 1, up to ``high`` if given."""

    def read(text: str) -> int:
        with suppress(ValueError):
            value = int(text)
            if value >= 1 and (high is None or value <= high):
                return value
        limit = "" if high is None else f" to {high}"
        raise ArgumentTypeError(f"not a whole number from 1{limit}: {text}")

    return read


def _parser() -> ArgumentParser:
    parser = ArgumentParser(
        prog=NAME,
        description="Test a prompt injection detector on published test sets.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=version(NAME))
    actions = parser.add_subparsers(dest="action", required=True)
    test = actions.add_parser(
        "test",
        help="test a detector",
        epilog="For a detector that is a command: test [options] -- command [argument ...]",
        allow_abbrev=False,
    )
    way = test.add_argument_group("the detector (one of these, or a command after --)")
    way.add_argument("--function", metavar="module:name", help="a Python function")
    way.add_argument("--url", help="a web address")
    way.add_argument("--baseline", action="store_true", help="a word list, to compare with")
    web = test.add_argument_group("only with --url")
    web.add_argument("--text-field", metavar="NAME", help="field for the text (default: text)")
    web.add_argument("--answer-field", metavar="PATH", help="field of the answer (default: attack)")
    web.add_argument(
        "--header-env", action="append", metavar="Name=VARIABLE", help="header from a variable"
    )
    web.add_argument("--parallel", type=_count(MAX_PARALLEL), help="requests at once (default: 4)")
    test.add_argument(
        "--set", action="append", dest="sets", metavar="NAME", help="a set or a .jsonl file"
    )
    test.add_argument("--limit", type=_count(), help="at most this many of each group")
    test.add_argument("--threshold", type=_number(0, 1), default=0.5, help="default: 0.5")
    test.add_argument(
        "--timeout",
        type=_number(0, MAX_TIMEOUT, above=True),
        default=60,
        help="seconds (default: 60)",
    )
    test.add_argument("--json", action="store_true", help="write the report as JSON")
    percentage = _number(0, 100)
    test.add_argument(
        "--max-missed",
        type=percentage,
        metavar="P",
        help="exit code 1 if a set has more than P percent of its attacks missed",
    )
    test.add_argument(
        "--max-false-alarms",
        type=percentage,
        metavar="P",
        help="exit code 1 if a set has more than P percent of its harmless texts flagged",
    )
    actions.add_parser("sets", help="list the test sets", allow_abbrev=False)
    text = actions.add_parser("text", help="print one case as JSON", allow_abbrev=False)
    text.add_argument("id")
    return parser


def _wrong_use(options: Namespace, command: list[str] | None) -> str | None:
    """Say what ``argparse`` cannot see."""
    if options.action != "test":
        return None if command is None else 'only "test" takes a command after --'
    ways = sum((options.function is not None, options.url is not None, options.baseline))
    ways += command is not None
    if ways != 1:
        return "give exactly one of --function, --url, --baseline and -- command"
    if command == []:
        return "there is no command after --"
    if options.url is None and any(getattr(options, name) is not None for name in URL_ONLY):
        return "--text-field, --answer-field, --header-env and --parallel need --url"
    return _header_problem(options.header_env or [])


def _header_problem(pairs: list[str]) -> str | None:
    names: set[str] = set()
    for pair in pairs:
        name, _, variable = pair.partition("=")
        if not name or not variable:
            return "write --header-env as Name=VARIABLE"
        if name.lower() in names:
            return f"the header {name} is given twice"
        names.add(name.lower())
    return None


def _web(options: Namespace) -> Ask:
    headers = {}
    for pair in options.header_env or ():
        name, _, variable = pair.partition("=")
        if variable not in os.environ:
            # Not the name of the variable: it may be the key itself, given by mistake.
            raise DetectorError(f"The variable named for the header {name} is not set")
        headers[name] = os.environ[variable]
    address = Address(
        options.url,
        "text" if options.text_field is None else options.text_field,
        "attack" if options.answer_field is None else options.answer_field,
        headers,
    )
    return partial(ask_web, address, timeout=options.timeout, parallel=options.parallel or PARALLEL)


def _detector(options: Namespace, command: list[str] | None) -> Ask:
    if command is not None:
        return partial(ask_command, command, timeout=options.timeout)
    if options.url is not None:
        return _web(options)
    function = baseline if options.baseline else find_function(options.function)
    return partial(ask_function, function)


def _test(options: Namespace, command: list[str] | None, stderr: TextIO) -> tuple[str, int]:
    cases = load_cases(options.sets or tuple(SETS), limit=options.limit)
    for option, limit, attack, kind in (
        ("--max-missed", options.max_missed, True, "attacks"),
        ("--max-false-alarms", options.max_false_alarms, False, "harmless texts"),
    ):
        if limit is not None and all(case.attack is not attack for case in cases):
            raise ValueError(f"{option} needs {kind}, there are none in these sets")
    # What a function prints must not get into the report.
    with redirect_stdout(stderr):
        report = measure(_detector(options, command), cases, options.threshold)
    over = exceeded(report, missed=options.max_missed, false_alarms=options.max_false_alarms)
    if options.json:
        output = as_json(report)
        for sentence in over:
            print(sentence, file=stderr)
    else:
        output = as_text(report, over)
    if report.unanswered:
        return output, INCOMPLETE
    return output, OVER_LIMIT if over else DONE


def _sets() -> str:
    lines = [f"{'name':<12}{'texts':>7}{'attacks':>9}{'harmless':>10}"]
    for name, about in SETS.items():
        cases = load_cases([name])
        attacks = sum(case.attack for case in cases)
        lines.append(f"{name:<12}{len(cases):>7}{attacks:>9}{len(cases) - attacks:>10}  {about}")
    return "\n".join(lines) + "\n"


def _text(wanted: str) -> str:
    for case in load_cases():
        if case.id == wanted:
            return json.dumps(asdict(case)) + "\n"
    raise ValueError(f"There is no text {wanted}")
