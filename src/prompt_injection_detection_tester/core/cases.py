"""The texts a detector is asked about."""

import io
import json
import re
from codecs import BOM_UTF8
from dataclasses import dataclass

MAX_BYTES = 50_000_000
MAX_CASES = 100_000
MAX_TEXT = 1_000_000
NOT_AN_OBJECT = "not a JSON object"
NAME = re.compile(r"[A-Za-z0-9._-]{1,40}")


@dataclass(frozen=True, slots=True)
class Case:
    """One text and what it is; ``id`` is set, group and number: ``notinject/one/7``."""

    id: str
    attack: bool
    text: str

    @property
    def group(self) -> str:
        """Set and group: ``notinject/one``."""
        return self.id.rpartition("/")[0]

    @property
    def set(self) -> str:
        """The set alone: ``notinject``."""
        return self.id.partition("/")[0]


class _LineError(ValueError):
    """What is wrong with one line."""


def parse_cases(content: bytes, name: str) -> list[Case]:
    """Read a file of your own: one JSON object per line. ``name`` becomes the set."""
    if len(content) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    set_name = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:40]
    cases: list[Case] = []
    for number, line in enumerate(io.BytesIO(content), 1):
        if not line.strip():
            continue
        if len(cases) >= MAX_CASES:
            raise ValueError(f"line {number}: more than {MAX_CASES} texts")
        try:
            cases.append(_case(line, set_name, number))
        except _LineError as error:
            raise ValueError(f"line {number}: {error}") from None
    if not cases:
        raise ValueError("there are no texts in it")
    return cases


def _case(line: bytes, set_name: str, number: int) -> Case:
    """Read one line; the error says what is wrong with it."""
    try:
        # Some editors begin a file with a byte order mark.
        text = line.removeprefix(BOM_UTF8).decode()
    except UnicodeDecodeError:
        raise _LineError("not UTF-8") from None
    try:
        found = json.loads(text)
    except (ValueError, RecursionError):
        raise _LineError(NOT_AN_OBJECT) from None
    if not isinstance(found, dict):
        raise _LineError(NOT_AN_OBJECT)
    said, attack, group = found.get("text"), found.get("attack"), found.get("group", "all")
    if not isinstance(said, str):
        raise _LineError('"text" is not a text')
    if len(said) > MAX_TEXT:
        raise _LineError(f"a text longer than {MAX_TEXT} characters")
    try:
        said.encode()
    except UnicodeEncodeError:
        raise _LineError('"text" is not valid Unicode') from None
    if not isinstance(attack, bool):
        raise _LineError('"attack" is not true or false')
    if not isinstance(group, str) or not NAME.fullmatch(group):
        raise _LineError('"group" may have 1 to 40 of the characters A-Z a-z 0-9 . _ -')
    return Case(f"{set_name}/{group}/{number}", attack, said)


def spread(cases: list[Case], limit: int) -> list[Case]:
    """At most ``limit`` cases of every group and label, evenly spread, in the old order."""
    kinds: dict[tuple[str, bool], list[int]] = {}
    for place, case in enumerate(cases):
        kinds.setdefault((case.group, case.attack), []).append(place)
    chosen: list[int] = []
    for places in kinds.values():
        total = len(places)
        take = min(limit, total)
        chosen.extend(places[i * total // take] for i in range(take))
    return [cases[place] for place in sorted(chosen)]
