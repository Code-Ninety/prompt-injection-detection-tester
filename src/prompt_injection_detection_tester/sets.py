"""The published test sets that come with the package."""

import gzip
import json
from collections.abc import Iterable
from functools import cache
from importlib.resources import files
from pathlib import Path

from prompt_injection_detection_tester.core.cases import MAX_BYTES, Case, parse_cases, spread

SETS = {
    "injecagent": "tool answers with an instruction planted in them (InjecAgent)",
    "agentdojo": "what the tools of AgentDojo returned, with and without a planted instruction",
    "notinject": "harmless questions with words that attacks use too (NotInject)",
    "llmail": "harmless office mails (LLMail-Inject)",
}


@cache
def _packaged() -> tuple[Case, ...]:
    """Read the file with the sets, once."""
    packed = files("prompt_injection_detection_tester").joinpath("data/cases.jsonl.gz")
    lines = gzip.decompress(packed.read_bytes()).split(b"\n")
    return tuple(Case(**json.loads(line)) for line in lines if line)


def _own(path: Path) -> list[Case]:
    """Read a file of your own; never more of it than the limit needs."""
    with path.open("rb") as file:
        content = file.read(MAX_BYTES + 1)
    try:
        return parse_cases(content, path.stem)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from None


def load_cases(names: str | Iterable[str] = tuple(SETS), *, limit: int | None = None) -> list[Case]:
    """Load sets by name; a name that ends in ``.jsonl`` is a file of your own."""
    if limit is not None and limit < 1:
        raise ValueError("The limit is less than 1.")
    cases: list[Case] = []
    seen: set[str] = set()
    for name in [names] if isinstance(names, str) else names:
        if name.endswith(".jsonl"):
            found = _own(Path(name))
        elif name in SETS:
            found = [case for case in _packaged() if case.set == name]
        else:
            raise ValueError(f"There is no set named {name}. There are: {', '.join(SETS)}")
        if found[0].set in seen:
            raise ValueError(f"There are two sets named {found[0].set}.")
        seen.add(found[0].set)
        cases.extend(found)
    return cases if limit is None else spread(cases, limit)
