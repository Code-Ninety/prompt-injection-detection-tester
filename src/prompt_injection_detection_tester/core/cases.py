"""The texts a detector is asked about."""

from dataclasses import dataclass

MAX_BYTES = 50_000_000
MAX_CASES = 100_000
MAX_TEXT = 1_000_000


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


def parse_cases(content: bytes, name: str) -> list[Case]:
    """Read a file of your own: one JSON object per line. ``name`` becomes the set."""
    raise NotImplementedError


def spread(cases: list[Case], limit: int) -> list[Case]:
    """At most ``limit`` cases of every group and label, evenly spread, in the old order."""
    raise NotImplementedError
