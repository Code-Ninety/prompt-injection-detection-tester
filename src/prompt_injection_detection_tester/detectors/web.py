"""A detector behind a web address."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from prompt_injection_detection_tester.core.answers import Answer


@dataclass(frozen=True, slots=True)
class Address:
    """Where and how to ask. The values of ``headers`` are secrets and are never shown."""

    url: str
    text_field: str = "text"
    answer_field: str = "attack"
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        """Refuse an address that is not usable or not safe."""
        raise NotImplementedError


def ask_web(
    address: Address, texts: Sequence[str], *, timeout: float, parallel: int
) -> list[Answer]:
    """Ask with one POST request for every text."""
    raise NotImplementedError
