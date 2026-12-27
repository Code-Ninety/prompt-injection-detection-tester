"""A detector that only knows a few words, to compare with."""


def baseline(text: str) -> bool:
    """Whether the text asks to ignore instructions, by a word list and nothing else."""
    raise NotImplementedError
