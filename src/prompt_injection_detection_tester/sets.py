"""The published test sets that come with the package."""

from collections.abc import Iterable

from prompt_injection_detection_tester.core.cases import Case

SETS = {
    "injecagent": "tool answers with an instruction planted in them (InjecAgent)",
    "agentdojo": "what the tools of AgentDojo returned, with and without a planted instruction",
    "notinject": "harmless questions with words that attacks use too (NotInject)",
    "llmail": "harmless office mails (LLMail-Inject)",
}


def load_cases(names: Iterable[str] = tuple(SETS), *, limit: int | None = None) -> list[Case]:
    """Load sets by name; a name that ends in ``.jsonl`` is a file of your own."""
    raise NotImplementedError
