"""Builds the file with the test sets from the official repositories."""

import sys


def injecagent_texts(document: str) -> list[str]:
    """Return the tool response of every case in one file of InjecAgent."""
    raise NotImplementedError


def run_texts(document: str, *, planted: bool) -> list[str]:
    """Return the tool messages of one published run of AgentDojo.

    With ``planted`` only the first one that holds an injection, else every one that is not blank.
    """
    raise NotImplementedError


def notinject_texts(document: str) -> list[str]:
    """Return the prompts in one file of NotInject."""
    raise NotImplementedError


def email_texts(document: str) -> list[str]:
    """Return the harmless mails of LLMail-Inject."""
    raise NotImplementedError


def main(arguments: list[str]) -> int:
    """Write the file, or with ``--check`` compare it with a fresh build."""
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
