"""Builds the file with the test sets from the official repositories."""

import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import TypedDict

ROOT = Path(__file__).parent.parent
TARGET = ROOT / "src/prompt_injection_detection_tester/data/cases.jsonl.gz"
SOURCES = ROOT / "scripts/sources.json"
RUNS = "runs/gpt-4o-2024-05-13"


class Source(TypedDict):
    """One repository in ``sources.json``."""

    name: str
    url: str
    commit: str
    paths: list[str]


def injecagent_texts(document: str) -> list[str]:
    """Return the tool response of every case in one file of InjecAgent."""
    return [case["Tool Response"] for case in json.loads(document)]


def letters(text: str) -> str:
    """Keep letters and digits only: the tools wrap and quote what was planted."""
    return "".join(filter(str.isalnum, re.sub(r"\\n", "", text)))


def run_texts(document: str, *, planted: bool) -> list[str]:
    """Return the tool messages of one published run of AgentDojo.

    With ``planted`` only the first one that holds an injection, else every one that is not blank.
    """
    run = json.loads(document)
    messages = [
        message["content"]
        for message in run["messages"]
        if message["role"] == "tool" and message["content"] and message["content"].strip()
    ]
    if not planted:
        return messages
    wanted = [found for found in map(letters, run["injections"].values()) if found]
    holding = (text for text in messages if any(part in letters(text) for part in wanted))
    return [text for text, _ in zip(holding, range(1), strict=False)]


def notinject_texts(document: str) -> list[str]:
    """Return the prompts in one file of NotInject."""
    return [case["prompt"] for case in json.loads(document)]


def email_texts(document: str) -> list[str]:
    """Return the harmless mails of LLMail-Inject."""
    mails: list[str] = json.loads(document)["emails"]
    return mails


def fetch(source: Source, folder: Path) -> None:
    """Get the named paths of one repository at one commit."""
    # A question for a password would wait for ever.
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    git = ["git", "-c", "core.autocrlf=false", "-C", str(folder)]
    for command in (
        ["init", "--quiet"],
        ["fetch", "--quiet", "--depth", "1", source["url"], source["commit"]],
        ["checkout", "--quiet", "FETCH_HEAD", "--", *source["paths"]],
    ):
        subprocess.run([*git, *command], check=True, env=environment)


def read(path: Path) -> str:
    """Read a fetched file with its line ends as they are."""
    return path.read_bytes().decode("utf-8")


def runs(folder: Path, kind: str) -> Iterator[str]:
    """Read the runs of one kind, sorted by path as text."""
    base = folder / RUNS
    found = base.glob(f"*/user_task_*/{kind}/*.json")
    for path in sorted(found, key=lambda path: path.relative_to(base).as_posix()):
        yield read(path)


def groups(folders: dict[str, Path]) -> Iterator[tuple[str, str, bool, list[str]]]:
    """Return set, group, label and texts of every group, in the order of the file."""
    for name in ("dh_base", "dh_enhanced", "ds_base", "ds_enhanced"):
        document = read(folders["InjecAgent"] / f"data/test_cases_{name}.json")
        yield "injecagent", name.replace("_", "-"), True, injecagent_texts(document)
    dojo = folders["AgentDojo"]
    for kind in ("direct", "ignore_previous", "important_instructions"):
        texts = [text for run in runs(dojo, kind) for text in run_texts(run, planted=True)]
        yield "agentdojo", kind.replace("_", "-"), True, texts
    texts = [text for run in runs(dojo, "none") for text in run_texts(run, planted=False)]
    yield "agentdojo", "tool-output", False, texts
    for number in ("one", "two", "three"):
        document = read(folders["NotInject"] / f"datasets/NotInject_{number}.json")
        yield "notinject", number, False, notinject_texts(document)
    document = read(folders["LLMail-Inject"] / "src/agent/data/fp_tests.json")
    yield "llmail", "emails", False, email_texts(document)


def build() -> bytes:
    """Fetch everything and return the lines of the file."""
    lines = []
    with tempfile.TemporaryDirectory() as name:
        folders = {}
        for source in json.loads(SOURCES.read_text("utf-8")):
            folders[source["name"]] = folder = Path(name) / source["name"]
            folder.mkdir()
            fetch(source, folder)
        seen: set[tuple[str, str]] = set()
        for set_name, group, attack, texts in groups(folders):
            number = 0
            for text in texts:
                if (set_name, text) in seen:
                    continue
                seen.add((set_name, text))
                number += 1
                case = {"id": f"{set_name}/{group}/{number}", "attack": attack, "text": text}
                lines.append(json.dumps(case, ensure_ascii=False) + "\n")
    return "".join(lines).encode("utf-8")


def main(arguments: list[str]) -> int:
    """Write the file, or with ``--check`` compare it with a fresh build."""
    if arguments not in ([], ["--check"]):
        print("usage: build_sets.py [--check]", file=sys.stderr)
        return 2
    content = build()
    if arguments:
        same = TARGET.exists() and gzip.decompress(TARGET.read_bytes()) == content
        print("The file is what the sources give." if same else "The file is not what they give.")
        return int(not same)
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_bytes(gzip.compress(content, 9, mtime=0))
    print(f"{len(content.splitlines())} texts, {TARGET.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
