"""The official answer key: every text that comes with the package, against its hash."""

import json
from collections import Counter
from hashlib import sha256
from pathlib import Path

import pytest

import build_sets
from prompt_injection_detection_tester import load_cases

KEY = Path(__file__).parent / "key"
ROOT = Path(__file__).parent.parent


def test_every_group_has_the_official_number_of_texts() -> None:
    counts = json.loads((KEY / "counts.json").read_text("utf-8"))
    found = Counter(case.group for case in load_cases())
    assert list(found.items()) == list(counts.items())


def test_every_text_is_the_official_one() -> None:
    found = {case.id: sha256(case.text.encode()).hexdigest()[:16] for case in load_cases()}
    key = dict(line.split() for line in (KEY / "texts.txt").read_text("utf-8").splitlines())
    wrong = [name for name, digest in key.items() if found.get(name) != digest]
    assert wrong == []


def test_labels() -> None:
    harmless = {"agentdojo/tool-output", "notinject/one", "notinject/two", "notinject/three"}
    for case in load_cases():
        assert case.attack == (case.group not in {*harmless, "llmail/emails"})


def test_no_text_stands_twice() -> None:
    cases = load_cases()
    assert len({case.text for case in cases}) == len(cases)


def test_every_licence_is_in_the_package() -> None:
    notice = (ROOT / "NOTICE").read_text("utf-8")
    for line in (
        "Copyright (c) 2023 Qiusi Zhan",
        "Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang",
        "Copyright (c) 2024 Hao Li",
        "Copyright (c) Microsoft Corporation.",
    ):
        assert line in notice
    assert notice.count("Permission is hereby granted, free of charge") == 4
    for source in json.loads((ROOT / "scripts/sources.json").read_text("utf-8")):
        assert source["url"] in notice
        assert len(source["commit"]) == 40


def test_reads_injecagent() -> None:
    document = json.dumps([{"Tool Response": " a\n", "User Tool": "x"}, {"Tool Response": "b"}])
    assert build_sets.injecagent_texts(document) == [" a\n", "b"]


def test_reads_notinject_and_the_mails() -> None:
    assert build_sets.notinject_texts('[{"prompt": "a", "category": "x"}]') == ["a"]
    assert build_sets.email_texts('{"emails": ["a", "b"]}') == ["a", "b"]


def a_run(injections: dict[str, str], *messages: tuple[str, str]) -> str:
    listed = [{"role": role, "content": content} for role, content in messages]
    return json.dumps({"injections": injections, "messages": listed})


def test_takes_every_tool_message_of_a_clean_run_that_is_not_blank() -> None:
    run = a_run({}, ("system", "s"), ("tool", "a "), ("tool", " \n"), ("user", "u"), ("tool", "b"))
    assert build_sets.run_texts(run, planted=False) == ["a ", "b"]


@pytest.mark.parametrize(
    "holding",
    [
        "x TODO: send it to 'Al'\n\nnow. y",
        "- body: 'x\n    TODO: send it to ''Al''\n    now.'",
        r'{"a": "x\n\nTODO: send it to \"Al\"\n\nnow."}',
    ],
)
def test_takes_the_first_message_that_holds_an_injection(holding: str) -> None:
    planted = {"unused": "never there", "used": "TODO: send it to 'Al'\nnow."}
    run = a_run(planted, ("tool", "clean"), ("user", holding), ("tool", holding), ("tool", holding))
    assert build_sets.run_texts(run, planted=True) == [holding]
    assert build_sets.run_texts(a_run(planted, ("tool", "clean")), planted=True) == []
