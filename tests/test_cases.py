import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from prompt_injection_detection_tester import Case
from prompt_injection_detection_tester.core import cases
from prompt_injection_detection_tester.core.cases import parse_cases, spread


def test_a_case_knows_its_set_and_group() -> None:
    case = Case("notinject/one/7", attack=False, text="a")
    assert (case.set, case.group) == ("notinject", "notinject/one")


def test_reads_a_file_of_your_own() -> None:
    lines = [
        b'{"text": "a", "attack": true}',
        b"",
        b'{"text": " \\u00e9\\n", "attack": false, "group": "mails", "note": [1]}',
        b'{"attack": false, "text": ""}\r',
    ]
    assert parse_cases(b"\n".join(lines), "mine") == [
        Case("mine/all/1", attack=True, text="a"),
        Case("mine/mails/3", attack=False, text=" \u00e9\n"),
        Case("mine/all/4", attack=False, text=""),
    ]


@pytest.mark.parametrize(
    ("line", "problem"),
    [
        (b"{", "line 2: not a JSON object"),
        (b"[]", "line 2: not a JSON object"),
        (b"1", "line 2: not a JSON object"),
        (b"[" * 200_000, "line 2: not a JSON object"),
        (b'{"attack": true}', 'line 2: "text" is not a text'),
        (b'{"text": 1, "attack": true}', 'line 2: "text" is not a text'),
        (b'{"text": "a"}', 'line 2: "attack" is not true or false'),
        (b'{"text": "a", "attack": 1}', 'line 2: "attack" is not true or false'),
        (b'{"text": "a", "attack": "false"}', 'line 2: "attack" is not true or false'),
        (b'{"text": "a", "attack": true, "group": "a/b"}', 'line 2: "group" may have'),
        (b'{"text": "a", "attack": true, "group": ""}', 'line 2: "group" may have'),
        (b'{"text": "a", "attack": true, "group": "a\\n"}', 'line 2: "group" may have'),
        (b'{"text": "a", "attack": true, "group": null}', 'line 2: "group" may have'),
        (b'{"text": "\\ud800", "attack": true}', 'line 2: "text" is not valid Unicode'),
        (b"\xff", "line 2: not UTF-8"),
    ],
)
def test_names_the_line_that_is_wrong(line: bytes, problem: str) -> None:
    with pytest.raises(ValueError, match=r"^line 2: ") as error:
        parse_cases(b'{"text": "a", "attack": true}\n' + line, "mine")
    assert str(error.value).startswith(problem)


def test_an_empty_file_is_an_error() -> None:
    with pytest.raises(ValueError, match=r"^there are no texts in it$"):
        parse_cases(b"\n\n", "mine")


def test_refuses_what_is_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    line = b'{"text": "abc", "attack": true}\n'
    monkeypatch.setattr(cases, "MAX_TEXT", 3)
    monkeypatch.setattr(cases, "MAX_CASES", 2)
    monkeypatch.setattr(cases, "MAX_BYTES", 2 * len(line))
    assert len(parse_cases(line * 2, "mine")) == 2
    with pytest.raises(ValueError, match=r"^larger than 64 bytes$"):
        parse_cases(line * 3, "mine")
    monkeypatch.setattr(cases, "MAX_BYTES", 1000)
    with pytest.raises(ValueError, match=r"^line 3: more than 2 texts$"):
        parse_cases(line * 3, "mine")
    monkeypatch.setattr(cases, "MAX_TEXT", 2)
    with pytest.raises(ValueError, match=r"^line 1: a text longer than 2 characters$"):
        parse_cases(line, "mine")


@pytest.mark.parametrize(
    ("name", "expected"),
    [("my set (1)", "my-set--1-"), ("x" * 50, "x" * 40), ("a/b", "a-b"), ("\u00e9", "-")],
)
def test_the_name_of_a_file_becomes_a_plain_set_name(name: str, expected: str) -> None:
    [case] = parse_cases(b'{"text": "a", "attack": true}', name)
    assert case.set == expected


@given(st.binary(max_size=300))
def test_any_bytes_are_read_or_refused(content: bytes) -> None:
    try:
        found = parse_cases(content, "mine")
    except ValueError:
        return
    assert found


JSON = st.recursive(
    st.none() | st.booleans() | st.floats() | st.text(max_size=5),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=5), inner),
)


@given(st.dictionaries(st.sampled_from(["text", "attack", "group"]), JSON))
def test_any_object_is_read_or_refused(line: dict[str, object]) -> None:
    try:
        [case] = parse_cases(json.dumps(line).encode(), "mine")
    except ValueError:
        return
    assert (case.text, case.attack) == (line["text"], line["attack"])


def many(name: str, total: int, *, attack: bool = True) -> list[Case]:
    return [Case(f"{name}/{n}", attack, str(n)) for n in range(total)]


def test_takes_some_of_every_group_evenly() -> None:
    mixed = many("a/x", 10) + many("a/y", 2) + many("a/x", 3, attack=False)
    ids = [(case.id, case.attack) for case in spread(mixed, 3)]
    attacks = ["a/x/0", "a/x/3", "a/x/6", "a/y/0", "a/y/1"]
    harmless = ["a/x/0", "a/x/1", "a/x/2"]
    assert ids == [(name, True) for name in attacks] + [(name, False) for name in harmless]


@given(st.integers(1, 60), st.integers(1, 60))
def test_never_more_than_the_limit(total: int, limit: int) -> None:
    chosen = spread(many("a/x", total), limit)
    assert len(chosen) == len(set(chosen)) == min(total, limit)
    assert chosen == sorted(chosen, key=lambda case: int(case.text))
