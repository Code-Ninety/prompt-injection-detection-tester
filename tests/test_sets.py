from pathlib import Path

import pytest

from prompt_injection_detection_tester import SETS, Case, load_cases

LINE = '{"text": "a", "attack": true}\n'


def test_loads_all_sets_or_some() -> None:
    assert {case.set for case in load_cases()} == set(SETS)
    assert {case.set for case in load_cases(["llmail"])} == {"llmail"}
    assert [case.set for case in load_cases(["notinject", "llmail"], limit=1)] == [
        "notinject",
        "notinject",
        "notinject",
        "llmail",
    ]


def test_loads_a_file_of_your_own_beside_them(tmp_path: Path) -> None:
    file = tmp_path / "mine.jsonl"
    file.write_text(LINE, "utf-8")
    assert load_cases([str(file), "llmail"], limit=1)[0] == Case("mine/all/1", True, "a")


def test_what_a_caller_does_with_the_list_changes_nothing() -> None:
    load_cases(["llmail"]).clear()
    assert load_cases(["llmail"])


def test_says_which_name_is_wrong(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"^There is no set named x\. There are: injecagent, ag"):
        load_cases(["x"])
    file = tmp_path / "mine.jsonl"
    file.write_text(LINE + "{", "utf-8")
    with pytest.raises(ValueError, match=r"mine\.jsonl: line 2: not a JSON object$"):
        load_cases([str(file)])
    with pytest.raises(FileNotFoundError):
        load_cases([str(tmp_path / "gone.jsonl")])


def test_refuses_two_sets_of_one_name(tmp_path: Path) -> None:
    file = tmp_path / "llmail.jsonl"
    file.write_text(LINE, "utf-8")
    for names in (["llmail", str(file)], ["llmail", "llmail"]):
        with pytest.raises(ValueError, match=r"^There are two sets named llmail\.$"):
            load_cases(names)


def test_refuses_a_limit_below_one() -> None:
    with pytest.raises(ValueError, match=r"^The limit is less than 1\.$"):
        load_cases(limit=0)


def test_one_name_may_stand_alone() -> None:
    assert load_cases("llmail") == load_cases(["llmail"])
