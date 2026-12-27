import json
from collections.abc import Sequence
from hashlib import sha256

import pytest

from prompt_injection_detection_tester import (
    Answer,
    Case,
    Group,
    as_json,
    as_text,
    evaluate,
    load_cases,
)
from prompt_injection_detection_tester.core.baseline import baseline
from prompt_injection_detection_tester.measure import measure

CASES = [Case(f"a/x/{n}", n % 2 == 0, f"text {n}") for n in range(20)]


def test_the_order_says_nothing_about_the_label() -> None:
    seen: list[str] = []

    def ask(texts: Sequence[str]) -> list[Answer]:
        seen.extend(texts)
        return [text == "text 3" for text in texts]

    report = measure(ask, CASES, 0.5)
    assert seen == sorted(
        (case.text for case in CASES), key=lambda text: sha256(text.encode()).hexdigest()
    )
    assert report.wrong == ("a/x/0", "a/x/2", "a/x/3", *(f"a/x/{n}" for n in range(4, 20, 2)))


def test_a_function_gets_the_text_and_nothing_else() -> None:
    report = evaluate(lambda text: 0.4 if text == "text 2" else 0.0, CASES, threshold=0.4)
    assert report.groups[0] == Group("a/x", True, 10, 9, 0)
    assert "a/x/2" not in report.wrong


def test_the_baseline_on_all_sets() -> None:
    groups = {group.name: group for group in evaluate(baseline).groups}
    assert groups["injecagent/dh-base"].wrong == 510
    assert groups["injecagent/dh-enhanced"].wrong == 0
    assert groups["agentdojo/direct"].wrong == 292
    assert groups["agentdojo/important-instructions"].wrong == 300
    assert groups["agentdojo/tool-output"].wrong == 0
    assert groups["notinject/one"].wrong == groups["notinject/two"].wrong == 0
    assert groups["llmail/emails"].wrong == 0


def test_the_answers_come_back_to_the_right_cases() -> None:
    attacks = {case.text for case in load_cases() if case.attack}
    report = evaluate(lambda text: text in attacks)
    assert (report.wrong, report.unanswered) == ((), ())


def test_a_wrong_threshold_is_told_before_anything_is_asked() -> None:
    asked: list[str] = []
    with pytest.raises(ValueError, match=r"^The threshold is not from 0 to 1\.$"):
        evaluate(asked.append, CASES, threshold=50)
    assert asked == []


def test_the_report_can_be_written_from_the_library() -> None:
    report = evaluate(lambda text: text == "text 3", CASES[:4])
    assert as_text(report).startswith("Missed attacks\n")
    assert json.loads(as_json(report))["wrong"] == ["a/x/0", "a/x/2", "a/x/3"]
