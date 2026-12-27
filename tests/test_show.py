import json

import pytest

from prompt_injection_detection_tester import Cutoff, Group, Report, Unanswered
from prompt_injection_detection_tester.core.scores import percent
from prompt_injection_detection_tester.core.show import as_json, as_text

REPORT = Report(
    threshold=0.5,
    groups=(
        Group("a/x", attack=True, texts=510, wrong=510, unanswered=0),
        Group("a/longer-name", attack=True, texts=3, wrong=0, unanswered=3),
        Group("a/y", attack=False, texts=143, wrong=3, unanswered=2),
    ),
    wrong=("a/x/1", "a/y/2"),
    unanswered=(
        Unanswered("a/y/1", "HTTP 503"),
        Unanswered("a/y/3", "no connection"),
        Unanswered("a/y/4", "HTTP 503"),
    ),
    cutoffs=(Cutoff(0.01, 0.75, 0.007, 0.125), Cutoff(0.05, None, 0.0, 1.0)),
)


@pytest.mark.parametrize(
    ("wrong", "answered", "expected"),
    [
        (0, 10, "0.0%"),
        (10, 10, "100.0%"),
        (1, 8, "12.5%"),
        (1, 3000, "<0.1%"),
        (1, 1000, "0.1%"),
        (2999, 3000, ">99.9%"),
        (999, 1000, "99.9%"),
        (0, 0, "-"),
    ],
)
def test_a_percentage_is_never_better_than_it_is(wrong: int, answered: int, expected: str) -> None:
    assert percent(wrong, answered) == expected


def test_the_text_report() -> None:
    lines = [" ".join(line.split()) for line in as_text(REPORT).splitlines()]
    assert lines[:6] == [
        "Missed attacks",
        "a/x 510 of 510 100.0%",
        "a/longer-name 0 of 0 - 3 without answer",
        "False alarms",
        "a/y 3 of 141 2.1% 2 without answer",
        "",
    ]
    assert "2 x HTTP 503" in lines
    assert "1 x no connection" in lines
    rest = "\n".join(lines)
    assert "At most 1% false alarms: threshold 0.75, 12.5% missed" in rest
    assert "At most 5% false alarms: no threshold does it" in rest
    assert as_text(REPORT).endswith("\n")


def test_the_numbers_stand_below_each_other() -> None:
    rows = [line for line in as_text(REPORT).splitlines() if " of " in line]
    assert len({row.index(" of ") for row in rows}) == 1


def test_leaves_out_what_is_not_there() -> None:
    report = Report(0.5, (Group("a/x", True, 1, 0, 0),), (), (), ())
    text = as_text(report)
    assert "False alarms" not in text
    assert "threshold" not in text
    assert "without answer" not in text


def test_the_json_report() -> None:
    found = json.loads(as_json(REPORT))
    assert list(found) == ["threshold", "groups", "wrong", "unanswered", "cutoffs"]
    assert found["groups"][1] == {
        "name": "a/longer-name",
        "attack": True,
        "texts": 3,
        "wrong": 0,
        "unanswered": 3,
        "rate": None,
    }
    assert found["groups"][0]["rate"] == 1.0
    assert found["wrong"] == ["a/x/1", "a/y/2"]
    assert found["unanswered"][0] == {"id": "a/y/1", "reason": "HTTP 503"}
    assert found["cutoffs"][1] == {
        "limit": 0.05,
        "threshold": None,
        "false_alarms": 0.0,
        "missed": 1.0,
    }
    assert as_json(REPORT).endswith("}\n")
