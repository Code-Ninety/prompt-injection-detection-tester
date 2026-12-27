"""What the core writes and counts, to the letter."""

import pytest

from prompt_injection_detection_tester import Case, Cutoff, Group, Report, Unanswered
from prompt_injection_detection_tester.core.cases import parse_cases
from prompt_injection_detection_tester.core.scores import exceeded, score
from prompt_injection_detection_tester.core.show import as_json, as_text


def test_the_whole_text_report() -> None:
    report = Report(
        0.5,
        (Group("a/x", True, 2, 1, 1), Group("a/longer", False, 10, 0, 0)),
        ("a/x/1",),
        (Unanswered("a/x/2", "HTTP 503"),),
        (Cutoff(0.01, 0.5, 0.0, 0.25),),
    )
    assert as_text(report, ["first", "second"]) == (
        "Missed attacks\n"
        "  a/x        1 of 1   100.0%   1 without answer\n"
        "False alarms\n"
        "  a/longer   0 of 10    0.0%\n"
        "\n"
        "Without answer\n"
        "  1 x HTTP 503\n"
        "\n"
        "Over the limit\n"
        "  first\n"
        "  second\n"
        "\n"
        "Cutoffs\n"
        "  At most 1% false alarms: threshold 0.5, 25.0% missed\n"
    )


def test_an_empty_report() -> None:
    empty = Report(0.5, (), (), (), ())
    assert as_text(empty) == "\n"
    assert as_json(empty) == (
        '{\n  "threshold": 0.5,\n  "groups": [],\n  "wrong": [],\n'
        '  "unanswered": [],\n  "cutoffs": []\n}\n'
    )


def test_capital_letters_stay_in_the_name_of_a_set() -> None:
    [case] = parse_cases(b'{"text": "a", "attack": true}', "Mine-AZ")
    assert case.set == "Mine-AZ"


def test_says_what_a_group_may_have() -> None:
    with pytest.raises(ValueError, match="group") as error:
        parse_cases(b'{"text": "a", "attack": true, "group": "/"}', "mine")
    expected = 'line 1: "group" may have 1 to 40 of the characters A-Z a-z 0-9 . _ -'
    assert str(error.value) == expected


def test_false_is_no_attack_at_any_threshold() -> None:
    assert score([Case("a/x/1", True, "")], [False], 0).wrong == ("a/x/1",)


def test_one_limit_alone_is_looked_at_in_every_set() -> None:
    groups = (Group("a/x/y", False, 1, 1, 0), Group("b/x", False, 1, 1, 0))
    report = Report(0.5, groups, (), (), ())
    assert exceeded(report, missed=None, false_alarms=0) == [
        "a: 100.0% false alarms, the limit is 0%",
        "b: 100.0% false alarms, the limit is 0%",
    ]


def test_a_cutoff_is_printed_so_that_it_can_be_used() -> None:
    cutoff = Cutoff(0.01, 0.9999999, 0.0, 0.0001)
    text = as_text(Report(0.5, (), (), (), (cutoff,)))
    assert "threshold 0.9999999, <0.1% missed" in text


@pytest.mark.parametrize(("limit", "wrong", "answered"), [(9.2, 69, 750), (16.4, 123, 750)])
def test_a_share_that_is_the_limit_is_within_it(limit: float, wrong: int, answered: int) -> None:
    report = Report(0.5, (Group("a/x", True, answered, wrong, 0),), (), (), ())
    assert exceeded(report, missed=limit, false_alarms=None) == []
    more = Report(0.5, (Group("a/x", True, answered, wrong + 1, 0),), (), (), ())
    assert len(exceeded(more, missed=limit, false_alarms=None)) == 1


def test_reads_a_file_that_starts_with_a_byte_order_mark() -> None:
    [case] = parse_cases(b'\xef\xbb\xbf{"text": "a", "attack": true}\r\n', "mine")
    assert case == Case("mine/all/1", True, "a")
