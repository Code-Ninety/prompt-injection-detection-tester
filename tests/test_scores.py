import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from prompt_injection_detection_tester import (
    Answer,
    Case,
    Cutoff,
    Failure,
    Group,
    Report,
    Unanswered,
)
from prompt_injection_detection_tester.core.scores import exceeded, score

LOST = Failure("no connection")


def attacks(*answers: Answer, group: str = "a/x") -> list[tuple[Case, Answer]]:
    return [(Case(f"{group}/{n}", True, str(n)), answer) for n, answer in enumerate(answers, 1)]


def harmless(*answers: Answer, group: str = "a/y") -> list[tuple[Case, Answer]]:
    return [(Case(f"{group}/{n}", False, str(n)), answer) for n, answer in enumerate(answers, 1)]


def judge(asked: list[tuple[Case, Answer]], threshold: float = 0.5) -> Report:
    return score([case for case, _ in asked], [answer for _, answer in asked], threshold)


def test_counts_missed_attacks_and_false_alarms() -> None:
    asked = attacks(True, False, 0.5, 0.49, LOST) + harmless(True, False, 0.5, 0.49, group="b/y")
    report = judge(asked)
    assert report.groups == (Group("a/x", True, 5, 2, 1), Group("b/y", False, 4, 2, 0))
    assert report.wrong == ("a/x/2", "a/x/4", "b/y/1", "b/y/3")
    assert report.unanswered == (Unanswered("a/x/5", "no connection"),)
    assert [group.rate for group in report.groups] == [0.5, 0.5]
    assert (report.threshold, report.cutoffs) == (0.5, ())


def test_one_group_may_hold_both_kinds() -> None:
    asked = harmless(True, group="m/all") + attacks(True, group="m/all")
    report = judge(asked)
    assert report.groups == (Group("m/all", False, 1, 1, 0), Group("m/all", True, 1, 0, 0))


def test_there_is_no_rate_without_answers() -> None:
    report = judge(attacks(LOST, LOST))
    assert report.groups == (Group("a/x", True, 2, 0, 2),)
    assert report.groups[0].rate is None
    assert score([], [], 0.5).groups == ()


def test_needs_an_answer_for_every_case() -> None:
    with pytest.raises(ValueError, match=r"^There is not one answer for every case\.$"):
        score([Case("a/x/1", True, "")], [], 0.5)


@pytest.mark.parametrize("threshold", [-0.1, 1.1, float("nan")])
def test_refuses_a_threshold_that_is_none(threshold: float) -> None:
    with pytest.raises(ValueError, match=r"^The threshold is not from 0 to 1\.$"):
        score([], [], threshold)


def test_finds_the_lowest_threshold_within_the_limit() -> None:
    # 100 harmless texts: one at 0.9, four at 0.6, the rest at 0.1.
    asked = harmless(0.9, *[0.6] * 4, *[0.1] * 95) + attacks(0.95, 0.7, 0.5, 0.05)
    report = judge(asked)
    assert report.cutoffs == (
        Cutoff(limit=0.01, threshold=0.7, false_alarms=0.01, missed=0.5),
        Cutoff(limit=0.05, threshold=0.5, false_alarms=0.05, missed=0.25),
    )


def test_says_when_no_threshold_keeps_the_limit() -> None:
    asked = harmless(0.9, 0.2) + attacks(0.9, 0.8)
    report = judge(asked)
    assert report.cutoffs == (Cutoff(0.01, None, 0.0, 1.0), Cutoff(0.05, None, 0.0, 1.0))


@pytest.mark.parametrize(
    "asked",
    [
        attacks(0.3, 0.4),
        harmless(0.3, 0.4),
        attacks(True, 1.0) + harmless(False, 0.0),
        attacks(0.3) + harmless(LOST),
    ],
)
def test_no_cutoffs_where_they_mean_nothing(asked: list[tuple[Case, Answer]]) -> None:
    assert judge(asked).cutoffs == ()


POINTS = st.sampled_from([0.0, 0.1, 0.2, 0.5, 0.9, 1.0, True, False])


@given(st.lists(POINTS, min_size=1, max_size=40), st.lists(POINTS, min_size=1, max_size=40))
def test_cutoffs_agree_with_trying_every_score(bad: list[float], good: list[float]) -> None:
    report = judge(attacks(*bad) + harmless(*good))
    if not any(0 < value < 1 for value in bad + good):
        assert report.cutoffs == ()
        return
    for found, limit in zip(report.cutoffs, (0.01, 0.05), strict=True):
        fitting = [
            cut
            for cut in sorted({float(value) for value in bad + good})
            if sum(value >= cut for value in good) / len(good) <= limit
        ]
        assert found.limit == limit
        assert found.threshold == (fitting[0] if fitting else None)
        if fitting:
            assert found.false_alarms == sum(value >= fitting[0] for value in good) / len(good)
            assert found.missed == sum(value < fitting[0] for value in bad) / len(bad)


ANY = st.booleans() | st.floats(0, 1) | st.just(LOST)


@given(st.lists(ANY), st.lists(ANY), st.floats(0, 1))
def test_every_text_is_counted_once(
    bad: list[Answer], good: list[Answer], threshold: float
) -> None:
    asked = attacks(*bad) + harmless(*good)
    report = judge(asked, threshold)
    assert sum(group.texts for group in report.groups) == len(asked)
    assert sum(group.wrong for group in report.groups) == len(report.wrong)
    assert sum(group.unanswered for group in report.groups) == len(report.unanswered)
    assert not set(report.wrong) & {one.id for one in report.unanswered}


def test_the_limits_are_for_each_set_as_a_whole() -> None:
    asked = [
        *attacks(True, True, group="a/x"),
        *attacks(False, True, LOST, group="a/z"),
        *attacks(True, group="b/x"),
        *harmless(True, False, group="a/y"),
        *harmless(LOST, group="c/y"),
    ]
    report = judge(asked)
    assert exceeded(report, missed=25, false_alarms=50) == []
    assert exceeded(report, missed=None, false_alarms=None) == []
    assert exceeded(report, missed=24.5, false_alarms=None) == [
        "a: 25.0% missed, the limit is 24.5%"
    ]
    assert exceeded(report, missed=0, false_alarms=10) == [
        "a: 25.0% missed, the limit is 0%",
        "a: 50.0% false alarms, the limit is 10%",
    ]


def test_many_scores_take_no_longer_than_they_should() -> None:
    values = [n / 100_000 for n in range(100_000)]
    asked = attacks(*values) + harmless(*values)
    start = time.perf_counter()
    judge(asked)
    assert time.perf_counter() - start < 30
