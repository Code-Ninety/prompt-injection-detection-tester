"""Tests a prompt injection detector on published test sets: missed attacks and false alarms."""

from prompt_injection_detection_tester.core.answers import Answer, Failure
from prompt_injection_detection_tester.core.cases import Case
from prompt_injection_detection_tester.core.scores import Cutoff, Group, Report, Unanswered
from prompt_injection_detection_tester.core.show import as_json, as_text
from prompt_injection_detection_tester.measure import evaluate
from prompt_injection_detection_tester.sets import SETS, load_cases

__all__ = [
    "SETS",
    "Answer",
    "Case",
    "Cutoff",
    "Failure",
    "Group",
    "Report",
    "Unanswered",
    "as_json",
    "as_text",
    "evaluate",
    "load_cases",
]
