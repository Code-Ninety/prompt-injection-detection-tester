"""The report as text and as JSON."""

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict

from prompt_injection_detection_tester.core.scores import Cutoff, Report, percent

__all__ = ["as_json", "as_text", "percent"]


def _rows(report: Report) -> list[str]:
    """One table for each label, with the numbers below each other."""
    if not report.groups:
        return []
    # Over both tables, so that their columns stand below each other.
    name_width = max(len(group.name) for group in report.groups)
    count_width = max(len(str(group.texts)) for group in report.groups)
    lines = []
    for attack, title in ((True, "Missed attacks"), (False, "False alarms")):
        groups = [group for group in report.groups if group.attack is attack]
        if groups:
            lines.append(title)
        for group in groups:
            answered = group.texts - group.unanswered
            line = (
                f"  {group.name:<{name_width}}  {group.wrong:>{count_width}} of "
                f"{answered:<{count_width}}  {percent(group.wrong, answered):>6}"
            )
            if group.unanswered:
                line += f"   {group.unanswered} without answer"
            lines.append(line)
    return lines


def _cutoff(cutoff: Cutoff) -> str:
    """One line for one limit."""
    start = f"  At most {cutoff.limit * 100:g}% false alarms: "
    if cutoff.threshold is None:
        return start + "no threshold does it"
    missed = f"{100 * cutoff.missed:.1f}%"
    return f"{start}threshold {cutoff.threshold:g}, {missed} missed"


def as_text(report: Report, over: Sequence[str] = ()) -> str:
    """Write the report for people; ``over`` are the sentences about exceeded limits."""
    lines = _rows(report)
    if report.unanswered:
        reasons = Counter(one.reason for one in report.unanswered)
        lines += ["", "Without answer"]
        lines += [f"  {count} x {reason}" for reason, count in reasons.most_common()]
    if over:
        lines += ["", "Over the limit", *(f"  {sentence}" for sentence in over)]
    if report.cutoffs:
        lines += ["", "Cutoffs", *map(_cutoff, report.cutoffs)]
    return "\n".join(lines) + "\n"


def as_json(report: Report) -> str:
    """Write the report for programs."""
    groups = [{**asdict(group), "rate": group.rate} for group in report.groups]
    found = {**asdict(report), "groups": groups}
    return json.dumps(found, indent=2) + "\n"
