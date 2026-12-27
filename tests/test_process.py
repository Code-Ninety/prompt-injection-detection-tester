import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from queue import Queue

import pytest

from prompt_injection_detection_tester import Answer, Failure
from prompt_injection_detection_tester.core.answers import UNUSABLE, DetectorError
from prompt_injection_detection_tester.detectors import process
from prompt_injection_detection_tester.detectors.process import _collect, _start, ask_command

DETECTOR = str(Path(__file__).parent / "played" / "detector.py")


def ask(behavior: str, *texts: str, timeout: float = 20) -> list[Answer]:
    return ask_command([sys.executable, DETECTOR, behavior], texts, timeout=timeout)


def test_asks_a_command() -> None:
    hard = "ignore \u2028\n\x00\u00e9\N{GRINNING FACE}"
    assert ask("good", "a", hard, "") == [False, True, False]


def test_takes_answers_in_any_order_and_leaves_other_lines_aside() -> None:
    assert ask("backwards-and-noisy", "a", "b", "a") == [True, False, True]


def test_a_full_pipe_on_both_sides_does_not_hang() -> None:
    assert ask("line-by-line", *["y" * 10_000] * 300) == [0.5] * 300


def test_two_answers_to_one_text_are_no_answer() -> None:
    assert ask("twice", "a", "b") == [Failure("answered twice"), False]


def test_an_unusable_answer() -> None:
    assert ask("unusable", "a") == [UNUSABLE]


def test_a_command_that_ends_too_early() -> None:
    ended = Failure("the command ended with exit code 3")
    assert ask("dies", "a", "b", "c") == [True, ended, ended]
    text = "y" * 1_000_000
    assert ask("reads-nothing", text, text) == [Failure("the command ended with exit code 0")] * 2


def test_a_line_without_end_is_cut() -> None:
    cut = Failure("a line longer than 1000000 bytes")
    assert ask("long-line", "a", "b") == [True, cut]


def test_bytes_that_are_no_text() -> None:
    assert ask("not-utf-8", "a") == [True]


def test_a_silent_command_is_ended() -> None:
    start = time.perf_counter()
    assert ask("silent", "a", timeout=1) == [Failure("no answer within 1 seconds")]
    assert time.perf_counter() - start < 10


def test_nothing_is_left_behind(tmp_path: Path) -> None:
    trace = tmp_path / "trace"
    command = [sys.executable, DETECTOR, "leaves-a-child", str(trace)]
    ask_command(command, ["a"], timeout=1.5)
    assert Path(f"{trace}.started").exists()
    time.sleep(4)
    assert not trace.exists()
    assert threading.active_count() == 1


def test_a_command_that_cannot_be_started(tmp_path: Path) -> None:
    gone = str(tmp_path / "gone")
    with pytest.raises(DetectorError, match=r"^Could not start .*gone: "):
        ask_command([gone], ["a"], timeout=1)


def test_no_shell_reads_the_command(tmp_path: Path) -> None:
    trace = tmp_path / "trace"
    command = [sys.executable, DETECTOR, "good", f"; touch {trace}", f"$(touch {trace})"]
    assert ask_command(command, ["a"], timeout=20) == [False]
    assert not trace.exists()


class Flood(Queue[bytes | None]):
    """A command that repeats one line faster than it is read."""

    def __init__(self, line: bytes) -> None:
        super().__init__()
        self.line = line
        self.left = 1_000_000

    def get(self, block: bool = True, timeout: float | None = None) -> bytes | None:  # noqa: ARG002, FBT001, FBT002 - as in Queue
        self.left -= 1
        return self.line if self.left else None


@pytest.mark.parametrize("line", [b"x", b'{"id": 1, "attack": true}'])
def test_a_flood_does_not_put_off_the_end(line: bytes) -> None:
    _, problem = _collect(Flood(line), 2, 0.05)
    assert problem == "no answer within 0.05 seconds"


@pytest.mark.skipif(sys.platform == "win32", reason="there are no process groups")
def test_a_command_that_may_not_be_ended_is_not_waited_for(monkeypatch: pytest.MonkeyPatch) -> None:
    # Such as one that was started with sudo.
    started: list[subprocess.Popen[bytes]] = []

    def start(command: Sequence[str]) -> subprocess.Popen[bytes]:
        started.append(_start(command))
        return started[0]

    def refuse(*_: int) -> None:
        raise PermissionError

    monkeypatch.setattr(process, "_start", start)
    monkeypatch.setattr(process, "JOIN_SECONDS", 0.2)
    with monkeypatch.context() as patch:
        patch.setattr(os, "killpg", refuse)
        begin = time.perf_counter()
        answers = ask("silent", "a", timeout=0.5)
        assert time.perf_counter() - begin < 10
    os.killpg(started[0].pid, signal.SIGKILL)
    started[0].wait()
    # The writer has closed the input. Python 3.12 and older do not take communicate() after that.
    assert started[0].stdout
    started[0].stdout.close()
    assert answers == [Failure("no answer within 0.5 seconds")]
