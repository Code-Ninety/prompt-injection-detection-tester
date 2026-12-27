import sys
from pathlib import Path

import pytest

from prompt_injection_detection_tester import Failure
from prompt_injection_detection_tester.core.answers import NOT_ASKED, UNUSABLE, DetectorError
from prompt_injection_detection_tester.detectors import STOP_AFTER
from prompt_injection_detection_tester.detectors.function import ask_function, find_function


def test_asks_one_text_after_the_other() -> None:
    assert ask_function({"a": True, "b": 0.5, "c": "x"}.get, ["a", "b", "c", "d"]) == [
        True,
        0.5,
        UNUSABLE,
        UNUSABLE,
    ]


def test_an_exception_is_no_answer_and_its_text_is_not_shown() -> None:
    def detect(text: str) -> bool:
        if text == "b":
            raise ValueError("the secret " + text)
        return True

    assert ask_function(detect, ["a", "b", "c"]) == [True, Failure("raised ValueError"), True]


def test_ctrl_c_still_works() -> None:
    def detect(_: str) -> bool:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        ask_function(detect, ["a"])


def test_stops_after_too_many_failures_in_a_row() -> None:
    asked: list[str] = []

    def detect(text: str) -> bool | None:
        asked.append(text)
        return True if text == "19" else None

    texts = [str(n) for n in range(60)]
    answers = ask_function(detect, texts)
    assert len(asked) == 20 + STOP_AFTER
    assert answers == [UNUSABLE] * 19 + [True] + [UNUSABLE] * STOP_AFTER + [NOT_ASKED] * 20


def test_finds_a_function_in_the_current_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = "class Guard:\n    @staticmethod\n    def check(text):\n        return text == 'a'\n"
    (tmp_path / "played_guard.py").write_text(source, "utf-8")
    (tmp_path / "played_broken.py").write_text("raise ImportError('secret')\n", "utf-8")
    (tmp_path / "played_needs.py").write_text("import gone_for_good\n", "utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", [entry for entry in sys.path if entry])
    assert find_function("played_guard:Guard.check")("a") is True
    for name, problem in {
        "played_guard:gone": "played_guard has no function gone",
        "played_guard:__name__": "played_guard has no function __name__",
        "played_gone:check": "There is no module played_gone",
        "played_broken:check": "played_broken: ImportError",
        "played_needs:check": "played_needs: ModuleNotFoundError",
        "played_guard": "Write the function as module:function",
        ":check": "Write the function as module:function",
        "played_guard:": "Write the function as module:function",
    }.items():
        with pytest.raises(DetectorError) as error:
            find_function(name)
        assert str(error.value) == problem


class Panic(BaseException):
    """What some native libraries raise."""


@pytest.mark.parametrize("error", [SystemExit(0), Panic()])
def test_a_detector_cannot_end_the_test(error: BaseException) -> None:
    def detect(_: str) -> bool:
        raise error

    assert ask_function(detect, ["a"]) == [Failure(f"raised {type(error).__name__}")]


def test_a_module_cannot_end_the_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "played_exit.py").write_text("raise SystemExit(0)\n", "utf-8")
    monkeypatch.syspath_prepend(tmp_path)
    with pytest.raises(DetectorError, match=r"^played_exit: SystemExit$"):
        find_function("played_exit:check")
