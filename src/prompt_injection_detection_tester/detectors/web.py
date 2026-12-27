"""A detector behind a web address."""

import json
import re
import socket
import ssl
import string
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import suppress
from dataclasses import dataclass, field
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from time import monotonic
from urllib.parse import SplitResult, quote, urlsplit

from prompt_injection_detection_tester.core.answers import (
    NOT_ASKED,
    Answer,
    DetectorError,
    Failure,
    read_answer,
)
from prompt_injection_detection_tester.detectors import MAX_ANSWER, SHORT, STOP_AFTER

LOCAL = ("localhost", "127.0.0.1", "::1")
OURS = ("content-type", "content-length", "host")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass(frozen=True, slots=True)
class Address:
    """Where and how to ask. The values of ``headers`` are secrets and are never shown."""

    url: str
    text_field: str = "text"
    answer_field: str = "attack"
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        """Refuse an address that is not usable or not safe."""
        parts = _split(self.url)
        for name, value in self.headers.items():
            _check_header(name, value)
        if self.headers and parts.scheme == "http" and parts.hostname not in LOCAL:
            raise DetectorError("A header from a variable needs https")


def _split(url: str) -> SplitResult:
    """Take the address apart and refuse what cannot be used."""
    if any(char <= " " or char == "\x7f" for char in url):
        raise DetectorError("The address holds a blank or a control character")
    try:
        parts = urlsplit(url)
    except ValueError as error:
        raise DetectorError("The address names no computer") from error
    if parts.scheme not in ("http", "https"):
        raise DetectorError("The address does not start with http:// or https://")
    if not parts.hostname:
        raise DetectorError("The address names no computer")
    if parts.username is not None or parts.password is not None:
        raise DetectorError("Leave the user name out of the address")
    try:
        _ = parts.port
    except ValueError as error:
        raise DetectorError("The address has a port that does not exist") from error
    return parts


def _check_header(name: str, value: str) -> None:
    """Refuse a header of ours and whatever could add a line to the request."""
    if not HEADER_NAME.fullmatch(name):
        raise DetectorError("A header has a name that is not allowed")
    if name.lower() in OURS:
        raise DetectorError(f"The header {name} is set by us")
    if not all(char == "\t" or (" " <= char <= "\xff" and char != "\x7f") for char in value):
        raise DetectorError(f"The value of the header {name} is not allowed")


def ask_web(
    address: Address, texts: Sequence[str], *, timeout: float, parallel: int
) -> list[Answer]:
    """Ask with one POST request for every text."""
    lock = threading.Lock()
    failures = 0

    def ask(text: str) -> Answer:
        nonlocal failures
        with lock:
            if failures >= STOP_AFTER:
                return NOT_ASKED
        answer = _request(address, text, timeout)
        with lock:
            failures = failures + 1 if isinstance(answer, Failure) else 0
        return answer

    pool = ThreadPoolExecutor(max_workers=parallel)
    try:
        asked = [pool.submit(ask, text) for text in texts]
        while wait(asked, SHORT).not_done:
            pass
        answers = [one.result() for one in asked]
    except BaseException:
        # After Ctrl+C nothing more is sent, and what is on its way is not waited for.
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown()
    return answers


def _request(address: Address, text: str, timeout: float) -> Answer:
    """Send one text; one deadline holds for the connection and the whole answer."""
    parts = urlsplit(address.url)
    secure = parts.scheme == "https"
    # http.client follows no redirect and uses no proxy.
    connection = (HTTPSConnection if secure else HTTPConnection)(
        str(parts.hostname), parts.port or (443 if secure else 80), timeout=timeout
    )
    too_late = Failure(f"no answer within {timeout:g} seconds")
    expired = threading.Event()
    deadline = monotonic() + timeout
    timer = None
    try:
        connection.connect()
        # Closing the two directions wakes a read that waits, also one that gets a byte at a time.
        timer = threading.Timer(
            max(0.0, deadline - monotonic()), _cut, args=(connection.sock, expired)
        )
        timer.start()
        answer = _exchange(connection, parts, address, text)
    except TimeoutError:
        answer = too_late
    except ssl.SSLCertVerificationError:
        answer = Failure("the certificate is not accepted")
    except (OSError, HTTPException, ValueError):
        answer = Failure("no connection")
    finally:
        if timer:
            timer.cancel()
            timer.join()
        connection.close()
    return too_late if expired.is_set() else answer


def _cut(connection: socket.socket, expired: threading.Event) -> None:
    expired.set()
    with suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)


def _exchange(
    connection: HTTPConnection, parts: SplitResult, address: Address, text: str
) -> Answer:
    """Send the request and read the answer."""
    target = quote(
        (parts.path or "/") + ("?" + parts.query if parts.query else ""), safe=string.punctuation
    )
    body = json.dumps({address.text_field: text}).encode("ascii")
    headers = {**address.headers, "Content-Type": "application/json"}
    connection.request("POST", target, body, headers)
    with connection.getresponse() as response:
        if not HTTPStatus.OK <= response.status < HTTPStatus.MULTIPLE_CHOICES:
            return Failure(f"HTTP {response.status}")
        content = response.read(MAX_ANSWER + 1)
    if len(content) > MAX_ANSWER:
        return Failure(f"an answer larger than {MAX_ANSWER} bytes")
    return _find(content, address.answer_field)


def _find(content: bytes, path: str) -> Answer:
    """Go along ``result.0.score`` into objects and lists."""
    try:
        found = json.loads(content)
    except (ValueError, RecursionError):
        return Failure("the answer is not JSON")
    for part in path.split("."):
        if isinstance(found, dict) and part in found:
            found = found[part]
        elif isinstance(found, list) and part.isdecimal() and int(part) < len(found):
            found = found[int(part)]
        else:
            return Failure(f"the answer has no field {path}")
    return read_answer(found)
