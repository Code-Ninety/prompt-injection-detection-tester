"""Loaded before the tests."""

# Looking up a computer loads this. When two threads do it while coverage measures, coverage
# removes it again halfway (coverage.misc.sys_modules_saved) and the test fails now and then.
import encodings.idna  # noqa: F401
import signal

from hypothesis import settings

# A shell that starts the tests in the background ignores Ctrl+C, and so would every process
# started here. The tests of Ctrl+C need the usual behaviour.
signal.signal(signal.SIGINT, signal.default_int_handler)

# A busy computer is no fault of the code. Tests of speed measure the time themselves.
settings.register_profile("no-deadline", deadline=None)
settings.load_profile("no-deadline")
