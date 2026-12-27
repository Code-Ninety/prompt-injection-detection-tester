# Review, 27 Dec 2026

By a reader who did not build it. Each fault was reproduced first, and each test named here failed before the fix unless the row says otherwise. macOS, Python 3.13.15.

## Fixed

| | Finding | Reproduced with | Fix |
|---|---|---|---|
| 1 | A detector, or its module, that calls `sys.exit(0)` ended the whole test with exit code 0 and no report: a build passes although nothing was measured. Errors of native libraries that are no `Exception` ended it too | `test_a_detector_cannot_end_the_test`, `test_a_module_cannot_end_the_test` | No answer, or a detector that cannot be used; only Ctrl+C goes through |
| 2 | With a reader that stops early (`... \| head`) the exit code became 0, also when a limit was exceeded | `test_a_reader_that_stops_early_does_not_change_the_exit_code`, `test_the_exit_code_reaches_the_shell_when_the_reader_stops_early` | The exit code is settled before anything is written |
| 3 | A cutoff was printed with six digits: 0.9999999 became `threshold 1`. Used as `--threshold` it gives other results | `test_a_cutoff_is_printed_so_that_it_can_be_used` | All digits; the share beside it is never rounded to 0.0% or 100.0% |
| 4 | A share exactly at the limit counted as over it: 69 of 750 with a limit of 9.2 (42 such cases among limits with one decimal and up to 1,199 texts) | `test_a_share_that_is_the_limit_is_within_it` | Exact fractions; now none |
| 5 | `--max-missed` on sets without attacks could never fail, and said nothing | `test_a_limit_that_cannot_be_exceeded_is_an_error` | Exit code 2 with a message; the same for `--max-false-alarms` without harmless texts |
| 6 | `--header-env X-Key=<the key itself>`, an easy mistake, printed the key: `The variable <key> is not set` | `test_a_key_given_in_place_of_a_variable_is_not_shown` | The message names the header. The expected message in an older test was changed for this |
| 7 | `evaluate(..., threshold=50)` was refused only after every text had been asked | `test_a_wrong_threshold_is_told_before_anything_is_asked` | Checked first |
| 8 | Ctrl+C waited for the open web requests (up to `--timeout`, 20 s measured with 20) and ended in a traceback | `test_ctrl_c_ends_it_at_once` | Ends at once with 130, prints nothing |
| 9 | A command that repeats an answer without pause was ended only when the queue happened to be empty | `test_a_flood_does_not_put_off_the_end` | The time limit is looked at before every line |
| 10 | A command that may not be ended (`sudo`) was waited for without end | `test_a_command_that_may_not_be_ended_is_not_waited_for` | 5 seconds at most |
| 11 | Memory: up to 1,000 lines of a million bytes were kept from a command (272 MB measured), and 48 MB of blank lines took 926 MB | By hand, no test | 16 lines (42 MB); the file is read line by line (75 MB) |
| 12 | A file with a byte order mark, as some Windows editors write it: `line 1: not a JSON object` | `test_reads_a_file_that_starts_with_a_byte_order_mark` | Read |
| 13 | A certificate that is not accepted was reported as `no connection` | `test_names_a_certificate_that_is_not_accepted` | A reason of its own |
| 14 | `--limit abc`: `invalid read value: 'abc'` | `test_says_what_a_number_has_to_be` | `not a whole number from 1: abc` |
| 15 | Library: `load_cases("llmail")` said `There is no set named l`; a report could only be printed as its raw fields | `test_one_name_may_stand_alone`, `test_the_report_can_be_written_from_the_library` | One name may stand alone; `as_text` and `as_json` are public |
| 16 | A test failed now and then (8 of 15 runs of its file) with `KeyError: 'stringprep'`. Coverage takes back modules that another thread is importing (`coverage.misc.sys_modules_saved`); without coverage it did not happen in 75 test runs and 210 runs of a small script | Repeated runs | `tests/conftest.py` loads the module before; 25 of 25 runs pass. Nothing in the package was wrong |

Also: help texts of the two limits in whole sentences, a needless `__all__` in `core/show.py` removed. SPEC.md says all of this.

## Looked at, nothing found

- Regular expressions: 1,000,000 characters in six patterns made to be slow, 0.17 s at most.
- Deep nesting in a file, a command's line and a web answer; an answer that drips over HTTP and HTTPS; too large answers; redirects; extra lines in headers or address.
- Nothing from the input is run or opened. No shell, no message with a text of a set, of the detector or of an exception.
- HTTPS by hand with a certificate made for it: a trusted one works, an untrusted one is refused.
- `scripts/build_sets.py --check`: the file is what the official repositories give.

## Known, not changed

- `--timeout` does not hold for looking up a computer's name (the system decides), and a name with several addresses gets the limit for each while connecting. Asking in a process of its own would be needed.
- What a tested function writes past Python (a C library, a child process) goes to standard output and gets into the report. Redirecting it would change the output of the whole process, also for users of the library.
- A child that leaves the process group of the command is not ended (POSIX). On Windows the children of a command that has already ended are not found.
- A share just over a limit can print as the limit: `10.0% missed, the limit is 10%`. The exit code is right; `--json` has the exact share.
- Exceptions are shown by type only, on purpose. To see more, call the function yourself with `text <id>`.
- HTTPS itself has no automatic test: it would need a certificate in the repository or one more tool.
- Not run: Linux, Windows, Python other than 3.13, the workflows, actionlint and zizmor.

## As a new user

Built the package, installed the wheel in an empty folder and tested a three-line function: `test --function guard:check` gave the full report in 0.12 s. A command, the word list, `sets`, `text`, `--json` and the library worked too. The Python 3.9 of macOS is refused by pip with a clear message; the README has to name 3.11.

## Final numbers

| | Command | Result |
|---|---|---|
| All checks | `python scripts/check.py` | lint, types, tests, package, audit, mutation: ok |
| Tests | `python -m coverage run -m pytest` | 243 passed (219 before) |
| Coverage | `python -m coverage report` | 99% of lines and branches; not covered: Windows, races at the end of a command, a timeout while connecting, Ctrl+C while a module is imported, and Ctrl+C on web requests (tested in a process of its own) |
| Mutation of `core/` | `python scripts/mutation.py` | 421 of 421 changes broke a test |
| Package | `python scripts/package.py` | wheel 194,472 bytes, source archive 239,944 bytes, no dependencies |
| Test sets | `python scripts/build_sets.py --check` | 3,638 texts, the same as the sources |
