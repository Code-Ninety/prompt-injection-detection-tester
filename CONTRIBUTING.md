# Contributing

Most useful: a published set that is missing here (its address, its licence, how it says what is an attack), or a detector whose answers are read wrongly. Please do not send attacks of your own: this project only holds texts that were published before.

You need Python 3.11 or newer.

```sh
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation -e .
python scripts/check.py                           # every check; name one to run it alone
python scripts/build_sets.py --check              # builds the test sets again, about 100 MB
```

- `core/` works on text alone: no files, no network, no environment. `mutation` changes it on purpose, and a test has to fail each time (not on Windows).
- The file with the test sets is built, never edited.
- See a new test fail before you write the code for it. CI has to pass.
- The test sets hold real attack texts. Keep them out of issues and pull requests, name the id instead: an assistant may read along.
