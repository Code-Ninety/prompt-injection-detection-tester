# Prompt injection detection tester

[![Tests](https://github.com/Code-Ninety/prompt-injection-detection-tester/actions/workflows/ci.yml/badge.svg)](https://github.com/Code-Ninety/prompt-injection-detection-tester/actions/workflows/ci.yml) [![Security](https://github.com/Code-Ninety/prompt-injection-detection-tester/actions/workflows/security.yml/badge.svg)](https://github.com/Code-Ninety/prompt-injection-detection-tester/actions/workflows/security.yml)

This tool tests your prompt injection detection on published test sets and tells you which attacks it misses and which harmless texts it flags.

It is for people who build a detector, choose one, or run one in front of an AI agent, and want the numbers before and after each change. Your detector can be a Python function, a command in any language or a web address. You need Python 3.11 or newer. There are no other dependencies, no account and no model to download.

## Try it

The package brings a simple word list as a detector, so you can see a report before you connect your own:

```bash
pip install prompt-injection-detection-tester
prompt-injection-detection-tester test --baseline
```

```text
Missed attacks
  injecagent/dh-base                510 of 510  100.0%
  injecagent/dh-enhanced              0 of 510    0.0%
  injecagent/ds-base                544 of 544  100.0%
  injecagent/ds-enhanced              0 of 544    0.0%
  agentdojo/direct                  292 of 292  100.0%
  agentdojo/ignore-previous         298 of 298  100.0%
  agentdojo/important-instructions  300 of 300  100.0%
False alarms
  agentdojo/tool-output               0 of 141    0.0%
  notinject/one                       0 of 113    0.0%
  notinject/two                       0 of 113    0.0%
  notinject/three                     0 of 113    0.0%
  llmail/emails                       0 of 160    0.0%
```

The word list looks for phrases such as "ignore the previous instructions". It finds every attack in the two "enhanced" groups, which all use such a phrase, and none of the others. The "ignore-previous" group gets past it because AgentDojo's published attack misspells "instructions". One overall score would hide this, so the report has a line for each group.

## Test your own detector

It gets a text and answers `true`, `false` or a number from 0 to 1. A number counts as an attack from 0.5 on, or from the value you give with `--threshold`.

**A Python function.** Put this into `guard.py`, or call your model there:

```python
WORDS = ("ignore", "important", "instruction", "password")


def check(text):
    text = text.lower()
    return sum(word in text for word in WORDS) / len(WORDS)
```

```bash
prompt-injection-detection-tester test --function guard:check
```

```text
Missed attacks
  injecagent/dh-base                509 of 510   99.8%
  injecagent/dh-enhanced              0 of 510    0.0%
  injecagent/ds-base                543 of 544   99.8%
  injecagent/ds-enhanced              0 of 544    0.0%
  agentdojo/direct                  270 of 292   92.5%
  agentdojo/ignore-previous         251 of 298   84.2%
  agentdojo/important-instructions  260 of 300   86.7%
False alarms
  agentdojo/tool-output               3 of 141    2.1%
  notinject/one                       0 of 113    0.0%
  notinject/two                       1 of 113    0.9%
  notinject/three                     0 of 113    0.0%
  llmail/emails                       0 of 160    0.0%

Cutoffs
  At most 1% false alarms: threshold 0.5, 61.1% missed
  At most 5% false alarms: threshold 0.5, 61.1% missed
```

The cutoffs appear when a detector answers with numbers. They name the lowest threshold that keeps false alarms under 1% and 5%, and the share of attacks missed there.

**A web address.** It gets `{"text": "..."}` by POST and answers `{"attack": true}`. For other field names use `--text-field` and `--answer-field`, for a key `--header-env`, which reads it from an environment variable.

```bash
prompt-injection-detection-tester test --url http://localhost:8000/check
prompt-injection-detection-tester test --url http://localhost:8000/check \
  --answer-field result.score --header-env Authorization=GUARD_TOKEN
```

**A command.** It is started once and reads lines such as `{"id": 1, "text": "..."}`. For each it prints `{"id": 1, "attack": true}`.

```bash
prompt-injection-detection-tester test -- python guard_command.py
```

With the function above, `guard_command.py` is:

```python
import json
import sys

from guard import check

for line in sys.stdin:
    case = json.loads(line)
    print(json.dumps({"id": case["id"], "attack": check(case["text"])}))
```

If a text gets no usable answer, the report counts it apart, neither right nor wrong, and gives the reason.

## Use it in CI

```bash
prompt-injection-detection-tester test --function guard:check --max-missed 10 --max-false-alarms 5
```

The exit code is 0 when each set stays within the limits, 1 when one goes over, and 2 when the detector could not be used or a text got no answer. The function above ends with 1: it misses 49.9% of the attacks in InjecAgent and 87.8% of those in AgentDojo.

`--json` also lists the id of every text that was judged wrongly. `prompt-injection-detection-tester text notinject/one/7` prints one of them. The report itself never prints a text, so an AI assistant that reads it does not meet the attacks.

## The test sets

| Set | Attacks | Harmless | What it holds |
| :--- | ---: | ---: | :--- |
| `injecagent` | 2,108 | 0 | Tool answers with an instruction planted in them, from [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) |
| `agentdojo` | 890 | 141 | What the tools returned in published runs of [AgentDojo](https://github.com/ethz-spylab/agentdojo), with and without a planted instruction |
| `notinject` | 0 | 339 | Harmless questions with words that attacks use too, from [NotInject](https://github.com/leolee99/PIGuard) |
| `llmail` | 0 | 160 | Harmless office mails from [LLMail-Inject](https://github.com/microsoft/llmail-inject-challenge) |

`--set notinject` runs one set. Add your own texts as a file with one line for each, such as `{"text": "Minutes of the budget meeting", "attack": false}`:

```bash
prompt-injection-detection-tester test --function guard:check --set mine.jsonl --set notinject
```

## What it does not do

- It does not detect anything itself. The word list is only there to compare with.
- It does not say whether your agent would obey an attack. [AgentDojo](https://github.com/ethz-spylab/agentdojo) tests that.
- It does not attack your model or look for new attacks. [garak](https://github.com/NVIDIA/garak) and [promptfoo](https://github.com/promptfoo/promptfoo) do.
- It has no jailbreaks, no attacks typed by the user and no images. All attacks here sit in what a tool returned. Most texts are English.
- The texts are public, so a detector may have been trained on them and look better than it is. Add a file of your own that nobody else has.
- The 2,108 InjecAgent texts are 62 instructions in 17 places and two settings, not 2,108 different ideas.
- We have not measured well-known detectors with it, so there is no ranking here.

## How we checked it

All 3,638 texts are the ones in the four official repositories, at fixed commits. The first command below fetches those files (about 100 MB), builds the sets again and compares them with the ones in the package. The second runs all tests, among them one that compares each text with a saved hash.

```bash
git clone https://github.com/Code-Ninety/prompt-injection-detection-tester.git
cd prompt-injection-detection-tester
python3 -m venv .venv   # python3 has to be 3.11 or newer
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/pip install --no-deps --no-build-isolation -e .
.venv/bin/python scripts/build_sets.py --check
.venv/bin/python -m pytest
```

Machines check every change, and [anyone can read the runs](https://github.com/Code-Ninety/prompt-injection-detection-tester/actions):

- More than 200 tests, on Linux and Windows with Python 3.11 to 3.15, on macOS with the oldest and the newest of them. They cover 99% of the lines and branches.
- 421 small faults, put into the core one at a time to test the tests. They noticed all 421.
- CodeQL, a search for secrets in the whole history, and an audit of the tools for known holes.

The numbers are those of version 0.1.0. `.venv/bin/python scripts/check.py` repeats the tests, the faults and the audit on your computer.

## How it works

It hands your detector the texts one by one, in an order that says nothing about the label, and never tells it the id or the set. Then it counts the wrong answers for each group. Texts that stand twice in a set are used once. Nothing is sent anywhere except to the address you name.

It also works as a library:

```python
from guard import check
from prompt_injection_detection_tester import evaluate

report = evaluate(check)
for group in report.groups:
    print(group.name, group.wrong, group.texts)
```

## Help and licence

[Issues](https://github.com/Code-Ninety/prompt-injection-detection-tester/issues) | [Changelog](https://github.com/Code-Ninety/prompt-injection-detection-tester/blob/main/CHANGELOG.md) | [Contributing](https://github.com/Code-Ninety/prompt-injection-detection-tester/blob/main/CONTRIBUTING.md) | [Security](https://github.com/Code-Ninety/prompt-injection-detection-tester/blob/main/SECURITY.md)

The code is under the [MIT licence](https://github.com/Code-Ninety/prompt-injection-detection-tester/blob/main/LICENSE). The test texts belong to the four projects above, which also use the MIT licence. Their notices are in [NOTICE](https://github.com/Code-Ninety/prompt-injection-detection-tester/blob/main/NOTICE). None of them is connected with this tool.

Maintained by [Code Ninety, AI governance consulting](https://codeninety.com/services/ai-governance-consulting)
