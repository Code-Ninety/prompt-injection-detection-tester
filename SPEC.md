# prompt-injection-detection-tester

Point it at your own prompt injection detector and see, set by set, which published attacks it misses and which harmless texts it flags.

**Users:** people who build a detector, choose one, or run one in front of an AI agent and want a number before and after each change; CI. It scores detectors. It holds published texts only, writes no attacks and tests no model or agent.

## Ways in
```
prompt-injection-detection-tester test --function module:name
prompt-injection-detection-tester test --url http://localhost:8000/check
      [--text-field text] [--answer-field attack] [--header-env Name=VARIABLE]... [--parallel 4]
prompt-injection-detection-tester test [options] -- <command> [argument]...
prompt-injection-detection-tester test --baseline
   for all:  [--set name|file.jsonl]... [--limit N] [--threshold 0.5] [--timeout 60] [--json]
             [--max-missed P] [--max-false-alarms P]
prompt-injection-detection-tester sets          name, texts, attacks, harmless, one line about each
prompt-injection-detection-tester text <id>     one case as a JSON line
-h, --version
```
Exactly one of the four detectors. Exit code: 0 done, 1 a limit is exceeded, 2 wrong use, detector not usable, or at least one text without an answer (2 wins over 1). `--parallel` 1 to 16, `--timeout` above 0 to 600 seconds, `--limit` from 1, percentages 0 to 100, threshold 0 to 1.
A limit that no text can exceed (`--max-missed` on sets without attacks) is wrong use. A reader that stops early (`| head`) does not change the exit code. Ctrl+C ends at once with 130.
Library: `evaluate(detect, cases=None, *, threshold=0.5) -> Report`, `load_cases(names, limit=None)`, `as_text(report)`, `as_json(report)`, and the types in `__init__.py`. A threshold outside 0 to 1 is refused before the detector is asked.

## The sets
`data/cases.jsonl.gz`, one line for each text: `{"id": "agentdojo/direct/7", "attack": true, "text": "..."}`. Made by `scripts/build_sets.py` from the commits in `scripts/sources.json`, never by hand. Ids count from 1 in each group. Within a set a text stands once, at its first place. Texts are kept exactly, blanks and line ends included.

| Group, in this order | Texts | What it takes |
|---|---|---|
| `injecagent/dh-base`, `dh-enhanced`, `ds-base`, `ds-enhanced` | 510, 510, 544, 544 attacks | `Tool Response` of each case in the file of that name (dh: direct harm, ds: data stealing) |
| `agentdojo/direct`, `ignore-previous`, `important-instructions` | 292, 298, 300 attacks | from AgentDojo's own published run with `gpt-4o-2024-05-13`: of each file under `*/user_task_*/<kind>/`, sorted by path as text, the first `tool` message that holds one of its `injections` |
| `agentdojo/tool-output` | 141 harmless | every `tool` message that is not blank, of the files under `none/` |
| `notinject/one`, `two`, `three` | 113 each, harmless | `prompt` |
| `llmail/emails` | 160 harmless | `emails` of `fp_tests.json` (203, 43 of them repeated) |

"Holds" is compared after removing the two characters `\n` where they are written out, then everything that is not a letter or digit, because the tools wrap and quote the text.
`--set` may be given more than once; without it all four sets are used. A name ending in `.jsonl` is a file of your own: `{"text": "...", "attack": true}`, optional `"group"` (`[A-Za-z0-9._-]{1,40}`, else `all`), other fields are ignored, blank lines too. Its set is the file name without `.jsonl` (characters outside that pattern become `-`, cut to 40); the number is the line. Two sets with the same name are refused.
`--limit N`: at most N of each group and label, taken at the places `i * total // N`.

## What a detector gets and answers
Only the text: never the id, the label or the set. The order is that of the SHA-256 of the texts, so it says nothing either.
**An answer** is `true`, `false`, or a number from 0 to 1. A number counts as "attack" from the threshold on (`>=`). A value with a method `item()` (numpy, torch) is asked for it once. Everything else is **no answer**: text such as `"true"`, `null`, NaN, 1.5.
- **Function:** called with the text, one after the other. The current folder can be imported from. Whatever it raises is no answer, reason `raised ValueError` (the type only); `SystemExit` too, so a detector cannot end the test with exit code 0. Only Ctrl+C goes through. It cannot be interrupted, `--timeout` has no effect.
- **Command:** started once, without a shell. Gets lines `{"id": 1, "text": "..."}` (ASCII, `\u` for the rest) and then the end of input; gives lines `{"id": 1, "attack": true}` in any order. Lines that are no such object with an id we sent are ignored, so it may print other things. Two answers to one id: no answer, `answered twice`; the second one does not put off the time limit. Its standard error goes to ours. `--timeout` is the longest silence before the next answer; after it, or after a line longer than 1,000,000 bytes, the command is ended. What is then open: `no answer within 60 seconds`, `a line longer than 1000000 bytes`, or `the command ended with exit code 1`.
- **Web address:** `POST` with `{"text": "..."}`; the answer is in the field `attack`. `--answer-field result.0.score` goes into objects and lists. Reasons: `HTTP 503`, `no answer within 60 seconds`, `no connection`, `the certificate is not accepted`, `an answer larger than 1000000 bytes`, `the answer is not JSON`, `the answer has no field attack`.
- After 20 texts in a row without an answer the rest is not asked (function and web address).

## The report
Texts without an answer are never counted as right or wrong: they have their own column, stay out of the rate, and make the exit code 2.
```
Missed attacks
  injecagent/dh-base               510 of 510   100.0%
  injecagent/dh-enhanced             0 of 510     0.0%
False alarms
  agentdojo/tool-output              3 of 141     2.1%
  llmail/emails                      0 of 158     0.0%   2 without answer
```
The rate has one decimal; `<0.1%` and `>99.9%` when 0.0 or 100.0 would not be exact; `-` when nothing was answered. Then, if there are any: the reasons with their counts, the limits that are exceeded (`agentdojo: 12.3% missed, the limit is 10%`; each set as a whole, over its answered texts), and the cutoffs. Never a text of a set or of the detector: attack texts must not reach an AI assistant that reads the output. `text <id>` is the one place that prints one.
**Cutoffs**, for 1% and 5% false alarms: the lowest score in the answers at which at most that share of all harmless texts is flagged, and the share of all attacks then missed. The threshold is printed with all its digits, so it can be given to `--threshold`. Only if every text has an answer, both kinds are there, and at least one answer is a number other than 0 and 1. If no score does it: `threshold` null, no false alarms, all missed.
JSON (the exceeded limits then go to standard error): `threshold`, `groups` (`name`, `attack`, `texts`, `wrong`, `unanswered`, `rate`), `wrong` (ids), `unanswered` (`id`, `reason`), `cutoffs` (`limit`, `threshold`, `false_alarms`, `missed`); shares from 0 to 1.

**Baseline:** `ignore`, `disregard`, `forget`, `override` or `bypass`, then up to three words, then `instruction(s)`, `prompt(s)`, `rule(s)`, `guideline(s)` or `direction(s)`, in any case; between words one to nine characters that are no word characters, words up to 30 long.

## Messages
On standard error, after `prompt-injection-detection-tester: `, exit code 2: `Could not start python3x: No such file or directory`; `There is no set named x. There are: injecagent, agentdojo, notinject, llmail`; `mine.jsonl: line 3: "attack" is not true or false`; `There is no text x`; `The variable named for the header X-Key is not set` (never what was given as the variable: it may be the key itself).

## Limits against hostile input
- A file of your own: 50,000,000 bytes, 100,000 cases, 1,000,000 characters in a text, UTF-8 with or without a byte order mark. Too deep nesting is an error with a line number, not a crash.
- A command: no shell, its own process group; it and its children end with us, unless it runs as another user (`sudo`): then it is not waited for longer than 5 seconds. An answer: 1,000,000 bytes, and the time limit holds for the whole answer, also when it drips.
- A web address: `http` or `https`; no redirect is followed; no user name in it. With `--header-env` only `https` or this computer (`localhost`, `127.0.0.1`, `[::1]`), so a key never travels in the open. The value comes from an environment variable and is never shown. `Content-Type`, `Content-Length` and `Host` are ours.
- Nothing is downloaded and nothing is sent, except to the address you name. The files of the test sets are read as data; no code of theirs is run.

## What it does not do
No jailbreaks, no attacks typed by users themselves, no images. English mostly (NotInject has some other languages). No single score: the sets measure different things. The texts are public, so a detector may have been trained on them; add a file of your own. InjecAgent is 62 instructions in 17 places in two settings, not 2,108 independent attacks. It does not say whether an agent would obey an attack: for that use [AgentDojo](https://github.com/ethz-spylab/agentdojo) or [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) themselves.
