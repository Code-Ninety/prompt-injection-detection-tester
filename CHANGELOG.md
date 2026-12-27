# Changelog

## [0.1.0] - 2026-12-27

First version.

- Tests a prompt injection detector on 2,998 published attacks and 640 harmless texts from InjecAgent, AgentDojo, NotInject and LLMail-Inject.
- The detector can be a Python function, a command or a web address. It answers true, false or a number from 0 to 1.
- Reports missed attacks and false alarms for each group, as text or JSON, with the threshold for 1% and 5% false alarms.
- Reads files of your own, and has limits and exit codes for CI.
- Library for Python with type information.
