# Third-party material

No third-party datasets, models, or test-app source code are included in this repository.
What is included from others, and what the tool uses at run time:

## Included in the repository

| Item | Where | Licence | Notes |
|---|---|---|---|
| Semgrep PHP rules (65 files) | `rules/semgrep-php/` | Semgrep Rules License v1.0 | Unmodified copy of `php/` from the Semgrep rules repository, revision `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3`. Licence file: `rules/semgrep-php/LICENSE-SEMGREP-RULES-v1.0.txt`. No rule file carries its own `license:` field, so all 65 fall under the repository licence. The Semgrep Rules License is **not** an open-source licence; read its terms before you redistribute or use the rules in a product or service: https://semgrep.dev/legal/rules-license |
| Sentences from PHP manual pages | `protections/protections.json`, `protections/review.md` | PHP Manual: CC BY 3.0 (php.net) | Short quotes used as evidence for why a function counts as a protection. The page copies are not included. |
| Sentences from OWASP Cheat Sheets | same | CC BY-SA 4.0 (OWASP Foundation) | SQL Injection Prevention, Cross Site Scripting Prevention, OS Command Injection Defense, File Upload, Input Validation. Short quotes only. |
| Short code excerpts of WackoPicko | `eval/FP_ANALYSIS.md` | MIT (WackoPicko) | A few quoted lines to explain false positives. |
| File names and labels of public test apps | `eval/labels_*.json` | DVWA: GPL-3.0; WackoPicko: MIT | Only file paths and our own vulnerable/safe labels. No app code. The `sqli_lab` labels (`eval/labels_sqli_lab.json`) refer to a private lab that is not included. |

## Used at run time (not included, install yourself)

| Tool | Licence | Notes |
|---|---|---|
| Semgrep (engine) | LGPL-2.1 | Runs locally. The tool sets `SEMGREP_SEND_METRICS=off` and `SEMGREP_ENABLE_VERSION_CHECK=0` for every Semgrep call (except an explicit `--semgrep-config auto`). |
| Gitleaks | MIT | Runs locally. |
| CodeQL CLI | GitHub CodeQL Terms | Optional: it runs only if you installed it, and `--combine` does not use it. CodeQL is free for open-source code and research, but its terms limit use on private/commercial code. It does not support PHP, so it adds nothing for PHP targets. Check the terms before you enable it. |
| Ollama | MIT | Local model server. |
| `anthropic` Python SDK | MIT | Optional (`requirements-remote.txt`), only for `--llm-provider anthropic`. The Claude API itself is a paid service under Anthropic's terms. |
| Qwen2.5-Coder 7B / 14B | Apache-2.0 (per the model cards; verify on the model page) | Pulled with `ollama pull`. |

## Data used only for the stopped fine-tuning attempt (no data and no training code in this repository)

A fine-tuning attempt used these datasets; see `eval/FINE_TUNING.md`. Attribution:

- **CrossVul**: "CrossVul: A Cross-Language Vulnerability Dataset with Commit Data" (ESEC/FSE 2021). CC BY 4.0.
- **CVEfixes** v1.0.8: "CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from Open-Source Software" (PROMISE 2021). CC BY 4.0.

The test apps (DVWA, `sqli_lab`, WackoPicko) were never used for training.
