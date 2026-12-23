# sastllm

sastllm is a local security scanner for PHP code. Semgrep and Gitleaks first search the files for possible bugs and leaked secrets. A local AI model (Ollama, `qwen2.5-coder:7b`) then reads every file and reviews each finding. The model must give the exact line of code as evidence, and the tool checks that this line really exists in the file. At the end, you get one verdict per file. By default everything runs on your machine, so your code never leaves it (see [Remote model](#remote-model-optional) for the one exception, which you have to ask for).

## Requirements

Ubuntu or Kali, CPU only (tested with 30 GB RAM; the model needs about 5 GB of disk).

Basic tools:

```
sudo apt update && sudo apt install -y git curl python3 python3-venv python3-pip
```

Gitleaks (works on Ubuntu and Kali):

```
mkdir -p ~/.local/bin && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v8.26.0/gitleaks_8.26.0_linux_$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/').tar.gz" | tar -xz -C ~/.local/bin gitleaks && export PATH="$HOME/.local/bin:$PATH"
```

Ollama and the model:

```
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5-coder:7b
```

GitHub login (only if the repo is private):

```
sudo apt install -y gh && gh auth login
```

Get the code:

```
git clone https://github.com/Ferid-d/SASTLLM.git && cd SASTLLM
```

Python packages (Semgrep):

```
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
```

## Setup check

```
python3 doctor.py
```

It must end with `READY`.

## Run a scan

Replace `FOLDER_TO_SCAN` with the code folder and `OUTPUT_FOLDER` with a new folder name:

```
python3 sastllm.py FOLDER_TO_SCAN --combine --protect-v2 --out OUTPUT_FOLDER
```

A scan reads files only; it never runs the code. Semgrep, Gitleaks and the model all run on your machine.

## Web UI

Start `python3 webui.py` in the repo folder and open http://127.0.0.1:8005/ to upload a zip of a PHP project, scan it and read the verdicts.
It listens on 127.0.0.1 only and needs no extra packages; uploaded code and results stay in `~/.sastllm/webui_jobs` until you delete the job.
One scan runs at a time and continues across page reloads; stopping the server (Ctrl+C) also stops the scan.

## Remote model (optional)

> **Warning: this sends your source code to an external service.** Every code file is sent **in full**, not only
> snippets, including any password or key written in it. Values that Gitleaks finds are masked, but Gitleaks does
> not find everything. Only use it for code you are allowed to share, and read the provider's data terms.
> It costs money per request.

It is off by default. Each person uses their own API key: for Claude, create one in the [Claude Console](https://platform.claude.com/) (a claude.ai subscription has no API key); for DeepSeek, on the [DeepSeek platform](https://platform.deepseek.com/).

Set the key: run this line alone, paste the key and press Enter. It is not shown or saved in the shell history, and sastllm never writes it to a file, report or log:

```sh
read -s SASTLLM_API_KEY; export SASTLLM_API_KEY
```

Python package (Claude only):

```sh
pip install -r requirements-remote.txt
```

Scan with Claude:

```sh
python3 sastllm.py ./project --combine --llm-provider anthropic --allow-remote
```

Scan with DeepSeek:

```sh
python3 sastllm.py ./project --combine --llm-provider openai-compatible --llm-url https://api.deepseek.com --model deepseek-flash --allow-remote
```

- The model name can change; check the provider's documentation.
- DeepSeek's servers are outside our control, so use only code you may share.

Another OpenAI-compatible server (OpenAI, vLLM, llama.cpp and others) is used the same way; `--llm-url` and
`--model` are both required, and the key variable may be left unset for a server without keys:

```sh
python3 sastllm.py ./project --combine --llm-provider openai-compatible \
    --llm-url https://llm.example.internal/v1 --model my-model --allow-remote
```

The URL must use `https` (plain `http` only for localhost) and redirects are not followed. The server must
accept `temperature: 0` and a JSON schema as `response_format`, with a context window of 12k tokens or more.

- Without `--allow-remote` nothing is sent. The default model is `claude-sonnet-5-5`; change it with `--model`.
- `report.md` starts with a **REMOTE MODE** notice, and `findings.json` records provider, model and token counts.
  Files or findings that were not checked are listed under **INCOMPLETE**; CLEAN means nothing for those.
- There is **no yes/no score** (the Claude API gives no token probabilities), so every file gets the full question.
- A call is tried 3 times at most. A wrong key, a billing problem, 5 failed calls in a row or `--max-requests`
  (default 500) stops the scan, writes a partial report and exits with code 3.
- A request that Claude declines is answered by its automatic fallback model; such answers are marked.
- **The measured results below are for the local model only.** They do not apply to a remote model.
  The DeepSeek path was tested on a small sample, the Claude path only against a fake server.

For the web UI, set the key in the same terminal first (see above). The provider is chosen when the server starts, never in the browser.

Web UI with Claude:

```sh
python3 webui.py --llm-provider anthropic
```

Web UI with DeepSeek:

```sh
python3 webui.py --llm-provider openai-compatible --llm-url https://api.deepseek.com --model deepseek-flash
```

Every scan then shows the warning and needs its checkbox ticked, and the server refuses to start a scan
without it. The key stays in the server's environment and is never sent to the browser.

## Results

Results are LLM-assisted. Review each finding before you act on it.

- `OUTPUT_FOLDER/report.md`: the report with the FINAL VERDICT table (one line per file).
- `OUTPUT_FOLDER/findings.json`: every finding with its evidence line.
- `OUTPUT_FOLDER/final_result.json`: counts per verdict.

Verdicts:
- `HIGH`: a scanner finding and an LLM finding in the same file, within 5 lines.
- `SCANNER_REAL`: only a scanner finding, and the LLM review says it is real.
- `REVIEW`: only an LLM finding, and its evidence line exists in the file.
- `REVIEW_LOW`: like REVIEW, but an approved protection (for example `htmlspecialchars`) is on the flagged line.
- `SCANNER_UNCERTAIN`: only a scanner finding, and the LLM is unsure or failed.
- `SCANNER_DISMISSED`: only a scanner finding, and the LLM says it is a false positive (not counted).
- `CLEAN`: nothing found. This does not prove the file is safe.

Nothing is deleted. Numbers, limits and every false positive: `eval/RESULTS.md`.

## Feedback (optional)
- `python3 sastllm.py feedback OUTPUT_FOLDER` shows each finding. Type `t` (true bug), `f` (false positive), `s` (skip) or `q` (quit). One question per code pattern.
- Answers are saved only on your machine, in `~/.sastllm/feedback.jsonl`. Only your answers count as labels, never model text.
- Add `--use-feedback` to a later scan. A finding with the same code pattern as one you marked false gets the verdict `KNOWN_FALSE`. Nothing is deleted.
- The same flag adds up to 3 examples you confirmed as real bugs to the review prompt. It is off by default; without it nothing changes.
