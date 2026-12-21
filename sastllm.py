#!/usr/bin/env python3
"""sastllm: scan a project with Semgrep, CodeQL and Gitleaks, then let a local LLM
(Ollama) review every finding. Code never leaves this machine, unless you ask for a
remote model with --llm-provider and --allow-remote.

Usage:  python3 sastllm.py ./project
"""
import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import discovery
import combine
import evaluate
import feedback
import llm
import providers
import report
import scanners


# Offline default: the Semgrep PHP rules that ship with the repo (found relative to this script).
DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "semgrep-php"


def parse_args():
    p = argparse.ArgumentParser(description="Scan a project and review findings with a local LLM.")
    p.add_argument("target", help="project folder to scan")
    p.add_argument("--tools", default=None,
                   help="comma separated list: semgrep,codeql,gitleaks (default: all), or "
                        "\"none\": no scanner runs and only the LLM discovery stage makes "
                        "findings (only --model is used, no fallback/second-opinion model "
                        "unless passed explicitly)")
    p.add_argument("--discover", action="store_true",
                   help="also run the LLM discovery stage: the model reads every code file "
                        "and lists vulnerabilities on its own (shown in a separate section). "
                        "Always on with --tools none")
    p.add_argument("--keep-comments", action="store_true",
                   help="with --combine: keep comments in the code sent to the LLM (--combine strips them by default)")
    p.add_argument("--show-paths", action="store_true",
                   help="with --combine: show real file paths in the discovery prompts (--combine hides them by default)")
    p.add_argument("--with-roles", action="store_true",
                   help="with --combine: check file roles (application, exploit_poc, test, docs) before the review "
                        "(--combine skips the role check by default)")
    p.add_argument("--hide-paths", action="store_true",
                   help="discovery prompts show \"File: file.php\" instead of the real path "
                        "(like the training data). Report and evaluation still use real paths. "
                        "Prompts whose code still contains the real file name are counted")
    p.add_argument("--yes-no-score", action="store_true",
                   help="discovery first asks the model for a yes/no score per file (0 to 1) and "
                        "writes the full answer only for files above --score-limit. Meant to lower "
                        "false alarms; it can also miss more bugs. Skipped files are listed in "
                        "report.md with their score. Off by default")
    p.add_argument("--score-limit", type=float, default=None,
                   help=f"limit for --yes-no-score, from 0 to 1 (default {discovery.DEFAULT_SCORE_LIMIT}). "
                        "Lower finds more bugs, higher gives fewer false alarms")
    p.add_argument("--reason-first", action="store_true",
                   help="discovery first asks the model to reason in plain text (inputs, flow, sink, "
                        "protection, decision) and then for the normal JSON list. Slower. The "
                        "reasoning of every file is saved in reasoning.json. Off by default; do not "
                        "use with the fine-tuned models (they were trained on the normal prompt)")
    p.add_argument("--discover-only-labeled", action="store_true",
                   help="discovery reads only the files that have a true/false label in "
                        "--labels (much faster when you only want precision/recall)")
    p.add_argument("--combine", action="store_true",
                   help="final verdict per file: runs the scanners (default semgrep,gitleaks) and LLM "
                        "discovery with --yes-no-score, then combines both into HIGH, SCANNER_REAL, "
                        "REVIEW, REVIEW_LOW, SCANNER_UNCERTAIN, SCANNER_DISMISSED or CLEAN "
                        "(see RESULTS.md). Off by default")
    p.add_argument("--protections", default=str(Path(__file__).resolve().parent / "protections" / "protections.json"),
                   help="protections file for --combine's protection check (default: protections/protections.json)")
    p.add_argument("--protect-v2", action="store_true",
                   help="with --combine or --from-run: extra protection checks (real line, wrapper functions, "
                        "query builds, constant-path redirects; see RESULTS.md). Can only lower LLM-only "
                        "findings from REVIEW to REVIEW_LOW. Off by default")
    p.add_argument("--use-feedback", action="store_true",
                   help="use the local feedback file (python3 sastllm.py feedback OUT_FOLDER): findings that match "
                        "a pattern a human marked false are not counted (with --combine or --from-run: file verdict "
                        "KNOWN_FALSE, nothing deleted), and up to 3 human-confirmed examples are added to the "
                        "scanner-finding review prompt. Off by default; with it off nothing changes")
    p.add_argument("--feedback-file", default=feedback.DEFAULT_FILE,
                   help=f"feedback file for --use-feedback (default {feedback.DEFAULT_FILE})")
    p.add_argument("--from-run", default=None, metavar="FOLDER",
                   help="recompute the --combine verdicts from the findings.json of an earlier run in FOLDER. "
                        "Runs no scanner and no LLM; writes combine_replay.json, findings_replay.json and "
                        "report_replay.md into --out. Off by default")
    p.add_argument("--model", default=None,
                   help="model name (default: qwen2.5-coder:7b with Ollama, "
                        f"{providers.DEFAULT_CLAUDE_MODEL} with --llm-provider anthropic)")
    p.add_argument("--llm-provider", choices=["ollama", "anthropic", "openai-compatible"], default="ollama",
                   help="where the model runs. ollama (default): on this machine, nothing is sent. "
                        "anthropic: the Claude API. openai-compatible: the server given with --llm-url. "
                        "Both send your source code there and need --allow-remote. The API key is read from "
                        f"the environment variable {providers.KEY_VAR}")
    p.add_argument("--llm-url", default=None,
                   help="base URL of an OpenAI-compatible server, for example https://host/v1 "
                        "(https only, except localhost)")
    p.add_argument("--allow-remote", action="store_true",
                   help="confirm that your source code may be sent to the remote model provider")
    p.add_argument("--max-requests", type=int, default=providers.DEFAULT_MAX_REQUESTS,
                   help="remote mode: stop the scan after this many requests "
                        f"(default {providers.DEFAULT_MAX_REQUESTS})")
    p.add_argument("--ollama-url", default="http://localhost:11434")
    p.add_argument("--out", default="sastllm-out", help="output folder (default: ./sastllm-out)")
    p.add_argument("--no-llm", action="store_true", help="only run the scanners, skip the LLM review")
    p.add_argument("--no-cache", action="store_true", help="ask the LLM again even for known findings")
    p.add_argument("--no-roles", action="store_true",
                   help="do not check file roles (attack/PoC, test and docs files are then reviewed like normal code)")
    p.add_argument("--max-findings", type=int, default=0, help="review at most N findings (0 = all)")
    p.add_argument("--scan-timeout", type=int, default=3600, help="seconds allowed for each scanner step")
    p.add_argument("--llm-timeout", type=int, default=300,
                   help="seconds allowed for each LLM answer (default 300). On a timeout, an "
                        "HTTP error such as 500, or invalid JSON, the finding is retried once; "
                        "if that also fails it becomes UNCERTAIN")
    p.add_argument("--semgrep-config", default=None,
                   help="Semgrep rules, comma separated for more than one config "
                        "(default: the bundled rules/semgrep-php folder next to this script, offline). "
                        "\"auto\" downloads rules from the internet and needs --allow-semgrep-auto")
    p.add_argument("--allow-semgrep-auto", action="store_true",
                   help="confirm that --semgrep-config auto may use the internet (rules are downloaded "
                        "from semgrep.dev, and Semgrep metrics/version check cannot be switched off for "
                        "that call). Without this flag \"auto\" is refused")
    p.add_argument("--semgrep-extra", default="",
                   help="extra Semgrep configs added on top of --semgrep-config, comma separated "
                        "(registry packs such as p/dockerfile need the internet)")
    p.add_argument("--strip-comments", action="store_true",
                   help="remove comments from the code before it is sent to the LLM "
                        "(in memory only, off by default)")
    p.add_argument("--second-opinion-model", default=None,
                   help="Ollama model (for example qwen2.5-coder:14b) that re-checks findings "
                        "from the first model. If the two disagree, the verdict becomes UNCERTAIN.")
    p.add_argument("--second-opinion", choices=["dismissed", "all"], default="dismissed",
                   help="which findings --second-opinion-model re-checks: only the ones the "
                        "first model marked FALSE_POSITIVE (default), or all of them")
    p.add_argument("--fallback-model", default=None,
                   help="model tried when the main model fails on a finding twice (timeout, "
                        "HTTP error, invalid JSON), before the finding becomes UNCERTAIN "
                        "(default: off; skipped with a warning if not installed)")
    p.add_argument("--labels", default=None,
                   help="hand-labeled answer key (JSON) for FINAL RESULT's precision/recall "
                        "(default: none = no scoring; a warning is printed if the file does not match "
                        "the target folder). Answer keys for the test apps are in eval/")
    args = p.parse_args()

    args.remote = args.llm_provider != "ollama" and not args.from_run
    if args.llm_url is not None and args.llm_provider != "openai-compatible":
        fail("--llm-url only works with --llm-provider openai-compatible.")
    if args.remote and args.llm_provider == "openai-compatible":
        if not args.llm_url or args.model is None:
            fail("--llm-provider openai-compatible needs --llm-url and --model.")
        try:
            args.llm_url = providers.check_url(args.llm_url)
        except ValueError as e:
            fail(str(e))
    if args.model is None:
        args.model = providers.DEFAULT_CLAUDE_MODEL if args.remote else "qwen2.5-coder:7b"
    if args.remote:
        if args.no_llm:
            fail("a remote --llm-provider and --no-llm contradict each other.")
        if args.reason_first:
            fail("--reason-first is only supported with Ollama.")
        if args.yes_no_score or args.score_limit is not None:
            fail("the yes/no score is only supported with Ollama: the Claude API gives no token probabilities, "
                 "and it is not used with other remote servers either.")
    if args.protect_v2 and not (args.combine or args.from_run):
        fail("--protect-v2 only works with --combine or --from-run.")
    no_scanners = args.tools is not None and args.tools.strip().lower() == "none"
    if args.combine and not args.from_run:
        if no_scanners:
            fail("--combine needs the scanners; it cannot be combined with --tools none.")
        if args.no_llm:
            fail("--combine needs the LLM; remove --no-llm.")
        if args.reason_first:
            fail("--combine uses --yes-no-score, which cannot be combined with --reason-first.")
        if args.tools is None:
            args.tools = "semgrep,gitleaks"
        args.discover = True
        args.yes_no_score = not args.remote  # without token probabilities every file gets the full question
        # --combine defaults (the setup all measurements used). Passing the old flags changes nothing.
        for on, off, name in ((args.strip_comments, args.keep_comments, "--strip-comments/--keep-comments"),
                              (args.hide_paths, args.show_paths, "--hide-paths/--show-paths"),
                              (args.no_roles, args.with_roles, "--no-roles/--with-roles")):
            if on and off:
                fail(f"{name} contradict each other; pass only one.")
        args.strip_comments = not args.keep_comments
        args.hide_paths = not args.show_paths
        args.no_roles = not args.with_roles
    elif not args.combine and (args.keep_comments or args.show_paths or args.with_roles):
        fail("--keep-comments, --show-paths and --with-roles only work with --combine (they undo its defaults).")
    if args.tools is None:
        args.tools = "semgrep,codeql,gitleaks"
    if no_scanners:
        # Discovery-only mode: one model only. The fallback and second-opinion models
        # are used only when they are passed explicitly.
        args.discover = True
        if args.fallback_model is None:
            args.fallback_model = ""
    if args.fallback_model is None:
        args.fallback_model = ""   # off by default
    args.semgrep_config_is_default = args.semgrep_config is None
    if args.semgrep_config is None:
        args.semgrep_config = str(DEFAULT_RULES)
    if args.semgrep_extra.strip():
        args.semgrep_config = ",".join(
            c for c in [args.semgrep_config, args.semgrep_extra.strip()] if c)
    if args.second_opinion_model is None:
        args.second_opinion_model = ""
    return args


def labels_mismatch(labels_path, target):
    """Warning text when most labeled files of the labels file do not exist in the target folder."""
    try:
        labeled = [p for p, v in evaluate.load_labels(labels_path).items() if v is not None]
    except Exception:
        return None
    if not labeled:
        return None
    found = sum(1 for p in labeled if (target / p).is_file())
    if found / len(labeled) >= 0.5:
        return None
    return (f"the labels file {labels_path} does not match this folder: only {found} of its {len(labeled)} labeled "
            f"files exist in {target}. Precision/recall in FINAL RESULT would be meaningless. "
            f"Use --labels FILE with the right answer key, or leave --labels out.")


def fail(message):
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(2)


def make_provider(args, key):
    if args.llm_provider == "openai-compatible":
        return providers.OpenAIProvider(key, args.model, args.llm_url, max_requests=args.max_requests,
                                        timeout=args.llm_timeout)
    return providers.AnthropicProvider(key, args.model, max_requests=args.max_requests,
                                       timeout=args.llm_timeout)


def remote_warning(args, target, file_count):
    print("=" * 72, file=sys.stderr)
    where = args.llm_url if args.llm_provider == "openai-compatible" else "Anthropic, api.anthropic.com"
    print(f"REMOTE MODE: your source code will be SENT TO AN EXTERNAL SERVICE ({where}).\n"
          f"Code files of {target} ({file_count}) are sent in full, not only snippets,\n"
          "including comments unless they are stripped, and any passwords or keys in them.\n"
          "What Gitleaks finds is masked, but it does not find everything.\n"
          "The provider's terms for storing and using your data apply.", file=sys.stderr)
    print("=" * 72, file=sys.stderr, flush=True)


def start_remote(args, target, key):
    """Warning, consent and key check, before anything is sent. Returns the provider."""
    remote_warning(args, target, len(discovery.list_files(target, Path(args.out).expanduser().resolve())))
    if not args.allow_remote:
        fail("nothing was sent. To send your code to the remote model, add --allow-remote.")
    if not key:
        if args.llm_provider == "anthropic":
            fail(f"set the API key in the environment variable {providers.KEY_VAR}.")
        print(f"Note: {providers.KEY_VAR} is not set, so requests are sent without a key.", file=sys.stderr)
    try:
        provider = make_provider(args, key)
        for model in dict.fromkeys(m for m in (args.model, args.second_opinion_model, args.fallback_model) if m):
            provider.check(model)
    except providers.RemoteStop as e:
        fail(str(e))
    return provider


def mask_secrets(provider, args, target, out_dir, tools, results):
    """Hide what Gitleaks found from every prompt. Stops when Gitleaks did not work."""
    if "gitleaks" not in tools:
        print("WARNING: Gitleaks is not selected, so NO secrets are masked before the code is sent.")
        return
    status = next(r["status"] for r in results if r["tool"] == "gitleaks")
    if status != "ok":
        fail(f"Gitleaks was {status}, so secrets cannot be masked. No code was sent. "
             "Fix Gitleaks, or leave it out of --tools to send the code without masking.")
    provider.masker = providers.Masker(providers.secrets_from_gitleaks(out_dir / "gitleaks.json", target))
    print(f"Masking {len(provider.masker.secrets)} value(s) found by Gitleaks before anything is sent.")


def finish_remote(provider, meta, items, out_dir, target, args, only_files, stopped):
    """The facts of a remote run, and everything that was not checked."""
    remote = meta["remote"]
    read = set(remote.pop("read", []))
    failed = (meta.get("discovery") or {}).get("failed_files") or []
    unread = []
    if args.discover_requested:
        unread = sorted({p for p in discovery.list_files(target, out_dir, only=only_files) if p not in read}
                        | set(failed))
    not_reviewed = sum(1 for it in items if it.get("origin") != "discovery" and (
        it["review"]["verdict"] == "NOT_REVIEWED" or "LLM review failed" in it["review"].get("note", "")))
    remote.update(provider.facts(), stopped=stopped, files_not_read=unread,
                  findings_not_reviewed=not_reviewed)
    if stopped or unread or not_reviewed:
        meta["warnings"].append(
            f"INCOMPLETE: {len(unread)} file(s) were not read by the model and {not_reviewed} scanner "
            "finding(s) were not reviewed" + (f" (the scan stopped: {stopped})" if stopped else "")
            + ". CLEAN means nothing for a file that was not read.")


def main():
    llm.REMOTE = None
    try:
        run()
    finally:
        llm.REMOTE = None


def run():
    # read once and removed, so Semgrep, Gitleaks and other child processes never get it
    key = os.environ.pop(providers.KEY_VAR, "")
    if len(sys.argv) > 1 and sys.argv[1] == "feedback":
        sys.exit(feedback.main(sys.argv[2:]))
    args = parse_args()
    start = time.time()

    target = Path(args.target).expanduser().resolve()
    if not target.is_dir():
        fail(f"'{args.target}' is not a folder. Give the project folder, not a single file.")

    tools = [t.strip().lower() for t in args.tools.split(",") if t.strip()]
    if tools == ["none"]:
        tools = []
    else:
        unknown = [t for t in tools if t not in scanners.TOOLS]
        if unknown or not tools:
            fail(f"unknown tool(s): {', '.join(unknown) or '(none given)'}. "
                 f"Choose from: {', '.join(scanners.TOOLS)}, or none")
        tools = list(dict.fromkeys(tools))  # remove duplicates, keep order
    if not tools and args.no_llm:
        fail("--tools none with --no-llm does nothing: no scanner and no LLM.")
    if args.hide_paths and not args.discover:
        fail("--hide-paths only changes discovery prompts; add --discover or --tools none.")
    if args.yes_no_score and not args.discover:
        fail("--yes-no-score only works in the discovery stage; add --discover or --tools none.")
    if args.reason_first and not args.discover:
        fail("--reason-first only works in the discovery stage; add --discover or --tools none.")
    if args.reason_first and args.yes_no_score:
        fail("--reason-first cannot be combined with --yes-no-score (the score is taken before any reasoning).")
    if args.score_limit is not None and not args.yes_no_score:
        fail("--score-limit needs --yes-no-score.")
    if args.score_limit is None:
        args.score_limit = discovery.DEFAULT_SCORE_LIMIT
    if not 0 <= args.score_limit <= 1:
        fail("--score-limit must be between 0 and 1.")
    if args.discover and args.no_llm:
        fail("--discover needs the LLM; remove --no-llm.")

    labels_path = None
    if args.labels and args.labels.strip().lower() != "none":
        labels_path = Path(args.labels).expanduser()
        if not labels_path.exists():
            fail(f"--labels file '{args.labels}' does not exist.")
    labels_warning = labels_mismatch(labels_path, target) if labels_path else None
    if labels_warning:
        print(f"Warning: {labels_warning}", file=sys.stderr)
    fb = feedback.Feedback(args.feedback_file) if args.use_feedback else None
    if fb is not None:
        print(f"Feedback: {len(fb)} human answer(s) from {fb.path} (stays on this machine).")
    if args.from_run:
        replay_run(args, target, labels_path, fb)
        return

    # Semgrep rules: offline by default. Never fall back to "auto" silently.
    semgrep_warning = None
    if "semgrep" in tools:
        configs = [c.strip() for c in args.semgrep_config.split(",") if c.strip()]
        if args.semgrep_config_is_default and not DEFAULT_RULES.is_dir():
            fail(f"the bundled Semgrep rules folder is missing: {DEFAULT_RULES}\n"
                 "Restore it (it is part of the repository), or pass --semgrep-config with your own rules folder. "
                 "sastllm will not switch to \"auto\" by itself, because \"auto\" needs the internet.")
        if "auto" in configs:
            if not args.allow_semgrep_auto:
                fail("--semgrep-config auto downloads rules from semgrep.dev (needs internet, and Semgrep metrics "
                     "cannot be switched off for that call). If you really want this, add --allow-semgrep-auto. "
                     "Offline alternative: leave --semgrep-config out (bundled rules) or give a local rules folder.")
            semgrep_warning = ("--semgrep-config auto was used on request: Semgrep contacted the internet "
                               "(rules download) and its metrics/version-check settings were not switched off.")
            print(f"Warning: {semgrep_warning}", file=sys.stderr)
    only_files = None
    if args.discover_only_labeled:
        if labels_path is None:
            fail("--discover-only-labeled needs --labels FILE.")
        only_files = {p for p, v in evaluate.load_labels(labels_path).items() if v is not None}

    warnings = [w for w in (labels_warning, semgrep_warning) if w]
    total_files, known_files = scanners.count_files(target)
    if total_files == 0:
        fail(f"'{target}' contains no files to scan.")
    if known_files == 0:
        warnings.append(f"The folder has {total_files} file(s) but none with a known source or config "
                        f"extension, so an empty result does NOT mean the code is clean.")

    # Remote mode: warning, consent and key check before anything is written or sent.
    provider = llm.REMOTE = start_remote(args, target, key) if args.remote else None

    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Check the LLM(s) first, so a long scan is not wasted on a missing model.
    use_llm = not args.no_llm
    if use_llm and not provider:
        try:
            llm.check_ollama(args.ollama_url, args.model)
            if args.second_opinion_model:
                llm.check_ollama(args.ollama_url, args.second_opinion_model)
        except RuntimeError as e:
            fail(str(e))
        if args.fallback_model:
            try:
                llm.check_ollama(args.ollama_url, args.fallback_model)
            except RuntimeError as e:
                print(f"Warning: fallback model not available, failed reviews stay UNCERTAIN. "
                      f"({str(e).splitlines()[0]})")
                args.fallback_model = ""

    print(f"Target : {target}")
    print(f"Output : {out_dir}")
    print(f"Tools  : {', '.join(tools) or 'none (discovery only)'}")
    print(f"LLM    : {args.model if use_llm else 'off'}"
          + (f" via {provider.name} ({provider.host}), REMOTE" if provider else "")
          + (f" + {args.second_opinion_model} ({args.second_opinion if tools else 'all discovery findings'})"
             if use_llm and args.second_opinion_model else "")
          + (f" | fallback {args.fallback_model}" if use_llm and args.fallback_model else " | no fallback model")
          + (" | discovery on" if args.discover else "")
          + (" | paths hidden" if args.discover and args.hide_paths else "")
          + (f" | yes/no score, limit {args.score_limit:g}" if args.yes_no_score else "")
          + (" | reason first" if args.reason_first else "")
          + (" | comments stripped" if args.strip_comments else ""))
    if labels_path:
        print(f"Labels : {labels_path}")
    print()

    # 1. Run the scanners at the same time.
    def run(tool):
        runner = scanners.RUNNERS[tool]
        if tool == "semgrep":
            return runner(target, out_dir, args.scan_timeout, args.semgrep_config)
        return runner(target, out_dir, args.scan_timeout)

    results = []
    if tools:
        print("Scanning ...")
    else:
        print("Scanning: skipped (--tools none)")
    with ThreadPoolExecutor(max_workers=max(1, len(tools))) as pool:
        futures = {tool: pool.submit(run, tool) for tool in tools}
        for tool, fut in futures.items():
            try:
                res = fut.result()
            except Exception as e:  # a bug inside one runner must not stop the others
                res = {"tool": tool, "status": "failed", "findings": [],
                       "notes": [f"unexpected error: {e!r}"], "seconds": 0.0}
            results.append(res)
            print(f"  {tool:<9} {res['status']:<8} {len(res['findings']):>4} finding(s)  {res['seconds']:.0f}s")
            for note in res["notes"]:
                print(f"            note: {note}")

    if tools and not any(r["status"] == "ok" for r in results):
        fail("no scanner finished successfully. See the notes above.")

    failed_tools = [r["tool"] for r in results if r["status"] == "failed"]
    for t in failed_tools:
        # A failed scanner must never be silent: it is a WARNING here (printed now,
        # again at the end, and in report.md), not just a note buried in the scan log.
        warnings.append(f"{t.capitalize()} FAILED, results are incomplete.")

    if provider:
        mask_secrets(provider, args, target, out_dir, tools, results)

    # 2. Merge findings from all tools.
    items = scanners.merge_findings(results, out_dir, target)
    if tools:
        print(f"\nUnique findings after merging: {len(items)}")
    if tools and not items and not args.discover:
        warnings.append("No findings. Check the tool status table: a tool that was skipped or failed "
                        "found nothing because it did not run.")
    for w in warnings:
        print(f"WARNING: {w}")
    for it in items:
        it["review"] = {"verdict": "NOT_REVIEWED", "severity": "", "confidence": "",
                        "source": "", "sink": "", "sanitization": "", "exploitable": "",
                        "evidence": "", "fix": "", "note": "", "cached": False}

    # 3. LLM review.
    meta = {"date": report.now(), "target": str(target), "tools": tools, "llm": use_llm,
            "model": args.model, "seconds": 0.0, "warnings": warnings}
    roles = {}  # file path -> role, so each file is classified only once
    stopped = ""  # remote mode: why the scan stopped early
    args.discover_requested = args.discover
    if provider:
        meta["remote"] = {**provider.facts(), "read": []}
    if use_llm:
        cache_file = out_dir / "llm_cache.json"
        cache = (providers.RemoteCache(provider, cache_file, enabled=not args.no_cache) if provider
                 else llm.Cache(cache_file, enabled=not args.no_cache))
    if use_llm and items:
        todo = items[: args.max_findings] if args.max_findings > 0 else items
        print(f"Reviewing {len(todo)} finding(s) with {args.model} ...")
        review_start = time.time()
        try:
            for n, it in enumerate(todo, 1):
                t0 = time.time()
                role = None
                if not args.no_roles:
                    if it["path"] not in roles:
                        roles[it["path"]] = llm.classify_role(target, it["path"], args.ollama_url,
                                                              args.model, args.llm_timeout, cache,
                                                              strip=args.strip_comments)
                    role = roles[it["path"]]
                    it["file_role"] = dict(role)
                if role and llm.is_non_application(role, target=target, path=it["path"]):
                    it["review"] = {
                        "verdict": "NON_APPLICATION", "severity": "", "confidence": role["confidence"],
                        "source": "", "sink": "", "sanitization": "", "exploitable": "", "evidence": "",
                        "note": f"File role: {role['role']}. {role['reason']}".strip(),
                        "fix": "", "cached": role["cached"]}
                    shown = f"NON_APPLICATION [{role['role']}]"
                else:
                    # Both models answer first, without the evidence check, so that every
                    # finding the first model marked FALSE_POSITIVE still goes to the second
                    # model. The evidence check runs after the second opinion.
                    # feedback examples can hold code of other projects, so they are never sent out
                    ex = fb.examples(it) if fb is not None and not provider else None
                    it["review"] = llm.review_finding(it, target, args.ollama_url, args.model,
                                                      args.llm_timeout, cache, strip=args.strip_comments,
                                                      evidence_check=False,
                                                      fallback_model=args.fallback_model, examples=ex)
                    first_verdict = it["review"]["verdict"]
                    need_second = args.second_opinion_model and (
                        args.second_opinion == "all" or first_verdict == "FALSE_POSITIVE"
                    )
                    second = None
                    if need_second:
                        second = llm.review_finding(it, target, args.ollama_url, args.second_opinion_model,
                                                     args.llm_timeout, cache, strip=args.strip_comments,
                                                     evidence_check=False, examples=ex)
                    it["review"] = llm.check_finding_evidence(it["review"], it, target,
                                                              strip=args.strip_comments)
                    shown = it["review"]["verdict"]
                    if second is not None:
                        agreed = second["verdict"] == first_verdict
                        it["second_opinion"] = {"model": args.second_opinion_model,
                                                 "first_verdict": first_verdict,
                                                 "second_verdict": second["verdict"], "agreed": agreed}
                        if not agreed:
                            it["review"]["verdict"] = "UNCERTAIN"
                            it["review"]["note"] = (
                                f"{it['review'].get('note', '')} "
                                f"Second opinion ({args.second_opinion_model}) disagreed: "
                                f"first={first_verdict}, second={second['verdict']}."
                            ).strip()
                        shown = f"{shown} | 2nd opinion: {second['verdict']}"
                tag = " (cached)" if it["review"]["cached"] else f" {time.time() - t0:.0f}s"
                elapsed = time.time() - review_start
                remaining = len(todo) - n
                eta_sec = (elapsed / n) * remaining
                eta = f"{int(eta_sec // 60)}m{int(eta_sec % 60):02d}s" if remaining else "0m00s"
                print(f"  [{n}/{len(todo)}] {it['path']}:{it['line']}  {shown}{tag}  (ETA {eta})")
                # Save after every finding, so stopping (or a crash) mid-scan keeps the work done so far.
                report.checkpoint(out_dir, items, results, meta)
        except KeyboardInterrupt:
            print("\nStopped by user. Writing the report with the findings reviewed so far.")
            args.discover = False
        except providers.RemoteStop as e:
            stopped = str(e)
            print(f"\nSTOPPED: {stopped}. Writing the report with the findings reviewed so far.")
            args.discover = False

    # 3b. LLM discovery: the model reads each code file and lists bugs on its own.
    if use_llm and args.discover:
        stopped = run_discovery(args, target, out_dir, items, results, meta, cache, roles, only_files) or ""
        for w in meta.get("discovery_warnings", []):
            warnings.append(w)
            print(f"WARNING: {w}")

    if use_llm and args.combine:
        labels = None
        if labels_path:
            try:
                labels = evaluate.load_labels(labels_path)
            except (OSError, ValueError, KeyError):
                labels = None
        disc_info = meta.get("discovery") or {}
        universe = set(disc_info.get("read_files", [])) | {p for p, v in (labels or {}).items() if v is not None}
        meta["combine"] = combine.run(items, target, universe, labels=labels,
                                      protections_path=args.protections,
                                      below_limit=disc_info.get("below_limit"),
                                      protect_v2=args.protect_v2, feedback=fb)
        if meta["combine"]["warning"]:
            warnings.append(meta["combine"]["warning"])

    if use_llm:
        for it in items:
            it["review"].pop("cached", None)
            if "file_role" in it:
                it["file_role"].pop("cached", None)

    if provider:
        finish_remote(provider, meta, items, out_dir, target, args, only_files, stopped)

    # 4. Reports.
    meta["seconds"] = time.time() - start
    counts, final_result = report.write_reports(out_dir, target, items, results, meta,
                                                  labels_path=labels_path)

    print("\nDone.")
    print(f"  REAL {counts['REAL']} | VULNERABLE (discovery) {counts['VULNERABLE']} | UNCERTAIN {counts['UNCERTAIN']} | "
          f"FALSE POSITIVE {counts['FALSE_POSITIVE']} | NON-APPLICATION {counts['NON_APPLICATION']} | "
          f"NOT REVIEWED {counts['NOT_REVIEWED']}")
    print(f"  Vulnerable files: {len(final_result['vulnerable_files'])}"
          f" | Model disagreements: {len(final_result['disagreements'])}")
    if final_result["evaluation"] is not None and "error" not in final_result["evaluation"]:
        ev = final_result["evaluation"]
        p, r = ev["precision"], ev["recall"]
        print(f"  Precision: {p:.2f}" if p is not None else "  Precision: n/a",
              f"| Recall: {r:.2f}" if r is not None else "| Recall: n/a")
    if meta.get("combine"):
        cb = meta["combine"]
        print("  Final verdict: " + combine.verdict_line(cb["counts"]))
        for name, e in (cb["evaluation"] or {}).items():
            print(f"    {name}: TP {e['TP']} | FP {e['FP']} | FN {e['FN']} | TN {e['TN']}")
    print(f"  Report : {out_dir / 'report.md'}")
    print(f"  Data   : {out_dir / 'findings.json'}")
    print(f"  Final  : {out_dir / 'final_result.json'}")
    for t in failed_tools:
        print(f"  WARNING: {t.capitalize()} FAILED, results are incomplete. See report.md for details.")
    for w in meta.get("discovery_warnings", []):
        print(f"  WARNING: {w}")
    if provider:
        remote = meta["remote"]
        print(f"  Remote: {remote['requests']} request(s), {remote['input_tokens']} input and "
              f"{remote['output_tokens']} output tokens, {remote['refusals']} refused, "
              f"{remote['fallback_answers']} answered by a fallback model")
        for w in warnings:
            if w.startswith("INCOMPLETE"):
                print(f"  WARNING: {w}")
        if stopped:
            sys.exit(3)


def replay_run(args, target, labels_path, fb=None):
    """--from-run: recompute the verdicts of an earlier run. No scanner, no LLM."""
    run_dir = Path(args.from_run).expanduser()
    if not (run_dir / "findings.json").exists():
        fail(f"--from-run: {run_dir / 'findings.json'} does not exist.")
    out_dir = Path(args.out).expanduser().resolve()
    res = combine.replay(run_dir, target, labels_path, args.protections, args.protect_v2, out_dir, feedback=fb)
    print(f"Replay of {run_dir} (protect-v2 {'on' if args.protect_v2 else 'off'}); nothing was scanned or sent to a model.")
    print("  Final verdict: " + combine.verdict_line(res["counts"]))
    for name, e in (res["evaluation"] or {}).items():
        print(f"    {name}: TP {e['TP']} | FP {e['FP']} | FN {e['FN']} | TN {e['TN']}")
    if res.get("warning"):
        print(f"  WARNING: {res['warning']}")
    print(f"  Output : {out_dir}")


def run_discovery(args, target, out_dir, items, results, meta, cache, roles, only_files):
    """Discovery stage. Adds findings with origin "discovery" (verdict VULNERABLE, or
    UNCERTAIN when the evidence is not in the code) to `items`, in place."""
    files = discovery.list_files(target, out_dir, only=only_files)
    if only_files is not None:
        missing = sorted(only_files - set(files))
        if missing:
            meta.setdefault("discovery_warnings", []).append(f"{len(missing)} labeled file(s) were not found in the target or "
                            f"are not code files, so discovery did not read them "
                            f"(first: {missing[0]}).")
    info = {"files": 0, "parts": 0, "skipped_non_app": [], "failed_files": [],
            "only_labeled": only_files is not None, "hide_paths": args.hide_paths,
            "strip_comments": args.strip_comments,
            "prompts_with_real_name": 0, "files_with_real_name": {},
            "score_limit": args.score_limit if args.yes_no_score else None,
            "scores": {}, "below_limit": {}, "score_failed_files": [],
            "reason_first": args.reason_first}
    reasoning = {}  # path -> the model's reasoning text, one per file part
    stopped = ""
    meta["discovery"] = info
    print(f"\nDiscovery: reading {len(files)} file(s) with {args.model} ...")
    next_id = max((it["id"] for it in items), default=0) + 1
    disc_start = time.time()
    try:
        for n, path in enumerate(files, 1):
            t0 = time.time()
            role = None
            if not args.no_roles:
                if path not in roles:
                    roles[path] = llm.classify_role(target, path, args.ollama_url, args.model,
                                                    args.llm_timeout, cache, strip=args.strip_comments)
                role = roles[path]
            if role and llm.is_non_application(role, target=target, path=path):
                info["skipped_non_app"].append(path)
                shown, cached = f"skipped, not application ({role['role']})", role["cached"]
            else:
                found, finfo = discovery.discover_file(target, path, args.ollama_url, args.model,
                                                       args.llm_timeout, cache,
                                                       strip=args.strip_comments,
                                                       fallback_model=args.fallback_model,
                                                       hide_paths=args.hide_paths,
                                                       score_limit=info["score_limit"],
                                                       reason_first=args.reason_first)
                if args.reason_first:
                    reasoning[path] = finfo["reasoning"]
                    out_dir.mkdir(parents=True, exist_ok=True)
                    (out_dir / "reasoning.json").write_text(
                        json.dumps(reasoning, indent=1, ensure_ascii=False), encoding="utf-8")
                info["files"] += 1
                if getattr(args, "combine", False):
                    info.setdefault("read_files", []).append(path)
                info["parts"] += finfo["parts"]
                if finfo["name_leaks"]:
                    info["prompts_with_real_name"] += len(finfo["name_leaks"])
                    info["files_with_real_name"][path] = sorted(
                        {n for leak in finfo["name_leaks"] for n in leak["names"]})
                known = [s for s in finfo["scores"] if s is not None]
                if known:
                    info["scores"][path] = max(known)
                if finfo["score_errors"]:
                    info["score_failed_files"].append(path)
                elif known and max(known) <= args.score_limit:
                    info["below_limit"][path] = max(known)
                if finfo["failed_parts"]:
                    info["failed_files"].append(path)
                for it in found:
                    if args.second_opinion_model and it["review"]["verdict"] == "VULNERABLE":
                        second_opinion_discovery(args, target, it, cache)
                    if role:
                        it["file_role"] = {k: v for k, v in role.items() if k != "cached"}
                    it["id"] = next_id
                    next_id += 1
                items.extend(found)
                cached = finfo["cached"] and finfo["parts"] > 0
                verdicts = [it["review"]["verdict"] for it in found]
                shown = (f"{verdicts.count('VULNERABLE')} vulnerable, "
                         f"{verdicts.count('UNCERTAIN')} uncertain")
                if path in info["below_limit"]:
                    shown = "below the score limit"
                if known:
                    shown += f" (score {max(known):.2f})"
                if finfo["failed_parts"]:
                    shown += f", FAILED on {finfo['failed_parts']}/{finfo['parts']} part(s)"
            elapsed = time.time() - disc_start
            remaining = len(files) - n
            eta_sec = (elapsed / n) * remaining
            tag = " (cached)" if cached else f" {time.time() - t0:.0f}s"
            print(f"  [{n}/{len(files)}] {path}  {shown}{tag}  "
                  f"(ETA {int(eta_sec // 60)}m{int(eta_sec % 60):02d}s)")
            if "remote" in meta:
                meta["remote"]["read"].append(path)
            report.checkpoint(out_dir, items, results, meta)
    except KeyboardInterrupt:
        print("\nStopped by user. Writing the report with the files read so far.")
        meta.setdefault("discovery_warnings", []).append("Discovery was stopped before reading every file, numbers are not final.")
    except providers.RemoteStop as e:
        stopped = str(e)
        print(f"\nSTOPPED: {stopped}. Writing the report with the files read so far.")
        meta.setdefault("discovery_warnings", []).append("Discovery was stopped before reading every file, numbers are not final.")
    if args.hide_paths:
        print(f"Hidden paths: {info['prompts_with_real_name']} of {info['parts']} prompt(s) still "
              f"contain the real file name in the code ({len(info['files_with_real_name'])} file(s)).")
    if args.yes_no_score:
        print(f"Yes/no score: {len(info['below_limit'])} of {info['files']} file(s) were not above "
              f"the limit {args.score_limit:g}; they are listed in report.md.")
    if info["score_failed_files"]:
        meta.setdefault("discovery_warnings", []).append(
            f"The yes/no score failed on {len(info['score_failed_files'])} file(s); "
            "the normal full answer was used for them.")
    if info["failed_files"]:
        meta.setdefault("discovery_warnings", []).append(f"Discovery FAILED on {len(info['failed_files'])} file(s); they count as "
                        "nothing found. See the LLM discovery section of report.md.")
    return stopped


def second_opinion_discovery(args, target, it, cache):
    """Ask the second model to review one discovery finding like a scanner finding.
    If it does not also say REAL, the finding becomes UNCERTAIN."""
    second = llm.review_finding(it, target, args.ollama_url, args.second_opinion_model,
                                args.llm_timeout, cache, strip=args.strip_comments)
    agreed = second["verdict"] == "REAL"
    it["second_opinion"] = {"model": args.second_opinion_model, "first_verdict": "VULNERABLE",
                            "second_verdict": second["verdict"], "agreed": agreed}
    if not agreed:
        it["review"]["verdict"] = "UNCERTAIN"
        it["review"]["note"] = (f"{it['review'].get('note', '')} Second opinion "
                                f"({args.second_opinion_model}) disagreed: first=VULNERABLE, "
                                f"second={second['verdict']}.").strip()


if __name__ == "__main__":
    main()
