"""feedback.py: human answers about findings, saved on this machine only.

Command:  python3 sastllm.py feedback OUTPUT_FOLDER
It shows the findings of a finished scan one by one. You answer
  d = true bug, y = false positive, s = skip, q = quit.
Every answer is added to a local file (default ~/.sastllm/feedback.jsonl, outside the repository).

Rules:
- The only labels are the human answers. Text written by the model is shown on the screen but is never
  stored as a label, never used to match and never put into a prompt.
- A later scan uses the file only with --use-feedback (off by default):
    1. a finding whose key matches a "false" answer is marked known_false (never deleted);
    2. up to 3 code examples that a human confirmed as real bugs are put into the review prompt.
- The match key is a hash of: bug class + the flagged line + the code context the model was shown
  (comments and spaces ignored). A changed file or a different protection gives a different key.
- Nothing in this file sends data anywhere. It only reads and writes local files.
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import llm

DEFAULT_FILE = "~/.sastllm/feedback.jsonl"
MAX_EXAMPLES = 3
EXAMPLE_CHARS = 900
ANSWERS = {"d": "true", "y": "false"}
COUNTED_FILE_VERDICTS = ("HIGH", "REVIEW", "SCANNER_REAL")


def _norm(text):
    return " ".join(str(text or "").split())


def is_llm(item):
    return item.get("origin") == "discovery" or "llm-discovery" in (item.get("tools") or [])


def bug_class(item):
    """Bug class name from the CWE, else the first CWE id, else "other"."""
    name, _ = llm.checklist_for_cwe(item.get("cwe"))
    if name:
        return name
    for entry in item.get("cwe") or []:
        return str(entry).split(":")[0].strip().lower()
    return "other"


def item_key(target, item):
    """-> (key, flagged_line, snippet) or None when the file cannot be read.
    The context is the code the review prompt shows (llm.get_context), with comments removed."""
    ctx = llm.get_context(target, item["path"], item["line"], strip=True)
    if ctx is None:
        return None
    flagged = _norm(ctx["flagged_text"])
    code = "\n".join(t for t in (_norm(text) for _, text in ctx["shown"]) if t)
    raw = "\x00".join([bug_class(item), flagged, code, _norm(ctx.get("included", ""))])
    key = hashlib.sha256(raw.encode()).hexdigest()
    return key, flagged, snippet_text(target, item)


def snippet_text(target, item, context=6):
    """Real code lines around the finding, without line numbers (used for examples)."""
    loaded = llm.read_lines(target, item["path"])
    if loaded is None or not loaded[0]:
        return ""
    lines = loaded[0]
    line = min(max(item["line"], 1), len(lines))
    text = "\n".join(l.rstrip() for l in lines[max(0, line - 1 - context):line + context])
    return text[:EXAMPLE_CHARS]


class Feedback:
    """The feedback file, loaded once. Matching never looks at model text."""

    def __init__(self, path=DEFAULT_FILE):
        self.path = Path(path).expanduser()
        self.records = []
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and rec.get("answer") in ("true", "false") and rec.get("key"):
                    self.records.append(rec)
        self.by_key = {}
        for rec in self.records:
            self.by_key.setdefault(rec["key"], []).append(rec)

    def __len__(self):
        return len(self.records)

    def has(self, key):
        return key in self.by_key

    def add(self, rec):
        """Append one answer to the file now (so Ctrl-C loses nothing)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self.records.append(rec)
        self.by_key.setdefault(rec["key"], []).append(rec)

    def match(self, target, item):
        """-> ("false" | "true" | "conflict", record) or None. "conflict" = the same key has both answers."""
        k = item_key(target, item)
        if k is None:
            return None
        recs = self.by_key.get(k[0])
        if not recs:
            return None
        answers = {r["answer"] for r in recs}
        if len(answers) > 1:
            return "conflict", recs[-1]
        return answers.pop(), recs[-1]

    def examples(self, item, n=MAX_EXAMPLES):
        """Up to n code examples that a human confirmed as real bugs, same bug class, for the review prompt."""
        cls = bug_class(item)
        if cls == "other":
            return []
        ext = Path(item["path"]).suffix.lower()
        key = None
        picked, seen = [], set()
        for rec in reversed(self.records):
            if rec["answer"] != "true" or rec.get("class") != cls or not rec.get("snippet"):
                continue
            if rec["key"] in seen or any(r["answer"] == "false" for r in self.by_key[rec["key"]]):
                continue
            seen.add(rec["key"])
            picked.append(rec)
        picked.sort(key=lambda r: Path(r.get("path", "")).suffix.lower() != ext)   # same file type first (stable)
        return [{"class": r["class"], "snippet": r["snippet"]} for r in picked[:n]]


# ------------------------------------------------------------ the command

def _load(out_dir):
    data = json.loads((Path(out_dir) / "findings.json").read_text(encoding="utf-8"))
    final = {}
    fr = Path(out_dir) / "final_result.json"
    if fr.exists():
        files = (json.loads(fr.read_text(encoding="utf-8")).get("final_verdict") or {}).get("files", {})
        final = {p: (f.get("verdict") if isinstance(f, dict) else f) for p, f in files.items()}
    return data, final


def _is_counted(item):
    v = (item.get("review") or {}).get("verdict")
    return v == "VULNERABLE" if is_llm(item) else v == "REAL"


def main(argv, input_fn=input, out=print):
    import argparse
    p = argparse.ArgumentParser(prog="sastllm.py feedback",
                                description="Answer d (true bug) / y (false positive) / s (skip) / q (quit) for the "
                                            "findings of a finished scan. Answers are saved on this machine only.")
    p.add_argument("output_folder", help="the --out folder of a finished scan (findings.json inside)")
    p.add_argument("--feedback-file", default=DEFAULT_FILE, help=f"where answers are saved (default {DEFAULT_FILE})")
    p.add_argument("--all", action="store_true", help="also show findings that the scan did not count")
    p.add_argument("--redo", action="store_true", help="ask again for findings that already have an answer")
    args = p.parse_args(argv)

    try:
        data, file_verdicts = _load(args.output_folder)
    except (OSError, ValueError) as e:
        out(f"Error: cannot read findings.json in {args.output_folder}: {e}")
        return 2
    target = (data.get("meta") or {}).get("target")
    if not target or not Path(target).is_dir():
        out(f"Error: the scanned folder is not there any more ({target}). The code is needed to show and match findings.")
        return 2
    fb = Feedback(args.feedback_file)
    order = {v: i for i, v in enumerate(("HIGH", "SCANNER_REAL", "REVIEW", "REVIEW_LOW", "SCANNER_UNCERTAIN",
                                         "SCANNER_DISMISSED", "KNOWN_FALSE", "CLEAN"))}
    todo = []
    for it in data["findings"]:
        if not args.all and not (_is_counted(it) and file_verdicts.get(it["path"], "REVIEW") in COUNTED_FILE_VERDICTS):
            continue
        k = item_key(target, it)
        if k is None:
            continue
        if fb.has(k[0]) and not args.redo:
            continue
        todo.append((order.get(file_verdicts.get(it["path"], "CLEAN"), 9), it["path"], it["line"], it, k))
    todo.sort(key=lambda t: t[:3])
    if not todo:
        out("Nothing to ask: no counted finding without an answer. (Use --all or --redo to see more.)")
        return 0
    out(f"{len(todo)} finding(s) to answer. Answers are saved in {fb.path}")
    out("d = true bug   y = false positive   s = skip   q = quit\n")
    saved = {"true": 0, "false": 0}
    for n, (_, _, _, it, (key, flagged, snippet)) in enumerate(todo, 1):
        review = it.get("review") or {}
        origin = "LLM discovery" if is_llm(it) else ", ".join(t for t in it.get("tools", []))
        out("=" * 72)
        out(f"[{n}/{len(todo)}] {it['path']}:{it['line']}   class: {bug_class(it)}   found by: {origin}")
        out(f"File verdict: {file_verdicts.get(it['path'], '-')}   Finding verdict: {review.get('verdict', '-')}")
        out(llm.snippet_for_report(target, it["path"], it["line"], context=5))
        said = _norm((it.get("messages") or [""])[0] if isinstance(it.get("messages"), list) else it.get("messages"))
        out(f"Model said (shown only, never saved as a label): {said[:300]}")
        while True:
            try:
                ans = input_fn("Answer [d/y/s/q]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = "q"
            if ans in ("d", "y", "s", "q"):
                break
            out("Please type d, y, s or q.")
        if ans == "q":
            break
        if ans == "s":
            continue
        rec = {"v": 1, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "answer": ANSWERS[ans],
               "class": bug_class(it), "cwe": it.get("cwe") or [], "path": it["path"], "line": it["line"],
               "origin": "discovery" if is_llm(it) else "scanner", "folder": Path(target).name,
               "key": key, "flagged": flagged, "snippet": snippet,
               "model_verdict": review.get("verdict", "")}   # audit only: never used to match or in prompts
        fb.add(rec)
        saved[rec["answer"]] += 1
    out(f"\nSaved: {saved['true']} true, {saved['false']} false. File: {fb.path}")
    return 0
