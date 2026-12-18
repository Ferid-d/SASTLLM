#!/usr/bin/env python3
"""Doctor check: is this machine ready to run sastllm?  Run: python3 doctor.py

It only looks (version commands, one local HTTP request to Ollama). It changes nothing
and sends no code anywhere. Exit code 0 = all required parts found, 1 = something required is missing.
"""
import argparse
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODELS = ["qwen2.5-coder:7b"]            # needed for the default runs


def version_line(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0] if text else "(no output)"
    except Exception as exc:  # not installed, or not runnable
        return None if isinstance(exc, FileNotFoundError) else f"(failed: {exc})"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ollama-url", default="http://localhost:11434")
    args = ap.parse_args()
    problems, warnings = [], []

    def line(status, name, detail):
        print(f"[{status:4}] {name}: {detail}")

    if sys.version_info >= (3, 10):
        line("ok", "Python", sys.version.split()[0])
    else:
        line("FAIL", "Python", f"{sys.version.split()[0]} (3.10 or newer needed; the tool was tested on 3.14)")
        problems.append("python")

    if sys.prefix != sys.base_prefix:
        line("ok", "virtual environment", "active")
    else:
        line("warn", "virtual environment", "not active (run: . .venv/bin/activate)")
        warnings.append("venv")

    for name, cmd, required, why in (
            ("git", ["git", "--version"], True, "needed to clone the repository"),
            ("curl", ["curl", "--version"], False, "needed for the Ollama and Gitleaks install steps"),
            ("Semgrep", ["semgrep", "--version"], True, "scanner (pip install -r requirements.txt)"),
            ("Gitleaks", ["gitleaks", "version"], True, "secret scanner, used by --combine"),
            ("CodeQL", ["codeql", "version"], False, "optional, not used by --combine")):
        found = shutil.which(cmd[0]) is not None
        if not found:
            line("FAIL" if required else "warn", name, f"not found in PATH ({why})")
            (problems if required else warnings).append(name)
        else:
            v = version_line(cmd) or "found"
            line("ok", name, "found (version not reported)" if "set by build process" in v else v)
            if name == "Semgrep" and "1.190.0" not in v:
                line("warn", "Semgrep version", f"tested with 1.190.0 (requirements.txt), found {v}")
                warnings.append("semgrep version")

    rules = ROOT / "rules" / "semgrep-php"
    n_rules = len(list(rules.rglob("*.yaml"))) if rules.is_dir() else 0
    if n_rules:
        line("ok", "PHP Semgrep rules", f"{n_rules} files in rules/semgrep-php")
    else:
        line("FAIL", "PHP Semgrep rules", "rules/semgrep-php is missing or empty")
        problems.append("rules")

    prot = ROOT / "protections" / "protections.json"
    try:
        n_prot = len(json.loads(prot.read_text()))
        line("ok", "protections.json", f"{n_prot} entries")
    except Exception as exc:
        line("FAIL", "protections.json", f"cannot read ({exc})")
        problems.append("protections")

    try:
        with urllib.request.urlopen(args.ollama_url.rstrip("/") + "/api/tags", timeout=5) as r:
            have = {m["name"] for m in json.load(r).get("models", [])}
        line("ok", "Ollama", f"reachable at {args.ollama_url}, {len(have)} models installed")
        for m in MODELS:
            if m in have:
                line("ok", f"model {m}", "installed")
            else:
                line("FAIL", f"model {m}", f"missing: run  ollama pull {m}")
                problems.append(m)
    except Exception as exc:
        line("FAIL", "Ollama", f"not reachable at {args.ollama_url} ({exc}). Start it with: ollama serve")
        problems.append("ollama")

    print()
    if problems:
        print("NOT READY. Missing required parts:", ", ".join(problems))
        return 1
    print("READY." + (f" Optional parts missing: {', '.join(warnings)}." if warnings else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
