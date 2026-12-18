"""Scanner runners for sastllm: Semgrep, CodeQL, Gitleaks.

Every runner returns a dict:
  {"tool": str, "status": "ok" | "skipped" | "failed",
   "findings": [...], "notes": [...], "seconds": float}

A failing tool never stops the other tools.
"""
import json
import os
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

TOOLS = ("semgrep", "codeql", "gitleaks")

# Folders that are never scanned for language detection.
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "site-packages", ".tox", ".mypy_cache", "sastllm-out",
}

# CodeQL languages that can be analyzed without a build step.
LANGUAGES = {
    "python": {"ext": {".py"}, "pack": "codeql/python-queries", "extra": []},
    "javascript-typescript": {
        "ext": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
        "pack": "codeql/javascript-queries", "extra": [],
    },
    "java-kotlin": {
        "ext": {".java", ".kt"}, "pack": "codeql/java-queries",
        "extra": ["--build-mode=none"],
    },
    "ruby": {"ext": {".rb"}, "pack": "codeql/ruby-queries", "extra": []},
    "csharp": {
        "ext": {".cs"}, "pack": "codeql/csharp-queries",
        "extra": ["--build-mode=none"],
    },
    "go": {"ext": {".go"}, "pack": "codeql/go-queries", "extra": []},
}

# Languages we see but do not analyze with CodeQL (they need a build).
NEEDS_BUILD = {
    ".c": "C/C++", ".h": "C/C++", ".cpp": "C/C++", ".cc": "C/C++",
    ".hpp": "C/C++", ".swift": "Swift", ".rs": "Rust",
}


# ---------------------------------------------------------------- helpers

def _result(tool):
    return {"tool": tool, "status": "ok", "findings": [], "notes": [], "seconds": 0.0}


def _tail(text, lines=6, chars=600):
    text = (text or "").strip()
    if not text:
        return "(no output)"
    return "\n".join(text.splitlines()[-lines:])[-chars:]


def _run(cmd, timeout, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)


# Semgrep must not phone home: no metrics, no version check. Semgrep itself refuses
# "--config auto" while metrics are off, so this is skipped only for an explicit "auto".
SEMGREP_OFFLINE_ENV = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}


def semgrep_env(configs):
    """Environment for one Semgrep call (None = unchanged, only when "auto" is used)."""
    if "auto" in configs:
        return None
    env = dict(os.environ)
    env.update(SEMGREP_OFFLINE_ENV)
    return env


def _inside(path, parent):
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def rel_path(raw, target):
    """Turn any path a scanner reports into a path relative to the target folder."""
    raw = str(raw)
    if raw.startswith("file://"):
        raw = raw[len("file://"):]
    p = Path(raw)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(target).as_posix()
        except ValueError:
            return p.as_posix()
    for base in (target, Path.cwd()):
        cand = base / p
        if cand.exists():
            try:
                return cand.resolve().relative_to(target).as_posix()
            except ValueError:
                return cand.resolve().as_posix()
    return p.as_posix()


def _finding(tool, rule, message, path, line, severity, target, meta=None):
    try:
        line = int(line)
    except (TypeError, ValueError):
        line = 1
    return {
        "tool": tool,
        "rule": str(rule),
        "message": " ".join(str(message).split()),
        "path": rel_path(path, target),
        "line": max(line, 1),
        "severity": str(severity or "").lower(),
        "meta": meta or {},
    }


def detect_languages(target):
    """Count source files per CodeQL language. Returns (languages, needs_build)."""
    ext_to_lang = {e: lang for lang, spec in LANGUAGES.items() for e in spec["ext"]}
    langs, other = Counter(), Counter()
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext in ext_to_lang:
                langs[ext_to_lang[ext]] += 1
            elif ext in NEEDS_BUILD:
                other[NEEDS_BUILD[ext]] += 1
    return langs, other


CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".php", ".java", ".kt", ".rb", ".go",
    ".cs", ".c", ".h", ".cpp", ".cc", ".hpp", ".rs", ".swift", ".html", ".htm", ".sh", ".sql",
    ".yml", ".yaml", ".json", ".xml", ".env", ".ini", ".conf", ".txt",
}


def count_files(target):
    """Return (all files, files with a known source or config extension), skipping junk folders."""
    total = known = 0
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            total += 1
            if os.path.splitext(name)[1].lower() in CODE_EXTENSIONS:
                known += 1
    return total, known


# ---------------------------------------------------------------- Semgrep

def run_semgrep(target, out_dir, timeout, config="auto", extra_args=None):
    res = _result("semgrep")
    t0 = time.time()
    exe = shutil.which("semgrep")
    if not exe:
        res["status"] = "skipped"
        res["notes"].append("semgrep not found in PATH (install: pipx install semgrep)")
        return res

    json_path = out_dir / "semgrep.json"
    json_path.unlink(missing_ok=True)
    # Semgrep's CLI takes one config per --config flag; a comma separated string
    # (for example "auto,p/php,p/owasp-top-ten") is split into repeated flags here.
    configs = [c.strip() for c in config.split(",") if c.strip()]
    cmd = [exe, "scan", "--json", "--output", str(json_path)]
    for c in configs:
        cmd += ["--config", c]
    cmd += list(extra_args or [])
    if _inside(out_dir, target):
        cmd += ["--exclude", out_dir.name]
    cmd.append(str(target))

    try:
        proc = _run(cmd, timeout, env=semgrep_env(configs))
    except subprocess.TimeoutExpired:
        res["status"] = "failed"
        res["notes"].append(f"semgrep timed out after {timeout}s")
        res["seconds"] = time.time() - t0
        return res
    except OSError as e:
        res["status"] = "failed"
        res["notes"].append(f"could not start semgrep: {e}")
        return res

    if not json_path.exists():
        res["status"] = "failed"
        res["notes"].append(f"semgrep produced no output (exit {proc.returncode}): {_tail(proc.stderr)}")
        if "auto" in configs and any(w in (proc.stderr or "") for w in ("semgrep.dev", "ProxyError", "ConnectionError", "Max retries")):
            res["notes"].append("--config auto downloads rules from semgrep.dev and needs internet. "
                                "Check your connection, or pass --semgrep-config with a local rules folder.")
        res["seconds"] = time.time() - t0
        return res

    try:
        data = json.loads(json_path.read_text())
    except (OSError, ValueError) as e:
        res["status"] = "failed"
        res["notes"].append(f"semgrep output is not valid JSON: {e}")
        res["seconds"] = time.time() - t0
        return res

    if proc.returncode not in (0, 1):
        res["notes"].append(f"semgrep exit code {proc.returncode} (results were still read)")
    for r in data.get("results", []):
        extra = r.get("extra", {})
        rule_meta = extra.get("metadata", {}) or {}
        meta = {k: rule_meta[k] for k in ("cwe", "confidence", "likelihood") if rule_meta.get(k) is not None}
        res["findings"].append(_finding(
            "Semgrep", r.get("check_id", "?"), extra.get("message", ""),
            r.get("path", ""), r.get("start", {}).get("line", 1),
            extra.get("severity", ""), target, meta=meta))
    n_err = len(data.get("errors", []))
    if n_err:
        res["notes"].append(f"semgrep reported {n_err} non-fatal error(s), for example files it could not parse")
    res["seconds"] = time.time() - t0
    return res


# ---------------------------------------------------------------- CodeQL

def _parse_sarif(path, target):
    data = json.loads(Path(path).read_text())
    out = []
    for run in data.get("runs", []):
        for r in run.get("results", []):
            locs = r.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri")
            if not uri:
                continue
            line = phys.get("region", {}).get("startLine", 1)
            out.append(_finding(
                "CodeQL", r.get("ruleId", "?"), r.get("message", {}).get("text", ""),
                uri, line, r.get("level", ""), target))
    return out


def run_codeql(target, out_dir, timeout):
    res = _result("codeql")
    t0 = time.time()
    exe = shutil.which("codeql")
    if not exe:
        res["status"] = "skipped"
        res["notes"].append("codeql not found in PATH (add the codeql folder to PATH)")
        return res

    langs, other = detect_languages(target)
    for name, count in other.items():
        res["notes"].append(f"{count} {name} file(s) found: skipped, CodeQL needs a build for this language")
    usable = []
    for lang, count in langs.items():
        if lang == "go" and not shutil.which("go"):
            res["notes"].append(f"{count} Go file(s) found: skipped, Go is not installed")
            continue
        usable.append(lang)
    if not usable:
        res["status"] = "skipped"
        res["notes"].append("no source files in a language CodeQL can analyze here")
        res["seconds"] = time.time() - t0
        return res

    work = out_dir / "codeql"
    work.mkdir(parents=True, exist_ok=True)
    done = 0
    for lang in usable:
        spec = LANGUAGES[lang]
        db = work / f"db-{lang}"
        sarif = work / f"{lang}.sarif"
        sarif.unlink(missing_ok=True)
        steps = [
            ("database create", [exe, "database", "create", str(db), f"--language={lang}",
                                 f"--source-root={target}", "--overwrite", *spec["extra"]]),
            ("database analyze", [exe, "database", "analyze", str(db), spec["pack"],
                                  "--format=sarif-latest", f"--output={sarif}", "--threads=0"]),
        ]
        ok = True
        for label, cmd in steps:
            try:
                proc = _run(cmd, timeout)
            except subprocess.TimeoutExpired:
                res["notes"].append(f"[{lang}] codeql {label} timed out after {timeout}s")
                ok = False
                break
            except OSError as e:
                res["notes"].append(f"[{lang}] could not start codeql: {e}")
                ok = False
                break
            if proc.returncode != 0:
                res["notes"].append(f"[{lang}] codeql {label} failed (exit {proc.returncode}): {_tail(proc.stderr)}")
                ok = False
                break
        if not ok:
            continue
        try:
            res["findings"].extend(_parse_sarif(sarif, target))
            done += 1
        except (OSError, ValueError) as e:
            res["notes"].append(f"[{lang}] could not read SARIF file: {e}")
    if done == 0:
        res["status"] = "failed"
    elif done < len(usable):
        res["notes"].append(f"only {done} of {len(usable)} language(s) were analyzed")
    res["seconds"] = time.time() - t0
    return res


# ---------------------------------------------------------------- Gitleaks

def run_gitleaks(target, out_dir, timeout):
    res = _result("gitleaks")
    t0 = time.time()
    exe = shutil.which("gitleaks")
    if not exe:
        res["status"] = "skipped"
        res["notes"].append("gitleaks not found in PATH (install: sudo apt install gitleaks)")
        return res

    report = out_dir / "gitleaks.json"
    report.unlink(missing_ok=True)
    common = ["--report-format", "json", "--report-path", str(report),
              "--exit-code", "0", "--redact", "--no-banner"]
    # New versions use "dir"; old versions use "detect --no-git".
    attempts = [
        [exe, "dir", str(target), *common],
        [exe, "detect", "--no-git", "--source", str(target), *common],
    ]
    proc = None
    for cmd in attempts:
        try:
            proc = _run(cmd, timeout)
        except subprocess.TimeoutExpired:
            res["status"] = "failed"
            res["notes"].append(f"gitleaks timed out after {timeout}s")
            res["seconds"] = time.time() - t0
            return res
        except OSError as e:
            res["status"] = "failed"
            res["notes"].append(f"could not start gitleaks: {e}")
            return res
        if report.exists() or proc.returncode == 0:
            break
        if "unknown command" not in (proc.stderr or "").lower():
            break

    if not report.exists():
        if proc is not None and proc.returncode == 0:
            res["notes"].append("gitleaks wrote no report file: treated as no leaks found")
        else:
            res["status"] = "failed"
            code = proc.returncode if proc is not None else "?"
            res["notes"].append(f"gitleaks failed (exit {code}): {_tail(proc.stderr if proc else '')}")
        res["seconds"] = time.time() - t0
        return res

    try:
        data = json.loads(report.read_text() or "[]") or []
    except (OSError, ValueError) as e:
        res["status"] = "failed"
        res["notes"].append(f"gitleaks report is not valid JSON: {e}")
        res["seconds"] = time.time() - t0
        return res

    for r in data:
        msg = r.get("Description") or "Possible hardcoded secret"
        res["findings"].append(_finding(
            "Gitleaks", r.get("RuleID", "?"), f"{msg} (secret value redacted)",
            r.get("File", ""), r.get("StartLine", 1), "high", target))
    res["seconds"] = time.time() - t0
    return res


RUNNERS = {
    "semgrep": run_semgrep,
    "codeql": run_codeql,
    "gitleaks": run_gitleaks,
}


# ---------------------------------------------------------------- merging

def merge_findings(results, out_dir, target):
    """Merge findings from all tools: one entry per (file, line)."""
    merged = {}
    for res in results:
        for f in res["findings"]:
            full = (target / f["path"])
            if _inside(full, out_dir) and _inside(out_dir, target):
                continue  # never report on our own output files
            item = merged.setdefault((f["path"], f["line"]), {
                "path": f["path"], "line": f["line"],
                "tools": [], "rules": [], "messages": [], "severities": [],
                "cwe": [], "semgrep_confidence": "", "semgrep_likelihood": "",
            })
            if f["tool"] not in item["tools"]:
                item["tools"].append(f["tool"])
            entry = f"{f['tool']}: {f['rule']}"
            if entry not in item["rules"]:
                item["rules"].append(entry)
                item["messages"].append(f"{f['tool']}: {f['message']}")
                item["severities"].append(f"{f['tool']}: {f['severity']}" if f["severity"] else f["tool"])
            meta = f.get("meta") or {}
            cwe = meta.get("cwe")
            if cwe:
                for c in (cwe if isinstance(cwe, list) else [cwe]):
                    if c not in item["cwe"]:
                        item["cwe"].append(c)
            if not item["semgrep_confidence"] and meta.get("confidence"):
                item["semgrep_confidence"] = str(meta["confidence"])
            if not item["semgrep_likelihood"] and meta.get("likelihood"):
                item["semgrep_likelihood"] = str(meta["likelihood"])
    items = sorted(merged.values(), key=lambda x: (x["path"], x["line"]))
    for i, item in enumerate(items, 1):
        item["id"] = i
    return items
