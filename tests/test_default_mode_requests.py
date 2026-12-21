"""Proof that the default (Ollama) mode sends exactly what it sent before.

A fake Ollama on 127.0.0.1 records every request. sastllm runs a small project
against it, with fixed scanner findings, and the requests, cache keys and outputs
are compared with tests/golden_default_mode.json, which was recorded with the code
from before the remote model mode existed.

    python3 -I tests/test_default_mode_requests.py
To record a new reference after an intended change to prompts or settings:
    UPDATE_GOLDEN=1 python3 -I tests/test_default_mode_requests.py
"""
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sastllm  # noqa: E402
import scanners  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "golden_default_mode.json"

PROJECT = {
    "index.php": "<?php\n// look up a user\n$id = $_GET['id'];\n"
                 "$sql = \"SELECT * FROM users WHERE id = $id\";\nmysqli_query($db, $sql);\n",
    "safe.php": "<?php\n$safe_marker = 1;\necho htmlspecialchars($_GET['q']);\n",
    "config.php": "<?php\n$db_password = 'Xq7-zkP2m9RtLw4v';\n$host = 'db';\n",
    "flaky.php": "<?php\n$flaky_marker = 1;\ninclude $_GET['page'];\n",
    "long.php": "<?php\n" + "".join(f"$filler_{n} = 'some ordinary value number {n}';\n" for n in range(700))
                + "echo $_GET['name'];\n",
    "exploit/poc.php": "<?php\n$poc_marker = 1;\nsystem($_GET['c']);\n",
}

FINDINGS = {
    "semgrep": [("index.php", 4, "php.sqli", "SQL built from user input", ["CWE-89"]),
                ("safe.php", 3, "php.xss", "echo of user input", ["CWE-79"]),
                ("flaky.php", 3, "php.lfi", "include of user input", ["CWE-98"])],
    "gitleaks": [("config.php", 2, "generic-api-key", "possible secret", [])],
}

RUNS = {
    "combine": ["--combine", "--protect-v2"],
    "all_stages": ["--combine", "--with-roles", "--second-opinion-model", "second:7b",
                   "--second-opinion", "all", "--fallback-model", "fallback:7b"],
    "reason_first": ["--tools", "none", "--discover", "--reason-first"],
}


def fake_scanner(tool):
    def run(target, out_dir, timeout, *extra):
        found = [{"tool": tool, "path": p, "line": n, "rule": rule, "message": msg,
                  "severity": "WARNING", "meta": {"cwe": cwe}} for p, n, rule, msg, cwe in FINDINGS[tool]]
        return {"tool": tool, "status": "ok", "findings": found, "notes": [], "seconds": 0.0}
    return run


def evidence_line(text):
    """(number, code) of the first line of a prompt that reaches a dangerous sink."""
    for line in text.splitlines():
        m = re.match(r"\s*(\d+)(?:  |: | \| )(.*(?:SELECT|echo \$_GET|include|system).*)", line)
        if m:
            return int(m.group(1)), m.group(2).strip()
    return 1, "nothing"


def fake_answer(payload):
    """What the fake model says. It depends only on the request, so runs repeat exactly."""
    messages = payload["messages"]
    user = "\n".join(m["content"] for m in messages if m["role"] == "user")
    if payload.get("logprobs"):
        low = "safe_marker" in user
        return {"logprobs": [{"token": "[", "top_logprobs": [
            {"token": " []", "logprob": -0.05 if low else -4.0},
            {"token": " [{", "logprob": -4.0 if low else -0.05}]}], "message": {"content": "["}}
    schema = payload.get("format")
    if schema is None:  # the reasoning turn of --reason-first
        return {"message": {"content": "The value comes from the request and reaches the sink."}}
    if "flaky_marker" in user and payload["model"] == "qwen2.5-coder:7b":
        return {"message": {"content": "not json"}}
    fields = schema["properties"]
    number, code = evidence_line(user)
    if "role" in fields:
        role = "exploit_poc" if "poc_marker" in user else "application"
        answer = {"role": role, "confidence": "high", "reason": "test"}
    elif "vulnerabilities" in fields:
        answer = {"vulnerabilities": [] if "safe_marker" in user or code == "nothing" else [{
            "bug_class": "SQL injection", "cwe": "CWE-89", "source": "GET", "sink": "query",
            "line": number, "evidence": code, "severity": "high", "confidence": "high",
            "description": "user input reaches the sink", "fix": "use a prepared statement"}]}
    else:
        answer = {"source": "GET", "sink": "sink", "sanitization": "no", "exploitable": "yes",
                  "evidence": code, "verdict": "FALSE_POSITIVE" if "safe_marker" in user else "REAL",
                  "severity": "high", "confidence": "high", "fix": "escape it"}
    return {"message": {"content": json.dumps(answer)}}


class FakeOllama(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append(["GET", self.path, "", ""])
        self._reply({"models": [{"name": n} for n in ("qwen2.5-coder:7b", "second:7b", "fallback:7b")]})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append(["POST", self.path, self.headers["Content-Type"],
                                 hashlib.sha256(body).hexdigest()])
        self._reply(fake_answer(json.loads(body)))


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def normalise(text, tmp):
    text = text.replace(str(tmp), "<TMP>")
    text = re.sub(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(?::\d\d)?", "<DATE>", text)
    text = re.sub(r"\b\d+m\d\ds\b|\b\d+s\b", "<TIME>", text)
    return re.sub(r'"seconds": [\d.]+', '"seconds": 0', text)


def record(extra_args):
    """One whole sastllm run against the fake Ollama -> everything observable."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp).resolve()
        target, out = tmp / "project", tmp / "out"
        for name, text in PROJECT.items():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            (target / name).write_text(text)
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
        server.seen = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        argv = ["sastllm.py", str(target), *extra_args, "--out", str(out),
                "--ollama-url", f"http://127.0.0.1:{server.server_address[1]}"]
        printed = io.StringIO()
        try:
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(printed), \
                    mock.patch.dict(scanners.RUNNERS, {t: fake_scanner(t) for t in FINDINGS}), \
                    mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1"}):
                sastllm.main()
        finally:
            server.shutdown()
            server.server_close()
        cache = json.loads((out / "llm_cache.json").read_text())
        stdout = normalise(printed.getvalue(), tmp)
        stdout = re.sub(r"127\.0\.0\.1:\d+", "<OLLAMA>", stdout)
        return {
            "requests": server.seen,
            "cache_keys": sorted(cache),
            "outputs": {name: sha(normalise((out / name).read_text(), tmp))
                        for name in ("report.md", "findings.json", "final_result.json")},
            "stdout": sha(stdout),
        }


class DefaultModeUnchangedTests(unittest.TestCase):
    maxDiff = None

    def test_requests_cache_keys_and_outputs_match_the_reference(self):
        got = {name: record(args) for name, args in RUNS.items()}
        if os.environ.get("UPDATE_GOLDEN"):
            GOLDEN.write_text(json.dumps(got, indent=1) + "\n")
        want = json.loads(GOLDEN.read_text())
        for name in RUNS:
            for part in ("requests", "cache_keys", "outputs", "stdout"):
                with self.subTest(run=name, part=part):
                    self.assertEqual(got[name][part], want[name][part])


if __name__ == "__main__":
    unittest.main()
