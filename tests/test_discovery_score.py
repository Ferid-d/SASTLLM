"""Unit tests for discovery --yes-no-score / --score-limit.

No Ollama: llm._http_json (score) and llm.ask_ollama (full answer) are replaced by fakes.
Only synthetic files in a temp folder are used, never the test labs.

Run (from the repo root): python3 -I tests/test_discovery_score.py -v
"""
import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import discovery  # noqa: E402
import llm  # noqa: E402

CODE = "<?php\n$id = $_GET['id'];\nmysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");\n"
BUG = {"bug_class": "SQL injection", "cwe": "CWE-89", "source": "s", "sink": "k", "line": 3,
       "evidence": "mysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");",
       "severity": "high", "confidence": "high", "description": "d", "fix": "f"}


def answer(bug, empty, other=0.0):
    probs = {" [{": bug, " []": empty, " null": other}
    return {"logprobs": [{"top_logprobs": [{"token": t, "logprob": math.log(p)}
                                           for t, p in probs.items() if p > 0]}]}


class Score(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.target = Path(self.tmp.name)
        (self.target / "a.php").write_text(CODE)
        self.cache = llm.Cache(self.target / "cache.json")
        self.score_calls, self.full_calls = [], []
        self.reply, self.bugs = answer(0.9, 0.1), [BUG]
        self.saved = llm._http_json, llm.ask_ollama

        def http(url, payload=None, timeout=30):
            self.score_calls.append(payload)
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

        def ask(base_url, model, messages, timeout, schema=None, num_predict=None):
            self.full_calls.append(messages)
            return json.dumps({"vulnerabilities": self.bugs})
        llm._http_json, llm.ask_ollama = http, ask

    def tearDown(self):
        llm._http_json, llm.ask_ollama = self.saved
        self.tmp.cleanup()

    def run_file(self, **kw):
        return discovery.discover_file(self.target, "a.php", "http://x", "m", 5, self.cache, **kw)

    def test_off_by_default(self):
        items, info = self.run_file()
        self.assertEqual((len(self.score_calls), len(self.full_calls), len(items)), (0, 1, 1))
        self.assertEqual(info["scores"], [])

    def test_above_limit_same_result_as_off(self):
        items, info = self.run_file(score_limit=0.5)
        self.assertAlmostEqual(info["scores"][0], 0.9)
        plain, _ = discovery.discover_file(self.target, "a.php", "http://x", "m", 5,
                                           llm.Cache(self.target / "c2.json"))
        self.assertEqual(items, plain)
        sent = self.score_calls[0]["messages"]
        self.assertEqual(sent[:-1], self.full_calls[0])  # same prompt, only the answer is started
        self.assertEqual(sent[-1], {"role": "assistant", "content": discovery.SCORE_START})

    def test_at_or_below_limit_skips_full_answer(self):
        for bug in (0.5, 0.1):
            self.cache.data.clear()
            self.reply = answer(bug, 1 - bug)
            items, info = self.run_file(score_limit=0.5)
            self.assertEqual(items, [])
            self.assertAlmostEqual(info["scores"][0], bug)
        self.assertEqual(self.full_calls, [])

    def test_limit_can_change_without_new_score_calls(self):
        self.reply = answer(0.3, 0.7)
        self.assertEqual(self.run_file(score_limit=0.5)[0], [])
        self.assertEqual(len(self.run_file(score_limit=0.2)[0]), 1)
        self.assertEqual(len(self.score_calls), 1)

    def test_score_failure_uses_full_answer(self):
        for bad in (OSError("down"), {"message": {}}, answer(0.1, 0.1, 0.8)):
            self.cache.data.clear()
            self.reply = bad
            items, info = self.run_file(score_limit=0.5)
            self.assertEqual(items[0]["review"]["verdict"], "VULNERABLE")
            self.assertEqual((info["scores"], len(info["score_errors"])), ([None], 1))

    def test_high_score_with_empty_answer_is_uncertain(self):
        self.bugs = []
        items, _ = self.run_file(score_limit=0.5)
        self.assertEqual([i["review"]["verdict"] for i in items], ["UNCERTAIN"])
        self.assertEqual(self.run_file()[0], [])  # without the score nothing is added

    def test_wrong_options_are_refused(self):
        for opts in (["--tools", "semgrep", "--yes-no-score"], ["--tools", "none", "--score-limit", "0.4"],
                     ["--tools", "none", "--yes-no-score", "--score-limit", "1.5"]):
            r = subprocess.run([sys.executable, str(ROOT / "sastllm.py"), str(self.target), *opts],
                               capture_output=True, text=True, cwd=self.target)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
