"""--reason-first. Fake Ollama, temp files only: python3 -I tests/test_discovery_reason.py -v"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import discovery  # noqa: E402
import llm  # noqa: E402

CODE = "<?php\n$id = $_GET['id'];\n$q = \"SELECT * FROM u WHERE id = '$id'\";\nmysqli_query($c, $q);\n"
BUG = {"bug_class": "SQL injection", "cwe": "CWE-89", "source": "$_GET['id'] line 2", "sink": "mysqli_query",
       "line": 4, "evidence": "mysqli_query($c, $q);", "severity": "high", "confidence": "high",
       "description": "d" * 1000, "fix": "prepare"}


class ReasonFirst(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "a.php").write_text(CODE)
        self.cache = llm.Cache(self.dir / "c.json")
        self.calls, self.texts, self.answer = [], ["Step 1 - $_GET['id'] on line 2"], [BUG]
        self.addCleanup(setattr, llm, "_http_json", llm._http_json)
        llm._http_json = self.fake

    def fake(self, url, payload=None, timeout=0):
        self.calls.append(payload)
        if "format" in payload:
            return {"message": {"content": json.dumps({"vulnerabilities": self.answer})}}
        return {"message": {"content": self.texts[min(len(self.calls), len(self.texts)) - 1]}}

    def run_file(self, **kw):
        return discovery.discover_file(self.dir, "a.php", "http://x", "m", 5, self.cache, **kw)

    def test_two_turns_and_same_json(self):
        items, info = self.run_file(reason_first=True)
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn("format", self.calls[0])  # turn 1 is free text
        self.assertEqual(self.calls[1]["format"], discovery.DISCOVERY_SCHEMA)
        self.assertEqual([m["role"] for m in self.calls[1]["messages"]], ["system", "user", "assistant", "user"])
        self.assertEqual(self.calls[1]["messages"][2]["content"], self.texts[0])
        self.assertEqual(info["reasoning"], self.texts)
        self.assertEqual(items[0]["review"]["verdict"], "VULNERABLE")
        self.assertIn("d" * 1000, items[0]["messages"][0])  # long trace is not cut

    def test_safe_file_keeps_reasoning(self):
        self.answer = []
        items, info = self.run_file(reason_first=True)
        self.assertEqual((items, info["reasoning"], info["failed_parts"]), ([], self.texts, 0))

    def test_no_reasoning_is_a_failure_not_safe(self):
        self.texts = [" "]
        items, info = self.run_file(reason_first=True)
        self.assertEqual((items, info["failed_parts"], len(self.calls)), ([], 1, 2))

    def test_cached_and_separate_from_normal(self):
        self.run_file(reason_first=True)
        _, info = self.run_file(reason_first=True)
        self.assertTrue(info["cached"])
        self.assertEqual(len(self.calls), 2)
        self.run_file()
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.calls[2]["messages"][0]["content"], discovery.DISCOVERY_SYSTEM_PROMPT)

    def test_prompt_fits_context(self):
        lines = ["$a = foo($b, $c);" * 3] * 2000
        for first, last in discovery._parts(lines, "a.php", reason=True):
            m = discovery.build_messages("a.php", lines, first, last, 1, 2, system=discovery.REASON_SYSTEM_PROMPT)
            size = (sum(len(x["content"]) for x in m) + len(discovery.REASON_JSON_PROMPT)) / llm.CHARS_PER_TOKEN
            self.assertLessEqual(size + discovery.REASON_NUM_PREDICT + discovery.DISCOVERY_NUM_PREDICT, llm.NUM_CTX)


if __name__ == "__main__":
    unittest.main()
