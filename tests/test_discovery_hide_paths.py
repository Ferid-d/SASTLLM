"""Unit tests for discovery --hide-paths (and --strip-comments together with it).

No Ollama: llm.ask_ollama is replaced by a fake that records every prompt.
Only synthetic files in a temp folder are used, never the test labs.

Run (from the repo root): python3 -I tests/test_discovery_hide_paths.py -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import discovery  # noqa: E402
import llm  # noqa: E402

REAL = "vulnerabilities/sqli/source/low.php"
CODE = """<?php
// secret comment: this is the low level
$id = $_GET['id'];
$q = "SELECT * FROM users WHERE id = '$id'";
mysqli_query($conn, $q);
"""


class FakeOllama:
    def __init__(self):
        self.prompts = []

    def __call__(self, base_url, model, messages, timeout, schema=None, num_predict=None):
        self.prompts.append(messages)
        return json.dumps({"vulnerabilities": [{
            "bug_class": "SQL injection", "cwe": "CWE-89", "source": "$_GET['id']",
            "sink": "mysqli_query", "line": 5, "evidence": "mysqli_query($conn, $q);",
            "severity": "high", "confidence": "high", "description": "d", "fix": "f"}]})


class HidePaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.target = Path(self.tmp.name) / "app"
        (self.target / REAL).parent.mkdir(parents=True)
        (self.target / REAL).write_text(CODE)
        self.cache = llm.Cache(Path(self.tmp.name) / "cache.json")
        self.fake = FakeOllama()
        self._real_ask = llm.ask_ollama
        llm.ask_ollama = self.fake

    def tearDown(self):
        llm.ask_ollama = self._real_ask
        self.tmp.cleanup()

    def run_file(self, path=REAL, **kw):
        return discovery.discover_file(self.target, path, "http://x", "m", 5, self.cache, **kw)

    def user_prompt(self, n=-1):
        return self.fake.prompts[n][1]["content"]

    def test_prompt_shows_neutral_name_and_result_keeps_real_path(self):
        items, info = self.run_file(hide_paths=True)
        user = self.user_prompt()
        self.assertTrue(user.startswith("File: file.php\n"))
        self.assertNotIn("low.php", user)
        self.assertNotIn("vulnerabilities/", user)
        self.assertNotIn("source/", user)
        self.assertEqual([it["path"] for it in items], [REAL])
        self.assertEqual(items[0]["review"]["verdict"], "VULNERABLE")
        self.assertEqual(info["name_leaks"], [])

    def test_off_shows_real_path(self):
        self.run_file(hide_paths=False)
        self.assertTrue(self.user_prompt().startswith(f"File: {REAL}\n"))

    def test_same_prompt_as_training_data(self):
        self.run_file(hide_paths=True, strip=True)
        lines = discovery.preprocess(CODE, discovery.NEUTRAL_PATH, strip=True).splitlines()
        expected = discovery.build_messages(discovery.NEUTRAL_PATH, lines, 1, len(lines), 1, 1)
        self.assertEqual(self.fake.prompts[-1], expected)

    def test_hide_and_strip_together(self):
        self.run_file(hide_paths=True, strip=True)
        user = self.user_prompt()
        self.assertTrue(user.startswith("File: file.php\n"))
        self.assertNotIn("secret comment", user)
        self.assertIn("mysqli_query($conn, $q);", user)
        self.assertIn("    5  mysqli_query", user)  # line numbers kept after stripping

    def test_real_name_in_code_is_reported_not_removed(self):
        (self.target / REAL).write_text(CODE + "include 'low.php';\necho __FILE__;\n")
        _, info = self.run_file(hide_paths=True)
        self.assertEqual(info["name_leaks"], [{"part": 1, "names": ["low.php"]}])
        self.assertIn("include 'low.php';", self.user_prompt())  # code left as it is

    def test_name_check_word_boundaries(self):
        msgs = [{"role": "system", "content": "low.php"},  # system prompt is not checked
                {"role": "user", "content": "File: file.php\ninclude 'below.php';\n$a='low.phpx';"}]
        self.assertEqual(discovery.real_name_in_prompt(msgs, REAL), [])
        msgs[1]["content"] += "\nrequire 'source/LOW.PHP';"
        self.assertEqual(discovery.real_name_in_prompt(msgs, REAL), ["low.php"])
        msgs[1]["content"] += f"\n// {REAL}"
        self.assertEqual(discovery.real_name_in_prompt(msgs, REAL), sorted({REAL, "low.php"}))

    def test_cache_key_includes_settings(self):
        for hide in (False, True):
            for strip in (False, True):
                self.run_file(hide_paths=hide, strip=strip)
        self.assertEqual(len(self.fake.prompts), 4)  # no setting reused another's answer
        self.run_file(hide_paths=True, strip=True)
        self.assertEqual(len(self.fake.prompts), 4)  # same settings again -> cached
        self.assertNotEqual(discovery.settings_tag(True, False), discovery.settings_tag(False, True))

    def test_cache_not_shared_when_prompts_are_identical(self):
        # A file with no comments gives the same prompt with and without stripping;
        # the settings in the key still keep the two answers apart.
        (self.target / REAL).write_text("<?php\necho $_GET['x'];\n")
        self.run_file(hide_paths=True, strip=False)
        self.run_file(hide_paths=True, strip=True)
        self.assertEqual(self.fake.prompts[0], self.fake.prompts[1])
        self.assertEqual(len(self.fake.prompts), 2)

    def test_cache_key_includes_model(self):
        # Same file, same settings, same prompt: only the model differs. Each model must
        # get its own cache entry, never the answer another model gave.
        models = []
        fake = self.fake
        llm.ask_ollama = lambda base_url, model, *a, **kw: (models.append(model), fake(base_url, model, *a, **kw))[1]
        for model in ("qwen2.5-coder:7b", "qwen-sast-pilot", "qwen2.5-coder:7b", "qwen-sast-pilot"):
            discovery.discover_file(self.target, REAL, "http://x", model, 5, self.cache, hide_paths=True)
        self.assertEqual(models, ["qwen2.5-coder:7b", "qwen-sast-pilot"])  # 2nd round: both cached
        self.assertEqual(self.fake.prompts[0], self.fake.prompts[1])
        self.assertEqual(len(self.cache.data), 2)
        msgs = self.fake.prompts[0]
        self.assertNotEqual(self.cache.key("a", msgs), self.cache.key("b", msgs))


if __name__ == "__main__":
    unittest.main()
