"""Unit tests for the feedback command and --use-feedback.

No Ollama, no scanner. Only synthetic files in a temp folder, never the test labs.
Run (from the repo root): python3 -I tests/test_feedback.py -v
"""
import copy
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import combine  # noqa: E402
import feedback  # noqa: E402
import llm  # noqa: E402

LOW = """<?php
$t = $_REQUEST['ip'];
// run it
$cmd = shell_exec('ping ' . $t);
echo $cmd;
"""
SAFE = """<?php
$t = $_REQUEST['ip'];
if (!filter_var($t, FILTER_VALIDATE_IP)) { die('bad'); }
$cmd = shell_exec('ping ' . $t);
echo $cmd;
"""
SQL = """<?php
$id = $_GET['id'];
$r = mysqli_query($c, "SELECT * FROM u WHERE id = $id");
"""


def scan(path, line, cwe="CWE-78", verdict="REAL"):
    return {"id": abs(hash((path, line))) % 10**6, "path": path, "line": line, "tools": ["Semgrep"], "rules": [],
            "messages": ["MODEL TEXT should never be a label"], "cwe": [cwe],
            "review": {"verdict": verdict, "evidence": "shell_exec", "note": ""}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name) / "app"
        self.t.mkdir()
        (self.t / "low.php").write_text(LOW)
        (self.t / "safe.php").write_text(SAFE)
        (self.t / "sql.php").write_text(SQL)
        self.fbfile = Path(self.tmp.name) / "home" / ".sastllm" / "feedback.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def record(self, fb, item, answer):
        key, flagged, snippet = feedback.item_key(self.t, item)
        fb.add({"answer": answer, "class": feedback.bug_class(item), "path": item["path"], "line": item["line"],
                "key": key, "flagged": flagged, "snippet": snippet, "time": "2026-12-19 10:00:00"})


class OffMeansIdentical(Base):
    def test_prompt_is_identical_without_examples(self):
        f = scan("low.php", 4)
        ctx = llm.get_context(self.t, "low.php", 4)
        base = llm.build_messages(f, ctx)
        self.assertEqual(base, llm.build_messages(f, ctx, None))
        self.assertEqual(base, llm.build_messages(f, ctx, []))
        self.assertNotIn("Examples checked", base[1]["content"])
        self.assertEqual(llm.Cache.key("m", base), llm.Cache.key("m", llm.build_messages(f, ctx, [])))

    def test_examples_only_add_one_block(self):
        f = scan("low.php", 4)
        ctx = llm.get_context(self.t, "low.php", 4)
        base = llm.build_messages(f, ctx)[1]["content"]
        ex = [{"class": "command_injection", "snippet": "shell_exec($x);"}]
        with_ex = llm.build_messages(f, ctx, ex)[1]["content"]
        self.assertEqual(with_ex.replace(llm.examples_block(ex), ""), base)
        self.assertNotEqual(llm.Cache.key("m", llm.build_messages(f, ctx)), llm.Cache.key("m", llm.build_messages(f, ctx, ex)))

    def test_combine_without_feedback_has_no_new_keys(self):
        items = [scan("low.php", 4)]
        res = combine.run(copy.deepcopy(items), self.t, {"low.php"})
        self.assertNotIn("KNOWN_FALSE", res["counts"])
        self.assertNotIn("feedback", res)
        self.assertEqual(list(res["counts"]), list(combine.VERDICTS))

    def test_empty_feedback_changes_nothing(self):
        items = [scan("low.php", 4), scan("safe.php", 4), scan("sql.php", 3, "CWE-89")]
        a = combine.run(copy.deepcopy(items), self.t, {"low.php", "safe.php", "sql.php"})
        fb = feedback.Feedback(self.fbfile)
        b = combine.run(copy.deepcopy(items), self.t, {"low.php", "safe.php", "sql.php"}, feedback=fb)
        self.assertEqual(a["files"], b["files"])

    def test_cli_defaults_off(self):
        import sastllm
        old = sys.argv
        sys.argv = ["sastllm.py", str(self.t), "--no-llm"]
        try:
            self.assertFalse(sastllm.parse_args().use_feedback)
        finally:
            sys.argv = old


class Keys(Base):
    def test_comments_and_spaces_do_not_change_the_key(self):
        a = feedback.item_key(self.t, scan("low.php", 4))[0]
        (self.t / "low.php").write_text(LOW.replace("// run it", "// something else entirely").replace("$cmd =", "$cmd   ="))
        self.assertEqual(a, feedback.item_key(self.t, scan("low.php", 4))[0])

    def test_same_line_with_a_protection_has_another_key(self):
        a = feedback.item_key(self.t, scan("low.php", 4))
        b = feedback.item_key(self.t, scan("safe.php", 4))
        self.assertEqual(a[1], b[1])          # the flagged line is the same text
        self.assertNotEqual(a[0], b[0])       # the protection above it changes the key

    def test_bug_class_is_part_of_the_key(self):
        a = feedback.item_key(self.t, scan("low.php", 4, "CWE-78"))[0]
        b = feedback.item_key(self.t, scan("low.php", 4, "CWE-89"))[0]
        self.assertNotEqual(a, b)

    def test_missing_file_gives_no_key(self):
        self.assertIsNone(feedback.item_key(self.t, scan("nope.php", 1)))


class Lowering(Base):
    def run_combine(self, items, fb):
        return combine.run(copy.deepcopy(items), self.t, {i["path"] for i in items}, feedback=fb)

    def test_false_answer_makes_known_false_and_keeps_the_finding(self):
        item = scan("safe.php", 4)
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, item, "false")
        items = [copy.deepcopy(item)]
        res = combine.run(items, self.t, {"safe.php"}, feedback=feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["safe.php"]["verdict"], "KNOWN_FALSE")
        self.assertEqual(res["counts"]["KNOWN_FALSE"], 1)
        self.assertEqual(items[0]["feedback"]["answer"], "false")      # marked, not deleted
        self.assertEqual(items[0]["review"]["verdict"], "REAL")        # the model verdict is untouched
        self.assertEqual(res["feedback"]["lowered_findings"], 1)
        self.assertTrue(any("marked false by a human" in n for n in res["files"]["safe.php"]["notes"]))

    def test_other_file_with_a_different_pattern_is_not_lowered(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("safe.php", 4), "false")
        res = self.run_combine([scan("low.php", 4)], feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["low.php"]["verdict"], "SCANNER_REAL")

    def test_true_answer_does_not_lower(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "true")
        res = self.run_combine([scan("low.php", 4)], feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["low.php"]["verdict"], "SCANNER_REAL")

    def test_conflict_does_not_lower(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "false")
        self.record(fb, scan("low.php", 4), "true")
        res = self.run_combine([scan("low.php", 4)], feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["low.php"]["verdict"], "SCANNER_REAL")
        self.assertEqual(res["feedback"]["conflicts"], 1)

    def test_a_file_with_a_second_unmarked_finding_stays_counted(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "false")
        res = self.run_combine([scan("low.php", 4), scan("low.php", 2, "CWE-89")], feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["low.php"]["verdict"], "SCANNER_REAL")

    def test_human_false_can_lower_a_high_file(self):
        item = scan("low.php", 4)
        d = {"id": 7, "path": "low.php", "line": 4, "origin": "discovery", "tools": ["llm-discovery"], "rules": [],
             "messages": [], "cwe": ["CWE-78"], "review": {"verdict": "VULNERABLE", "evidence": "$cmd = shell_exec('ping ' . $t);", "note": ""}}
        plain = combine.run(copy.deepcopy([item, d]), self.t, {"low.php"})
        self.assertEqual(plain["files"]["low.php"]["verdict"], "HIGH")
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, item, "false")
        res = combine.run(copy.deepcopy([item, d]), self.t, {"low.php"}, feedback=feedback.Feedback(self.fbfile))
        self.assertEqual(res["files"]["low.php"]["verdict"], "KNOWN_FALSE")

    def test_replay_twice_is_the_same(self):
        run = Path(self.tmp.name) / "run"
        run.mkdir()
        (run / "findings.json").write_text(json.dumps({"meta": {}, "findings": [scan("safe.php", 4)]}))
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("safe.php", 4), "false")
        a = combine.replay(run, self.t, feedback=feedback.Feedback(self.fbfile))
        b = combine.replay(run, self.t, feedback=feedback.Feedback(self.fbfile))
        self.assertEqual(a, b)
        self.assertEqual(a["files"]["safe.php"]["verdict"], "KNOWN_FALSE")
        off = combine.replay(run, self.t)
        self.assertEqual(off["files"]["safe.php"]["verdict"], "SCANNER_REAL")


class FileAndExamples(Base):
    def test_file_is_private_and_has_no_model_text(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "true")
        self.assertEqual(stat.S_IMODE(os.stat(self.fbfile).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.fbfile.parent).st_mode), 0o700)
        self.assertNotIn("MODEL TEXT", self.fbfile.read_text())

    def test_bad_lines_in_the_file_are_ignored(self):
        self.fbfile.parent.mkdir(parents=True)
        self.fbfile.write_text('not json\n{"answer": "maybe", "key": "x"}\n{"answer": "true"}\n')
        self.assertEqual(len(feedback.Feedback(self.fbfile)), 0)

    def test_examples_are_true_answers_of_the_same_class_only(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "true")            # command injection, true
        self.record(fb, scan("safe.php", 4), "false")          # false: never an example
        self.record(fb, scan("sql.php", 3, "CWE-89"), "true")  # other class
        ex = fb.examples(scan("other.php", 1, "CWE-78"))
        self.assertEqual(len(ex), 1)
        self.assertIn("shell_exec", ex[0]["snippet"])
        self.assertNotIn("MODEL TEXT", json.dumps(ex))
        self.assertEqual(fb.examples(scan("other.php", 1, "CWE-352")), [])

    def test_at_most_three_examples(self):
        fb = feedback.Feedback(self.fbfile)
        for i in range(6):
            fb.add({"answer": "true", "class": "sql_injection", "path": f"f{i}.php", "line": 1,
                    "key": f"k{i}", "snippet": f"code {i}", "time": ""})
        self.assertEqual(len(fb.examples(scan("x.php", 1, "CWE-89"))), 3)


class Command(Base):
    def write_run(self):
        out = Path(self.tmp.name) / "out"
        out.mkdir(exist_ok=True)
        items = [scan("low.php", 4), scan("sql.php", 3, "CWE-89"), scan("safe.php", 4)]
        for n, it in enumerate(items, 1):
            it["id"] = n
        (out / "findings.json").write_text(json.dumps({"meta": {"target": str(self.t)}, "findings": items}))
        files = {"low.php": {"verdict": "SCANNER_REAL"}, "sql.php": {"verdict": "SCANNER_REAL"},
                 "safe.php": {"verdict": "SCANNER_REAL"}}
        (out / "final_result.json").write_text(json.dumps({"final_verdict": {"files": files}}))
        return out

    def ask(self, answers, *extra):
        out = self.write_run()
        lines = []
        it = iter(answers)
        rc = feedback.main([str(out), "--feedback-file", str(self.fbfile), *extra],
                           input_fn=lambda prompt: next(it), out=lines.append)
        return rc, "\n".join(lines)

    def test_d_y_s_q(self):
        rc, text = self.ask(["t", "f", "q"])
        self.assertEqual(rc, 0)
        recs = [json.loads(l) for l in self.fbfile.read_text().splitlines()]
        self.assertEqual([r["answer"] for r in recs], ["true", "false"])
        self.assertIn("never saved as a label", text)

    def test_old_d_y_keys_are_not_accepted(self):
        rc, text = self.ask(["d", "y", "q"])
        self.assertIn("Please type t, f, s or q.", text)
        self.assertFalse(self.fbfile.exists())

    def test_scanner_and_discovery_on_one_line_are_one_question(self):
        out = self.write_run()
        d = json.loads((out / "findings.json").read_text())
        d["findings"].append({"id": 9, "path": "low.php", "line": 4, "origin": "discovery", "tools": ["llm-discovery"],
                              "rules": [], "messages": [], "cwe": ["CWE-78"],
                              "review": {"verdict": "VULNERABLE", "evidence": "shell_exec", "note": ""}})
        (out / "findings.json").write_text(json.dumps(d))
        lines, answers = [], iter(["t", "t", "t", "t"])
        feedback.main([str(out), "--feedback-file", str(self.fbfile)], input_fn=lambda p: next(answers), out=lines.append)
        text = "\n".join(lines)
        self.assertIn("3 question(s)", text)                       # 4 findings, 3 patterns
        self.assertIn("found by: Semgrep + LLM discovery", text)
        recs = [json.loads(l) for l in self.fbfile.read_text().splitlines()]
        self.assertEqual(len(recs), 3)
        both = [r for r in recs if r["path"] == "low.php"]
        self.assertEqual(len(both), 1)
        self.assertEqual(both[0]["origin"], "both")
        self.assertEqual(both[0]["answer"], "true")

    def test_conflicting_old_answers_are_shown_and_asked_again(self):
        out = self.write_run()
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "true")
        self.record(fb, scan("low.php", 4), "false")
        lines, answers = [], iter(["f", "q"])
        feedback.main([str(out), "--feedback-file", str(self.fbfile)], input_fn=lambda p: next(answers), out=lines.append)
        text = "\n".join(lines)
        self.assertIn("older answers for this same pattern conflict: true", text)
        self.assertIn("low.php:4", text)
        self.assertEqual(json.loads(self.fbfile.read_text().splitlines()[-1])["answer"], "false")

    def test_consistent_old_answer_is_not_asked_again(self):
        out = self.write_run()
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "true")
        self.record(fb, scan("low.php", 4), "true")
        lines = []
        feedback.main([str(out), "--feedback-file", str(self.fbfile)], input_fn=lambda p: "q", out=lines.append)
        self.assertNotIn("low.php:4", "\n".join(lines))

    def test_skip_saves_nothing_and_bad_input_asks_again(self):
        self.ask(["x", "s", "s", "s"])
        self.assertFalse(self.fbfile.exists())

    def test_answered_findings_are_not_asked_again(self):
        self.ask(["t", "t", "t"])
        rc, text = self.ask([])
        self.assertIn("Nothing to ask", text)
        rc, text = self.ask(["q"], "--redo")
        self.assertIn("1/", text)

    def test_missing_scanned_folder_is_a_clear_error(self):
        out = self.write_run()
        d = json.loads((out / "findings.json").read_text())
        d["meta"]["target"] = str(self.t / "gone")
        (out / "findings.json").write_text(json.dumps(d))
        lines = []
        rc = feedback.main([str(out), "--feedback-file", str(self.fbfile)], out=lines.append)
        self.assertEqual(rc, 2)
        self.assertIn("not there any more", lines[0])

    def test_sastllm_routes_the_word_feedback(self):
        import sastllm
        called = []
        old, oldmain = sys.argv, feedback.main
        feedback.main = lambda argv, **k: called.append(argv) or 0
        sys.argv = ["sastllm.py", "feedback", "OUT"]
        try:
            with self.assertRaises(SystemExit):
                sastllm.main()
        finally:
            sys.argv, feedback.main = old, oldmain
        self.assertEqual(called, [["OUT"]])


class ReportTags(Base):
    """report.md / final_result / terminal line with --use-feedback (nothing deleted, off = unchanged)."""

    META = {"date": "d", "tools": ["Semgrep"], "llm": True, "model": "m", "seconds": 1.0}

    def write(self, items, fb):
        import report
        items = copy.deepcopy(items)
        meta = dict(self.META)
        meta["combine"] = combine.run(items, self.t, {i["path"] for i in items}, feedback=fb)
        out = Path(self.tmp.name) / ("out_on" if fb else "out_off")
        counts, fr = report.write_reports(out, self.t, items, [], meta)
        return (out / "report.md").read_text(), fr, meta["combine"]

    def test_tag_note_once_and_vulnerable_files(self):
        item = scan("safe.php", 4)
        disc = dict(scan("safe.php", 4), id=99, origin="discovery", tools=["llm-discovery"],
                    review={"verdict": "VULNERABLE", "evidence": "shell_exec", "note": ""})
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, item, "false")
        text, fr, cb = self.write([item, disc, scan("low.php", 4)], feedback.Feedback(self.fbfile))
        self.assertEqual(text.count("`safe.php` line 4 [marked false by a human, not counted]"), 2)  # kept, tagged
        self.assertEqual(text.count("`low.php` line 4\n"), 1)
        self.assertNotIn("low.php` line 4 [marked", text)
        self.assertEqual(fr["vulnerable_files"], ["low.php"])
        self.assertEqual(fr["marked_false_by_human"], 2)
        self.assertEqual(sum("marked false by a human on" in n for n in cb["files"]["safe.php"]["notes"]), 1)
        self.assertEqual(text.count("safe.php`: line 4: marked false by a human"), 1)

    def test_off_has_no_tag_and_lists_the_file(self):
        text, fr, _ = self.write([scan("safe.php", 4)], None)
        self.assertNotIn("marked false", text)
        self.assertEqual(fr["vulnerable_files"], ["safe.php"])
        self.assertNotIn("marked_false_by_human", fr)

    def test_other_unmarked_finding_keeps_the_file_listed(self):
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("low.php", 4), "false")
        _, fr, _ = self.write([scan("low.php", 4), scan("low.php", 2, "CWE-89")], feedback.Feedback(self.fbfile))
        self.assertEqual(fr["vulnerable_files"], ["low.php"])

    def test_verdict_line(self):
        off = combine.run([scan("safe.php", 4)], self.t, {"safe.php"})
        self.assertNotIn("KNOWN_FALSE", combine.verdict_line(off["counts"]))
        fb = feedback.Feedback(self.fbfile)
        self.record(fb, scan("safe.php", 4), "false")
        on = combine.run([scan("safe.php", 4)], self.t, {"safe.php"}, feedback=feedback.Feedback(self.fbfile))
        self.assertTrue(combine.verdict_line(on["counts"]).endswith("| KNOWN_FALSE 1"))


class Ignored(unittest.TestCase):
    def test_gitignore_has_the_feedback_paths(self):
        text = (ROOT / ".gitignore").read_text()
        self.assertIn(".sastllm/", text)
        self.assertIn("feedback*.jsonl", text)


if __name__ == "__main__":
    unittest.main()
