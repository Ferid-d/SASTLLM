"""Unit tests for --combine (final verdict per file).

No Ollama, no real scanner: llm._http_json / llm.ask_ollama / llm.check_ollama and the scanner
runners are replaced by fakes. Only synthetic files in a temp folder are used, never the test labs.

Run (from the repo root): python3 -I tests/test_combine.py -v
"""
import contextlib
import copy
import io
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import combine  # noqa: E402
import llm  # noqa: E402
import sastllm  # noqa: E402
import scanners  # noqa: E402

PROT = [
    {"function": "(int) cast", "cwe": ["CWE-22", "CWE-89"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "intval", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "htmlspecialchars", "cwe": ["CWE-79"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "PDOStatement::execute(params)", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "binding"},
    {"function": "PDOStatement::bindParam", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "binding"},
    {"function": "PDOStatement::bindValue", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "binding"},
    {"function": "mysqli_prepare+bind_param", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "binding"},
    {"function": "addslashes", "cwe": ["CWE-89"], "status": "proposed", "use_in_checks": False, "kind": "transform"},
    {"function": "basename", "cwe": ["CWE-22"], "status": "approved", "use_in_checks": False, "kind": "transform"},
]
ELIGIBLE = [e for e in PROT if e["status"] == "approved" and e["use_in_checks"]]
OTHERS = [e for e in PROT if e not in ELIGIBLE]


def scan(id_, line, verdict="REAL", tools=("semgrep",)):
    return {"id": id_, "path": "a.php", "line": line, "tools": list(tools), "rules": [], "messages": ["m"],
            "cwe": ["CWE-89"], "review": {"verdict": verdict, "evidence": "", "note": ""}}


def disc(id_, line, evidence="mysqli_query($c, $q);", verdict="VULNERABLE", cwe="CWE-89"):
    return {"id": id_, "path": "a.php", "line": line, "origin": "discovery", "tools": ["llm-discovery"],
            "rules": [], "messages": [], "cwe": [cwe],
            "review": {"verdict": verdict, "evidence": evidence, "note": ""}}


FILE = ["<?php", "$id = $_GET['id'];", "$q = \"SELECT * FROM t WHERE id=$id\";", "mysqli_query($c, $q);"] + [""] * 30


def verdict(items, lines=FILE):
    return combine.classify_file("a.php", items, lines, ELIGIBLE, OTHERS)


class Verdicts(unittest.TestCase):
    def test_high_when_lines_within_five(self):
        self.assertEqual(verdict([scan(1, 10), disc(2, 15)])["verdict"], "HIGH")
        self.assertEqual(verdict([scan(1, 15), disc(2, 10)])["verdict"], "HIGH")

    def test_six_lines_apart_is_not_high(self):
        self.assertEqual(verdict([scan(1, 10, "FALSE_POSITIVE"), disc(2, 16)])["verdict"], "REVIEW")
        # a REAL scanner finding far away wins over the LLM-only finding
        self.assertEqual(verdict([scan(1, 10), disc(2, 16)])["verdict"], "SCANNER_REAL")

    def test_high_does_not_look_at_the_v1_verdict(self):
        self.assertEqual(verdict([scan(1, 10, "FALSE_POSITIVE"), disc(2, 12)])["verdict"], "HIGH")

    def test_review_needs_the_evidence_line_in_the_file(self):
        self.assertEqual(verdict([disc(1, 4)])["verdict"], "REVIEW")
        r = verdict([disc(1, 4, evidence="exec($nothing_like_this);")])
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertTrue(any("not in the file" in n for n in r["notes"]))

    def test_evidence_ignores_spaces_and_quotes(self):
        self.assertEqual(verdict([disc(1, 4, evidence="mysqli_query( $c,$q ) ;")])["verdict"], "REVIEW")
        self.assertEqual(verdict([disc(1, 4, evidence="mysqli_query($c, $other);")])["verdict"], "CLEAN")
        self.assertEqual(verdict([disc(1, 2, evidence="$id = $_GET[\"id\"];")])["verdict"], "REVIEW")

    def test_uncertain_discovery_is_not_counted(self):
        r = verdict([disc(1, 4, verdict="UNCERTAIN")])
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertTrue(r["notes"])

    def test_scanner_only_verdicts(self):
        self.assertEqual(verdict([scan(1, 3, "REAL")])["verdict"], "SCANNER_REAL")
        self.assertEqual(verdict([scan(1, 3, "FALSE_POSITIVE")])["verdict"], "SCANNER_DISMISSED")
        self.assertEqual(verdict([scan(1, 3, "UNCERTAIN")])["verdict"], "SCANNER_UNCERTAIN")
        self.assertEqual(verdict([scan(1, 3, "NOT_REVIEWED")])["verdict"], "SCANNER_UNCERTAIN")

    def test_non_application_scanner_finding_is_clean_with_a_note(self):
        r = verdict([scan(1, 3, "NON_APPLICATION")])
        self.assertEqual(r["verdict"], "CLEAN")
        self.assertTrue(any("non-application" in n for n in r["notes"]))

    def test_nothing_found_is_clean(self):
        self.assertEqual(verdict([])["verdict"], "CLEAN")

    def test_priority_in_one_file(self):
        order = [
            ([scan(1, 3, "REAL"), disc(2, 4)], "HIGH"),
            ([scan(1, 30, "REAL"), disc(2, 4)], "SCANNER_REAL"),
            ([scan(1, 30, "FALSE_POSITIVE"), disc(2, 4)], "REVIEW"),
            ([scan(1, 30, "FALSE_POSITIVE"), scan(2, 31, "UNCERTAIN")], "SCANNER_UNCERTAIN"),
        ]
        for items, want in order:
            self.assertEqual(verdict(items)["verdict"], want, items)

    def test_source_and_evidence_columns(self):
        r = verdict([scan(1, 3, tools=("semgrep", "gitleaks")), disc(2, 4)])
        self.assertEqual((r["source"], r["line"], r["evidence"]), ("gitleaks + semgrep + LLM", 4, "mysqli_query($c, $q);"))
        self.assertEqual(verdict([disc(1, 4)])["source"], "LLM")

    def test_no_finding_is_changed_or_removed(self):
        items = [scan(1, 3, "FALSE_POSITIVE"), disc(2, 4), disc(3, 2, evidence="gone();")]
        before = copy.deepcopy(items)
        verdict(items)
        self.assertEqual(len(items), 3)
        for a, b in zip(items, before):
            a = {k: v for k, v in a.items() if k != "protection_check"}
            self.assertEqual(a, b)


class Protection(unittest.TestCase):
    def check(self, code, sink, cwe=("CWE-89",), path="x.php"):
        lines = code.split("\n")
        return combine.check_protection(lines, sink, list(cwe), path, ELIGIBLE, OTHERS)

    def test_assigned_from_the_protection_is_lowered(self):
        r = self.check("<?php\n$id = (int)$_GET['id'];\nmysqli_query($c, \"SELECT * FROM t WHERE id=$id\");", 3)
        self.assertTrue(r["lowered"], r)
        self.assertEqual(r["protection"], "(int) cast")
        r = self.check("<?php\n$id = intval($_GET['id']);\nmysqli_query($c, \"... $id\");", 3)
        self.assertTrue(r["lowered"])

    def test_passed_through_on_the_flagged_line_is_lowered(self):
        r = self.check("<?php\nmysqli_query($c, \"SELECT * FROM t WHERE id=\" . intval($_GET['id']));", 2)
        self.assertTrue(r["lowered"], r)
        r = self.check("<?php\n$name = $_GET['n'];\necho htmlspecialchars($name);", 3, cwe=("CWE-79",))
        self.assertTrue(r["lowered"], r)

    def test_function_only_in_the_file_does_not_count(self):
        code = "<?php\n$safe = intval($_GET['a']);\n$id = $_GET['id'];\nmysqli_query($c, \"... $id\");"
        r = self.check(code, 4)
        self.assertFalse(r["lowered"])
        self.assertTrue(any("still used without protection" in n for n in r["notes"]), r["notes"])
        self.assertTrue(any("intval() appears" in n for n in r["notes"]), r["notes"])

    def test_protection_that_is_overwritten_does_not_count(self):
        code = "<?php\n$id = intval($_GET['id']);\n$id = $_GET['other'];\nmysqli_query($c, \"... $id\");"
        self.assertFalse(self.check(code, 4)["lowered"])
        code = "<?php\n$id = intval($_GET['id']);\n$id .= $_GET['more'];\nmysqli_query($c, \"... $id\");"
        self.assertFalse(self.check(code, 4)["lowered"])

    def test_only_part_of_the_input_protected(self):
        code = "<?php\n$id = intval($_GET['id']) . $_GET['rest'];\nmysqli_query($c, \"... $id\");"
        self.assertFalse(self.check(code, 3)["lowered"])
        code = "<?php\nmysqli_query($c, \"... \" . intval($_GET['a']) . $_GET['b']);"
        self.assertFalse(self.check(code, 2)["lowered"])
        code = "<?php\n$id = (int)$_GET['id'] . $_GET['x'];\nmysqli_query($c, \"... $id\");"
        self.assertFalse(self.check(code, 3)["lowered"])

    def test_function_parameters_are_untrusted(self):
        code = "<?php\nfunction f($raw) {\n  $a = (int)$_GET['a'];\n  mysqli_query($c, \"... $a $raw\");\n}"
        self.assertFalse(self.check(code, 4)["lowered"])
        code = "<?php\nfunction f($raw) {\n  $raw = intval($raw);\n  mysqli_query($c, \"... $raw\");\n}"
        self.assertTrue(self.check(code, 4)["lowered"])

    def test_scope_is_the_enclosing_function(self):
        code = "<?php\nfunction a() {\n  $id = (int)$_GET['id'];\n}\nfunction b() {\n  $id = $_GET['id'];\n  mysqli_query($c, \"... $id\");\n}"
        self.assertFalse(self.check(code, 7)["lowered"])

    def test_cwe_must_match(self):
        code = "<?php\n$v = htmlspecialchars($_GET['v']);\nmysqli_query($c, \"... $v\");"
        r = self.check(code, 3, cwe=("CWE-89",))
        self.assertFalse(r["lowered"])
        self.assertTrue(any("does not cover this CWE" in n for n in r["notes"]), r["notes"])
        self.assertFalse(self.check(code, 3, cwe=())["lowered"])

    def test_unapproved_and_not_used_entries_only_add_a_note(self):
        code = "<?php\n$id = addslashes($_GET['id']);\nmysqli_query($c, \"... '$id'\");"
        r = self.check(code, 3)
        self.assertFalse(r["lowered"])
        self.assertTrue(any("addslashes() appears" in n and "proposed" in n for n in r["notes"]), r["notes"])
        code = "<?php\n$f = basename($_GET['f']);\ninclude $f;"
        r = self.check(code, 3, cwe=("CWE-22",))
        self.assertFalse(r["lowered"])  # basename is approved but use_in_checks is false

    def test_bound_parameters_in_execute(self):
        code = "<?php\n$st = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$st->execute([$_GET['id']]);"
        r = self.check(code, 3)
        self.assertTrue(r["lowered"], r)
        self.assertEqual(r["protection"], "PDOStatement::execute(params)")
        code = "<?php\n$st = $pdo->query(\"SELECT * FROM t WHERE id = {$_GET['id']}\");"
        self.assertFalse(self.check(code, 2)["lowered"])

    def test_binding_needs_a_constant_sql_string(self):
        ex = "$st->execute([$_GET['id']]);"
        cases = [  # (code before the execute line, lowered?)
            ("$st = $pdo->prepare('SELECT * FROM t WHERE id = ?');", True),
            ("$st = $pdo->prepare(\"SELECT * FROM t WHERE id = ?\");", True),
            ("$st = $pdo->prepare(\"SELECT * FROM $table WHERE id = ?\");", False),      # interpolated
            ("$st = $pdo->prepare('SELECT * FROM ' . $table . ' WHERE id = ?');", False),  # concatenated
            ("$st = $pdo->prepare('SELECT * FROM ' . TABLE . ' WHERE id = ?');", True),    # constant, not a variable
            ("$sql = 'SELECT * FROM t WHERE id = ?';\n$st = $pdo->prepare($sql);", True),
            ("$sql = \"SELECT * FROM $t WHERE id = ?\";\n$st = $pdo->prepare($sql);", False),
            ("$sql = 'SELECT * FROM t WHERE ';\n$sql .= $cond;\n$st = $pdo->prepare($sql);", False),
            ("$st = $pdo->prepare($unknown);", False),                                     # SQL variable never assigned
            ("$st = $pdo->prepare('SELECT 1 WHERE a = ?');\n$x = $pdo->prepare(\"... $v\");", False),  # any prepare counts
            ("$st = $pdo->prepare(\n 'SELECT 1');", False),                                # multi-line: not verifiable
            ("$st = $db->query('SELECT 1');", False),                                      # no prepare at all
        ]
        for before, want in cases:
            r = self.check("<?php\n" + before + "\n" + ex, before.count("\n") + 3)
            self.assertEqual(r["lowered"], want, (before, r))
            if not want:
                self.assertTrue(any("not counted" in n and "PDOStatement::execute(params)" in n for n in r["notes"]), r["notes"])

    def test_binding_mysqli_and_bind_calls(self):
        ok = "<?php\n$st = mysqli_prepare($c, 'SELECT * FROM t WHERE id = ?');\nmysqli_stmt_bind_param($st, 'i', $_GET['id']);"
        self.assertTrue(self.check(ok, 3)["lowered"])
        bad = "<?php\n$st = mysqli_prepare($c, \"SELECT * FROM t WHERE n = '$n' AND id = ?\");\nmysqli_stmt_bind_param($st, 'i', $_GET['id']);"
        r = self.check(bad, 3)
        self.assertFalse(r["lowered"])
        self.assertTrue(any("mysqli_prepare+bind_param not counted" in n for n in r["notes"]), r["notes"])
        pdo = "<?php\n$st = $pdo->prepare('SELECT * FROM t WHERE id = :id');\n$st->bindParam(':id', $_GET['id']);"
        self.assertTrue(self.check(pdo, 3)["lowered"])
        pdo = "<?php\n$st = $pdo->prepare(\"SELECT * FROM t WHERE id = :id AND x = $x\");\n$st->bindValue(':id', $_GET['id']);"
        self.assertFalse(self.check(pdo, 3)["lowered"])

    def test_sql_check_only_applies_to_binding(self):
        # a cast does not care about the SQL text elsewhere
        code = "<?php\n$t = 'users';\n$id = (int)$_GET['id'];\n$st = $pdo->prepare(\"SELECT * FROM $t WHERE id = $id\");"
        self.assertTrue(self.check(code, 4)["lowered"])

    def test_no_input_on_the_line_means_no_lowering(self):
        r = self.check("<?php\nmysqli_query($c, 'SELECT 1');", 2)
        self.assertFalse(r["lowered"])

    def test_single_quoted_text_is_not_code(self):
        code = "<?php\n$id = intval($_GET['id']);\necho 'a $_GET text', $id;"
        self.assertTrue(self.check(code, 3)["lowered"])

    def test_quote_inside_double_quotes_keeps_the_variable(self):
        self.assertEqual(combine._mask("a 'x $v' \"y '$w' z\" $q"), "a        \"y '$w' z\" $q")
        code = "<?php\n$a = (int)$_GET['a'];\n$n = $_GET['n'];\nmysqli_query($c, \"... '$n' AND id=$a\");"
        r = self.check(code, 4)
        self.assertFalse(r["lowered"])
        self.assertIn("$n", " ".join(r["notes"]))

    def test_not_php_or_bad_line(self):
        self.assertFalse(self.check("echo 1", 1, path="a.js")["lowered"])
        self.assertTrue(self.check("echo 1", 1, path="a.js")["notes"])
        self.assertFalse(self.check("<?php", 9)["lowered"])

    def test_comment_lines_are_skipped(self):
        code = "<?php\n// $id = intval($_GET['id']);\n$id = $_GET['id'];\nmysqli_query($c, \"... $id\");"
        self.assertFalse(self.check(code, 4)["lowered"])

    def test_lowering_only_for_llm_only_findings(self):
        lines = ["<?php", "$id = (int)$_GET['id'];", "mysqli_query($c, \"SELECT * FROM t WHERE id=$id\");"]
        ev = "mysqli_query($c, \"SELECT * FROM t WHERE id=$id\");"
        low = combine.classify_file("a.php", [disc(1, 3, ev)], lines, ELIGIBLE, OTHERS)
        self.assertEqual(low["verdict"], "REVIEW_LOW")
        self.assertTrue(any("lowered to REVIEW_LOW" in n for n in low["notes"]))
        high = combine.classify_file("a.php", [scan(1, 3), disc(2, 3, ev)], lines, ELIGIBLE, OTHERS)
        self.assertEqual(high["verdict"], "HIGH")  # the check only adds notes here
        self.assertEqual(combine.classify_file("a.php", [disc(1, 3, ev)], lines, [], OTHERS)["verdict"], "REVIEW")

    def test_only_approved_entries_are_loaded(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "p.json"
            f.write_text(json.dumps(PROT))
            eligible, others = combine.load_protections(f)
        self.assertEqual({e["function"] for e in eligible}, {"(int) cast", "intval", "htmlspecialchars", "PDOStatement::execute(params)",
                                                                  "PDOStatement::bindParam", "PDOStatement::bindValue", "mysqli_prepare+bind_param"})
        self.assertEqual({e["function"] for e in others}, {"addslashes", "basename"})
        real = ROOT / "protections" / "protections.json"
        if real.exists():
            eligible, others = combine.load_protections(real)
            self.assertTrue(eligible and all(e["status"] == "approved" and e["use_in_checks"] is True for e in eligible))


class Evaluation(unittest.TestCase):
    def test_two_views(self):
        files = {p: {"verdict": v} for p, v in {"a": "HIGH", "b": "REVIEW", "c": "SCANNER_REAL", "d": "SCANNER_DISMISSED",
                                                 "e": "CLEAN", "f": "REVIEW_LOW", "g": "REVIEW"}.items()}
        labels = {"a": True, "b": True, "c": True, "d": False, "e": False, "f": False, "g": False, "h": True, "i": None}
        ev = combine.evaluate_views(files, labels)
        a, b = ev["a_high_only"], ev["b_high_review_scanner_real"]
        self.assertEqual((a["TP"], a["FP"], a["FN"], a["TN"]), (1, 0, 3, 4))
        self.assertEqual((b["TP"], b["FP"], b["FN"], b["TN"]), (3, 1, 1, 3))  # h was not read: counts as CLEAN
        self.assertAlmostEqual(b["precision"], 0.75)
        self.assertAlmostEqual(b["recall"], 0.75)
        self.assertEqual(combine.evaluate_views({}, {"x": None})["a_high_only"]["precision"], None)


# ---------------------------------------------------------------- whole run with fakes

FILES = {
    "a.php": "<?php\n$id = $_GET['id'];\nmysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");\n",   # scanner + LLM agree
    "b.php": "<?php\n$n = $_GET['n'];\necho $n;\n",                                                  # LLM only
    "c.php": "<?php\n$f = $_GET['f'];\nreadfile($f);\n",                                              # scanner only, v1 REAL
    "d.php": "<?php\n$id = intval($_GET['id']);\nmysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");\n",  # scanner only, v1 FALSE_POSITIVE
    "e.php": "<?php\necho 'hello';\n",                                                               # clean
    "f.php": "<?php\n$id = (int)$_GET['id'];\nmysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");\n",  # LLM only, protected
}
LABELS = {"a.php": True, "b.php": True, "c.php": True, "d.php": False, "e.php": False, "f.php": False}
HIGH_SCORE = {"a.php", "b.php", "f.php"}
LLM_BUGS = {"a.php": (3, "mysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");", "CWE-89"),
            "b.php": (3, "echo $n;", "CWE-79"),
            "f.php": (3, "mysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");", "CWE-89")}
SCANNER = {"a.php": 3, "c.php": 3, "d.php": 3}
V1 = {"a.php": ("REAL", "mysqli_query($conn, \"SELECT * FROM t WHERE id=$id\");"),
      "c.php": ("REAL", "readfile($f);"),
      "d.php": ("FALSE_POSITIVE", "$id = intval($_GET['id']);")}


def name_in(messages):
    text = "\n".join(m["content"] for m in messages if m["role"] == "user")
    for n in FILES:
        if f"{n}\n" in text or f"File: {n}" in text or f"path: {n}" in text.lower() or n in text.split("\n")[0]:
            return n
    for n in FILES:
        if n in text:
            return n
    raise AssertionError("file name not found in prompt: " + text[:200])


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.target, self.out = root / "target", root / "out"
        self.target.mkdir()
        for n, text in FILES.items():
            (self.target / n).write_text(text)
        self.labels = root / "labels.json"
        self.labels.write_text(json.dumps([{"path": p, "vulnerable": v} for p, v in LABELS.items()]))
        self.prot = root / "protections.json"
        self.prot.write_text(json.dumps(PROT))
        self.calls = {"score": 0, "discovery": 0, "review": 0}

        def http(url, payload=None, timeout=30):
            self.calls["score"] += 1
            n = name_in(payload["messages"][:-1])
            hi = n in HIGH_SCORE
            probs = {" [{": 0.9 if hi else 0.05, " []": 0.1 if hi else 0.95}
            return {"logprobs": [{"top_logprobs": [{"token": t, "logprob": math.log(p)} for t, p in probs.items()]}]}

        def ask(base_url, model, messages, timeout, schema=None, num_predict=None):
            n = name_in(messages)
            if schema is llm.REVIEW_SCHEMA:
                self.calls["review"] += 1
                verdict, evidence = V1[n]
                return json.dumps({"source": "$_GET", "sink": "sink", "sanitization": "no", "exploitable": "yes",
                                   "evidence": evidence, "verdict": verdict, "severity": "high",
                                   "confidence": "high", "fix": "fix"})
            self.calls["discovery"] += 1
            line, evidence, cwe = LLM_BUGS[n]
            return json.dumps({"vulnerabilities": [{
                "bug_class": "x", "cwe": cwe, "source": "s", "sink": "k", "line": line, "evidence": evidence,
                "severity": "high", "confidence": "high", "description": "d", "fix": "f"}]})

        def semgrep(target, out_dir, timeout, config="auto", extra_args=None):
            return {"tool": "semgrep", "status": "ok", "notes": [], "seconds": 0.0, "findings": [
                scanners._finding("semgrep", "rule", "msg", n, line, "error", target, {"cwe": "CWE-89"})
                for n, line in SCANNER.items()]}

        def gitleaks(target, out_dir, timeout):
            return {"tool": "gitleaks", "status": "ok", "notes": [], "seconds": 0.0, "findings": []}

        self.patches = [mock.patch.object(llm, "_http_json", http), mock.patch.object(llm, "ask_ollama", ask),
                        mock.patch.object(llm, "check_ollama", lambda *a, **k: None),
                        mock.patch.dict(scanners.RUNNERS, {"semgrep": semgrep, "gitleaks": gitleaks})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def run_main(self, *opts):
        argv = ["sastllm.py", str(self.target), "--out", str(self.out), "--labels", str(self.labels),
                "--no-roles", "--fallback-model", "", "--protections", str(self.prot), *opts]
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                sastllm.main()
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_full_run(self):
        code, out, err = self.run_main("--combine", "--keep-comments", "--show-paths")  # the fake model answers by file name (the helper passes --no-roles)
        self.assertEqual(code, 0, out + err)
        fr = json.loads((self.out / "final_result.json").read_text())["final_verdict"]
        self.assertEqual(fr["files"], {"a.php": "HIGH", "b.php": "REVIEW", "c.php": "SCANNER_REAL",
                                       "d.php": "SCANNER_DISMISSED", "e.php": "CLEAN", "f.php": "REVIEW_LOW"})
        self.assertEqual(fr["counts"], {"HIGH": 1, "SCANNER_REAL": 1, "REVIEW": 1, "REVIEW_LOW": 1,
                                        "SCANNER_UNCERTAIN": 0, "SCANNER_DISMISSED": 1, "CLEAN": 1})
        a, b = fr["evaluation"]["a_high_only"], fr["evaluation"]["b_high_review_scanner_real"]
        self.assertEqual((a["TP"], a["FP"], a["FN"], a["TN"]), (1, 0, 2, 3))
        self.assertEqual((b["TP"], b["FP"], b["FN"], b["TN"]), (3, 0, 0, 3))
        report = (self.out / "report.md").read_text()
        self.assertIn("## FINAL VERDICT", report)
        self.assertIn("| `a.php` | HIGH | semgrep + LLM | 3 |", report)
        table = report.split("## FINAL VERDICT")[1].split("\n## ")[0]
        self.assertIn("| `d.php` | SCANNER_DISMISSED |", table)
        self.assertNotIn("| `e.php` |", table)  # CLEAN files are only counted
        self.assertIn("lowered to REVIEW_LOW", report)
        self.assertIn("TP 3 | FP 0 | FN 0 | TN 3", out)
        # no finding was deleted: every scanner finding and every LLM finding is still in findings.json
        findings = json.loads((self.out / "findings.json").read_text())["findings"]
        self.assertEqual(sorted((f["path"], f.get("origin", "scanner")) for f in findings),
                         sorted([("a.php", "scanner"), ("c.php", "scanner"), ("d.php", "scanner"),
                                 ("a.php", "discovery"), ("b.php", "discovery"), ("f.php", "discovery")]))
        self.assertEqual(self.calls["review"], 3)
        self.assertEqual(self.calls["score"], 6)      # --yes-no-score was on for every file
        self.assertEqual(self.calls["discovery"], 3)  # full answers only for files above the limit

    def test_default_run_is_unchanged(self):
        code, out, err = self.run_main("--tools", "semgrep")
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("FINAL VERDICT", (self.out / "report.md").read_text())
        self.assertNotIn("final_verdict", json.loads((self.out / "final_result.json").read_text()))
        self.assertNotIn("combine", json.loads((self.out / "findings.json").read_text())["meta"])
        self.assertEqual((self.calls["score"], self.calls["discovery"]), (0, 0))  # discovery stays off

    def test_wrong_options_are_refused(self):
        for opts in (["--combine", "--tools", "none"], ["--combine", "--no-llm"], ["--combine", "--reason-first"]):
            code, out, err = self.run_main(*opts)
            self.assertEqual(code, 2, (opts, out, err))

    def test_missing_protections_file_still_runs(self):
        self.prot.unlink()
        code, out, err = self.run_main("--combine", "--keep-comments", "--show-paths")  # the fake model answers by file name (the helper passes --no-roles)
        self.assertEqual(code, 0, out + err)
        fr = json.loads((self.out / "final_result.json").read_text())["final_verdict"]
        self.assertEqual(fr["files"]["f.php"], "REVIEW")  # nothing is lowered without the file
        self.assertIn("protection check is off", (self.out / "report.md").read_text())

    def test_combine_default_tools_and_model(self):
        args = []
        with mock.patch.object(sys, "argv", ["sastllm.py", str(self.target), "--combine"]):
            args = sastllm.parse_args()
        self.assertEqual((args.tools, args.model, args.yes_no_score, args.discover),
                         ("semgrep,gitleaks", "qwen2.5-coder:7b", True, True))
        with mock.patch.object(sys, "argv", ["sastllm.py", str(self.target), "--combine", "--model", "m", "--tools", "semgrep"]):
            args = sastllm.parse_args()
        self.assertEqual((args.tools, args.model), ("semgrep", "m"))


if __name__ == "__main__":
    unittest.main()
