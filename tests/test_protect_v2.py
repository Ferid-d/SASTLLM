"""Unit tests for --protect-v2 and --from-run.

No Ollama, no scanner, no real project: only synthetic PHP files in a temp folder, and fake finding data.
Run (from the repo root): python3 -I tests/test_protect_v2.py -v
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import combine  # noqa: E402
import llm  # noqa: E402
import protect_v2  # noqa: E402
import sastllm  # noqa: E402
import scanners  # noqa: E402

PROT = [
    {"function": "(int) cast", "cwe": ["CWE-22", "CWE-89"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "intval", "cwe": ["CWE-89"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "htmlspecialchars", "cwe": ["CWE-79"], "status": "approved", "use_in_checks": True, "kind": "transform"},
    {"function": "mysql_real_escape_string", "cwe": ["CWE-89"], "status": "proposed", "use_in_checks": False, "kind": "transform"},
    {"function": "addslashes", "cwe": ["CWE-89"], "status": "proposed", "use_in_checks": False, "kind": "transform"},
]
ELIGIBLE = [e for e in PROT if e["status"] == "approved" and e["use_in_checks"]]
OTHERS = [e for e in PROT if e not in ELIGIBLE]


def disc(id_, line, evidence="zzz", cwe="CWE-89", rule="llm-discovery: bug"):
    return {"id": id_, "path": "a.php", "line": line, "origin": "discovery", "tools": ["llm-discovery"],
            "rules": [rule], "messages": [], "cwe": [cwe],
            "review": {"verdict": "VULNERABLE", "evidence": evidence,
                       "note": "evidence found approximately"}}  # discovery marks a model quote like this


def scan(id_, line):
    return {"id": id_, "path": "a.php", "line": line, "tools": ["semgrep"], "rules": [], "messages": ["m"],
            "cwe": ["CWE-79"], "review": {"verdict": "REAL", "evidence": "", "note": ""}}


def php(*body):
    return ["<?php"] + list(body)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def project(self, files=None):
        for name, text in (files or {}).items():
            p = self.dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return protect_v2.Context(self.dir, ELIGIBLE, OTHERS)

    def classify(self, lines, items, files=None, v2=True):
        ctx = self.project(files) if v2 else None
        return combine.classify_file("a.php", items, lines, ELIGIBLE, OTHERS, ctx)

    def lowered(self, lines, line, evidence="zzz", cwe="CWE-89", files=None, rule="llm-discovery: bug"):
        it = disc(1, line, evidence, cwe, rule)
        res = self.classify(lines, [it], files)
        return res["verdict"] == "REVIEW_LOW", it["protection_check"], res


# ---------------------------------------------------------------- fix 1: the real line

class RealLine(Base):
    def test_real_line_protected_quote_not(self):
        lines = php("echo htmlspecialchars($row['name']);")
        low, c, res = self.lowered(lines, 2, evidence="echo $row['name'];", cwe="CWE-79")
        self.assertTrue(low)
        self.assertEqual(c["protect_v2"], "real-line")
        self.assertTrue(any("the real line 2 of the file is judged, not the quote" in n for n in c["notes"]))

    def test_quote_protected_real_line_not(self):
        lines = php("echo $row['name'];")
        low, c, res = self.lowered(lines, 2, evidence="echo htmlspecialchars($row['name']);", cwe="CWE-79")
        self.assertFalse(low)
        self.assertEqual(res["verdict"], "REVIEW")

    def test_one_unprotected_variable_keeps_the_finding(self):
        low, _, _ = self.lowered(php("echo htmlspecialchars($a) . $b;"), 2, cwe="CWE-79")
        self.assertFalse(low)

    def test_variable_inside_a_double_quoted_string_is_raw(self):
        low, _, _ = self.lowered(php('echo "<b>$name</b>" . htmlspecialchars($a);'), 2, cwe="CWE-79")
        self.assertFalse(low)

    def test_html_apostrophe_cannot_hide_a_variable(self):
        # the apostrophe is HTML text outside <?php ?>; it must not start a fake string
        lines = ["<?php ?>", "don't <?= htmlspecialchars($a) ?> and <?= $b ?>"]
        low, _, _ = self.lowered(lines, 2, cwe="CWE-79")
        self.assertFalse(low)

    def test_static_property_is_not_input(self):
        lines = ["<?php ?>", '<a href="<?= Cfg::$URL ?>?id=<?= htmlspecialchars($row["id"]) ?>">']
        low, _, _ = self.lowered(lines, 2, cwe="CWE-79")
        self.assertTrue(low)

    def test_off_by_default(self):
        lines = php("echo htmlspecialchars($row['name']);")
        it = disc(1, 2, "echo $row['name'];", "CWE-79")
        res = self.classify(lines, [it], v2=False)
        self.assertEqual(res["verdict"], "REVIEW")
        self.assertFalse(it["protection_check"]["lowered"])
        self.assertNotIn("protect_v2", it["protection_check"])

    def test_not_php_is_ignored(self):
        res = protect_v2.Context(self.dir, ELIGIBLE, OTHERS).recheck(disc(1, 1), "a.js", ["echo x"])
        self.assertFalse(res["lowered"])


# ---------------------------------------------------------------- fix 2: wrappers

class Wrappers(Base):
    ESC = {"lib.php": "<?php\nfunction esc($s)\n{\n   return htmlspecialchars($s, ENT_QUOTES);\n}\n"}

    def test_wrapper_of_an_approved_protection_counts(self):
        lines = php("echo esc($row['name']);")
        low, c, _ = self.lowered(lines, 2, cwe="CWE-79", files=self.ESC)
        self.assertTrue(low)
        self.assertEqual(c["protect_v2"], "wrapper")
        self.assertIn("esc", c["protection"])

    def test_wrapper_with_a_space_before_the_bracket(self):
        files = {"lib.php": "<?php\nfunction esc ($s) { return htmlspecialchars($s); }\n"}
        low, _, _ = self.lowered(php("echo esc($row['n']);"), 2, cwe="CWE-79", files=files)
        self.assertTrue(low)

    def test_wrapper_that_does_more_is_not_counted(self):
        files = {"lib.php": "<?php\nfunction esc($s) { $s = trim($s); return htmlspecialchars($s); }\n"}
        low, c, _ = self.lowered(php("echo esc($row['n']);"), 2, cwe="CWE-79", files=files)
        self.assertFalse(low)
        self.assertTrue(any("esc() is defined in the project but not counted" in n for n in c["notes"]))

    def test_wrapper_with_extra_work_after_the_call(self):
        files = {"lib.php": "<?php\nfunction esc($s) { return htmlspecialchars($s) . $tail; }\n"}
        low, _, _ = self.lowered(php("echo esc($row['n']);"), 2, cwe="CWE-79", files=files)
        self.assertFalse(low)

    def test_wrapper_of_a_function_that_is_not_approved(self):
        files = {"lib.php": "<?php\nfunction q($s) { return mysql_real_escape_string($s); }\n"}
        low, c, _ = self.lowered(php("$r = mysql_query(q($_GET['id']));"), 2, files=files)
        self.assertFalse(low)
        self.assertTrue(any("not an approved protection" in n for n in c["notes"]))

    def test_wrapper_with_a_variable_as_extra_argument(self):
        files = {"lib.php": "<?php\nfunction esc($s, $f) { return htmlspecialchars($s, $f); }\n"}
        low, _, _ = self.lowered(php("echo esc($row['n'], $flags);"), 2, cwe="CWE-79", files=files)
        self.assertFalse(low)

    def test_function_defined_twice_is_not_counted(self):
        files = {"one.php": "<?php\nfunction esc($s) { return htmlspecialchars($s); }\n",
                 "two.php": "<?php\nfunction esc($s) { return $s; }\n"}
        low, c, _ = self.lowered(php("echo esc($row['n']);"), 2, cwe="CWE-79", files=files)
        self.assertFalse(low)
        self.assertTrue(any("defined more than once" in n for n in c["notes"]))

    def test_wrapper_only_counts_for_the_cwe_of_the_protection(self):
        # an HTML escape wrapper does not protect a SQL query
        low, _, _ = self.lowered(php("$r = mysql_query(esc($row['id']));"), 2, cwe="CWE-89", files=self.ESC)
        self.assertFalse(low)

    def test_unknown_function_is_not_a_wrapper(self):
        low, _, _ = self.lowered(php("echo mystery($row['n']);"), 2, cwe="CWE-79")
        self.assertFalse(low)

    def test_wrapper_found_inside_an_assignment_chain(self):
        lines = php("$safe = esc($_GET['q']);", "echo $safe;")
        low, c, _ = self.lowered(lines, 3, cwe="CWE-79", files=self.ESC)
        self.assertTrue(low)
        self.assertEqual(c["protect_v2"], "wrapper")


# ---------------------------------------------------------------- fix 3: query builds

class QueryBuild(Base):
    def q(self, *body, line=None, cwe="CWE-89"):
        lines = php(*body)
        n = line or len(lines)
        return self.lowered(lines, n, cwe=cwe)

    def test_all_placeholders_are_d(self):
        low, c, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = '%d' AND b = '%d'\",",
                           "    mysql_real_escape_string($a), mysql_real_escape_string($b));",
                           "$r = mysql_query($q);")
        self.assertTrue(low)
        self.assertEqual(c["protect_v2"], "query-build")
        self.assertIn("%d placeholder", c["protection"])

    def test_commas_inside_the_format_string(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT a, b, c FROM t WHERE a = '%d'\", $x);", "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_one_raw_s_argument_keeps_the_finding(self):
        low, c, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = '%d' AND n = '%s'\", $a, $name);", "$r = mysql_query($q);")
        self.assertFalse(low)
        self.assertTrue(any("raw argument for %s" in n for n in c["notes"]))

    def test_escape_function_is_still_not_an_approved_protection(self):
        # not inside quotes: the escape function does not protect a number position
        low, c, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = %s\", mysql_real_escape_string($name));",
                           "$r = mysql_query($q);")
        self.assertFalse(low)
        self.assertTrue(any("not inside single quotes" in n for n in c["notes"]))

    def test_s_with_an_approved_protection_or_cast(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = %s AND b = %s\", intval($a), (int) $b);",
                           "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_s_with_a_constant(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE k = '%s' AND z = %s\", 'abc', LIMIT_ROWS);",
                           "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_flagged_line_is_the_first_line_of_a_multi_line_statement(self):
        lines = php("$q = sprintf(\"SELECT * FROM t WHERE a = '%d'\",", "    $a);", "$r = mysql_query($q);")
        low, _, _ = self.lowered(lines, 2)
        self.assertTrue(low)
        lines = php("$q = sprintf(\"SELECT * FROM t WHERE a = '%s'\",", "    $a);", "$r = mysql_query($q);")
        low, _, _ = self.lowered(lines, 2)
        self.assertFalse(low)

    def test_other_assignment_with_a_raw_argument_keeps_the_finding(self):
        low, c, _ = self.q("if ($strict)", "{", "   $q = sprintf(\"SELECT * FROM t WHERE a = '%d'\", $a);", "}",
                           "else", "{", "   $q = sprintf(\"SELECT * FROM t WHERE a = '%s'\", $a);", "}",
                           "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_append_with_raw_input_keeps_the_finding(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = '%d'\", $a);",
                           "$q .= \" AND n = '\" . $_GET['n'] . \"'\";", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_placeholder_count_must_match(self):
        low, c, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = '%d' AND b = '%d'\", $a);", "$r = mysql_query($q);")
        self.assertFalse(low)
        self.assertTrue(any("placeholder(s)" in n for n in c["notes"]))

    def test_positional_placeholders_are_not_trusted(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE a = '%1\\$s'\", $a);", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_format_that_is_not_a_constant(self):
        low, _, _ = self.q("$q = sprintf($fmt, intval($a));", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_concatenation_with_casts(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE a = \" . (int) $a . \" AND b = \" . intval($b);",
                           "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_concatenation_with_raw_input_keeps_the_finding(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE a = \" . (int) $a . \" AND n = '\" . $n . \"'\";",
                           "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_double_quoted_interpolation_keeps_the_finding(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE a = $a\";", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_parameter_without_assignment_keeps_the_finding(self):
        low, c, _ = self.q("function run($q)", "{", "   return mysql_query($q);", "}", line=4)
        self.assertFalse(low)
        self.assertTrue(any("no assignment" in n for n in c["notes"]))

    def test_assignment_in_another_function_does_not_count(self):
        low, _, _ = self.q("function one()", "{", "   $q = sprintf(\"SELECT 1 WHERE a = %d\", $a);", "}",
                           "function two($q)", "{", "   return mysql_query($q);", "}", line=8)
        self.assertFalse(low)

    def test_sink_with_two_arguments(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT 1 WHERE a = %d\", $a);", "$r = mysqli_query($conn, $q);")
        self.assertTrue(low)

    def test_method_sink(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT 1 WHERE a = %d\", $a);", "$r = $db->query($q);")
        self.assertTrue(low)

    def test_only_for_sql_claims(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT 1 WHERE a = %d\", $a);", "$r = mysql_query($q);", cwe="CWE-79")
        self.assertFalse(low)

    def test_sql_binding_rule_is_unchanged(self):
        # v1 still decides the binding cases; v2 does not lower a prepare() with a variable in the SQL text
        lines = php("$s = $pdo->prepare(\"SELECT * FROM t WHERE a = $a\");", "$s->execute([$_GET['x']]);")
        low, c, _ = self.lowered(lines, 3)
        self.assertFalse(low)


# ---------------------------------------------------------------- fix 3b: escape function inside single quotes

class QuotedEscape(Base):
    def q(self, *body, line=None):
        lines = php(*body)
        return self.lowered(lines, line or len(lines))

    def test_quoted_placeholder_is_lowered_with_a_partial_note(self):
        low, c, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", mysql_real_escape_string($n));",
                           "$r = mysql_query($q);")
        self.assertTrue(low)
        self.assertIn("partial", c["protection"])
        self.assertTrue(any("GBK" in n for n in c["notes"]))

    def test_mysqli_escape_function_and_two_arguments(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s' AND m LIKE '%%%s%%'\","
                           " mysqli_real_escape_string($c, $n), mysqli_real_escape_string($c, $m));",
                           "$r = mysqli_query($c, $q);")
        self.assertTrue(low)

    def test_unquoted_placeholder_stays_flagged(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE id = %s\", mysql_real_escape_string($id));",
                           "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_placeholder_after_a_closed_quote_is_not_quoted(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s' AND id = %s\", mysql_real_escape_string($n),"
                           " mysql_real_escape_string($id));", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_one_raw_argument_keeps_the_finding(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s' AND m = '%s'\", mysql_real_escape_string($n), $m);",
                           "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_escape_function_mixed_with_other_allowed_arguments(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s' AND a = %d AND b = %s\","
                           " mysql_real_escape_string($n), $a, intval($b));", "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_concatenation_quoted_is_lowered(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE n = '\" . mysql_real_escape_string($n) . \"'\";",
                           "$r = mysql_query($q);")
        self.assertTrue(low)
        low, _, _ = self.q("$q = 'SELECT * FROM t WHERE n = \\'' . mysql_real_escape_string($n) . '\\'';",
                           "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_concatenation_unquoted_stays_flagged(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE id = \" . mysql_real_escape_string($id);", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_concatenation_quote_that_is_never_closed_stays_flagged(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE n = '\" . mysql_real_escape_string($n) . \" OR 1=1\";",
                           "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_double_quoted_string_with_a_variable_inside_quotes_stays_flagged(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE n = '$n'\";", "$r = mysql_query($q);")
        self.assertFalse(low)
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE n = '{$n}'\";", "$r = mysql_query($q);")
        self.assertFalse(low)

    def test_double_quoted_literal_with_single_quotes_and_no_variable_is_fine(self):
        low, _, _ = self.q("$q = \"SELECT * FROM t WHERE a = '5' AND n = '\" . mysql_real_escape_string($n) . \"'\";",
                           "$r = mysql_query($q);")
        self.assertTrue(low)

    def test_doubled_quote_does_not_open_a_string(self):
        self.assertFalse(protect_v2.in_single_quotes("WHERE a = 'it''s' AND b = "))
        self.assertTrue(protect_v2.in_single_quotes("WHERE a = 'it''s' AND b = '"))
        self.assertFalse(protect_v2.in_single_quotes("WHERE a = 'x\\'y' AND b = "))

    def test_only_sql_claims_and_only_the_escape_functions(self):
        low, _, _ = self.q("$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", addslashes($n));", "$r = mysql_query($q);")
        self.assertFalse(low)
        lines = php("$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", mysql_real_escape_string($n));", "$r = mysql_query($q);")
        low, _, _ = self.lowered(lines, 3, cwe="CWE-79")
        self.assertFalse(low)

    def test_high_is_still_never_lowered(self):
        lines = php("$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", mysql_real_escape_string($n));", "$r = mysql_query($q);")
        items = [disc(1, 3), scan(2, 3)]
        res = self.classify(lines, items)
        self.assertEqual(res["verdict"], "HIGH")
        self.assertFalse(items[0]["protection_check"]["lowered"])

    def test_off_without_the_flag(self):
        lines = php("$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", mysql_real_escape_string($n));", "$r = mysql_query($q);")
        res = self.classify(lines, [disc(1, 3)], v2=False)
        self.assertEqual(res["verdict"], "REVIEW")


# ---------------------------------------------------------------- fix 4: redirects

class Redirects(Base):
    LIB = {"lib.php": "<?php\nclass Cfg\n{\n   static public $VIEW = \"/items/view.php\";\n   const HOME = '/home.php';\n}\n"
                      "function go($url)\n{\n   header(\"Location: {$url}\", True, 303);\n   exit(0);\n}\n"}

    def red(self, line, cwe="CWE-601", files=None, rule="llm-discovery: Open Redirect"):
        return self.lowered(php(line), 2, cwe=cwe, files=files if files is not None else self.LIB, rule=rule)

    def test_constant_path_then_input_is_lowered(self):
        low, c, _ = self.red("header(\"Location: /items/view.php?id=\" . $_GET['id']);")
        self.assertTrue(low)
        self.assertEqual(c["protect_v2"], "redirect")

    def test_constant_resolved_through_the_project(self):
        low, _, _ = self.red("go(\"..\" . Cfg::$VIEW . \"?id=\" . $_POST['id']);")
        self.assertTrue(low)

    def test_wrapper_function_that_sets_the_header(self):
        low, _, _ = self.red("go(Cfg::$VIEW . '?id=' . $_POST['id']);")
        self.assertTrue(low)

    def test_user_input_first_keeps_the_finding(self):
        low, c, _ = self.red("go($_POST['next']);")
        self.assertFalse(low)
        self.assertTrue(any("does not start with a constant path" in n for n in c["notes"]))

    def test_header_with_user_input_first_keeps_the_finding(self):
        low, _, _ = self.red("header(\"Location: \" . $_GET['url']);")
        self.assertFalse(low)

    def test_a_lone_slash_before_input_keeps_the_finding(self):
        low, _, _ = self.red("header(\"Location: /\" . $_GET['p']);")
        self.assertFalse(low)

    def test_scheme_or_host_prefix_keeps_the_finding(self):
        low, _, _ = self.red("header(\"Location: //\" . $_GET['p']);")
        self.assertFalse(low)
        low, _, _ = self.red("header(\"Location: http://x.test/\" . $_GET['p']);")
        self.assertFalse(low)

    def test_variable_inside_the_string_before_the_path(self):
        low, _, _ = self.red("header(\"Location: $base/items\");")
        self.assertFalse(low)

    def test_constant_that_is_changed_somewhere_is_not_trusted(self):
        files = dict(self.LIB)
        files["other.php"] = "<?php\nCfg::$VIEW = $_GET['u'];\n"
        low, _, _ = self.red("go(Cfg::$VIEW . '?id=' . $_POST['id']);", files=files)
        self.assertFalse(low)

    def test_unknown_constant_is_not_trusted(self):
        low, _, _ = self.red("go(BASE_URL . '/x?id=' . $_POST['id']);")
        self.assertFalse(low)

    def test_only_for_redirect_claims(self):
        low, _, _ = self.red("header(\"Location: /items/view.php?id=\" . $_GET['id']);", cwe="CWE-284",
                             rule="llm-discovery: Broken access control")
        self.assertFalse(low)

    def test_other_header_is_ignored(self):
        low, _, _ = self.red("header(\"X-Next: /items/view.php?id=\" . $_GET['id']);")
        self.assertFalse(low)


# ---------------------------------------------------------------- never lower HIGH, never delete

class Guards(Base):
    def test_high_is_never_lowered(self):
        lines = php("echo htmlspecialchars($row['name']);")
        items = [disc(1, 2, "echo $row['name'];", "CWE-79"), scan(2, 2)]
        res = self.classify(lines, items)
        self.assertEqual(res["verdict"], "HIGH")
        self.assertFalse(items[0]["protection_check"]["lowered"])
        self.assertNotIn("protect_v2", items[0]["protection_check"])

    def test_one_unlowered_finding_keeps_the_file_in_review(self):
        lines = php("echo htmlspecialchars($row['name']);", "echo $other['x'];")
        items = [disc(1, 2, cwe="CWE-79"), disc(2, 3, cwe="CWE-79")]
        res = self.classify(lines, items)
        self.assertEqual(res["verdict"], "REVIEW")
        self.assertTrue(items[0]["protection_check"]["lowered"])
        self.assertFalse(items[1]["protection_check"]["lowered"])

    def test_scanner_findings_are_untouched(self):
        lines = php("echo htmlspecialchars($row['name']);")
        s = scan(1, 2)
        res = self.classify(lines, [s])
        self.assertEqual(res["verdict"], "SCANNER_REAL")
        self.assertNotIn("protection_check", s)

    def test_no_finding_is_removed_or_changed(self):
        lines = php("echo htmlspecialchars($row['name']);")
        it = disc(1, 2, "echo $row['name'];", "CWE-79")
        before = {k: json.dumps(v, sort_keys=True) for k, v in it.items()}
        res = self.classify(lines, [it])
        self.assertEqual([f["id"] for f in res["findings"]], [1])
        for k, v in before.items():
            self.assertEqual(json.dumps(it[k], sort_keys=True), v)

    def test_run_without_the_flag_gives_the_same_result_as_before(self):
        (self.dir / "a.php").write_text("\n".join(php("echo htmlspecialchars($row['name']);")), encoding="utf-8")
        prot = self.dir / "prot.json"
        prot.write_text(json.dumps(PROT), encoding="utf-8")
        it = disc(1, 2, "echo $row['name'];", "CWE-79")
        off = combine.run([json.loads(json.dumps(it))], self.dir, {"a.php"}, protections_path=prot)
        on = combine.run([json.loads(json.dumps(it))], self.dir, {"a.php"}, protections_path=prot, protect_v2=True)
        self.assertEqual(off["files"]["a.php"]["verdict"], "REVIEW")
        self.assertEqual(on["files"]["a.php"]["verdict"], "REVIEW_LOW")
        self.assertNotIn("protect_v2", off)
        self.assertTrue(on["protect_v2"])

    def test_missing_protections_file_turns_v2_off_with_a_warning(self):
        res = combine.run([], self.dir, set(), protections_path=self.dir / "none.json", protect_v2=True)
        self.assertIn("protections", res["warning"])
        self.assertFalse(res.get("protect_v2", False))


# ---------------------------------------------------------------- replay (--from-run)

class Replay(Base):
    def make_run(self):
        run = self.dir / "oldrun"
        run.mkdir()
        (self.dir / "proj").mkdir()
        (self.dir / "proj" / "a.php").write_text("\n".join(php("echo htmlspecialchars($row['name']);")), encoding="utf-8")
        (self.dir / "proj" / "b.php").write_text("<?php\necho 1;\n", encoding="utf-8")
        it = disc(1, 2, "echo $row['name'];", "CWE-79")
        it["protection_check"] = {"applies": False, "lowered": False, "protection": "", "variables": [], "notes": ["old"]}
        data = {"meta": {"discovery": {"read_files": ["a.php", "b.php"], "below_limit": {}}},
                "findings": [it]}
        (run / "findings.json").write_text(json.dumps(data), encoding="utf-8")
        before = (run / "findings.json").read_text(encoding="utf-8")
        prot = self.dir / "prot.json"
        prot.write_text(json.dumps(PROT), encoding="utf-8")
        labels = self.dir / "labels.json"
        labels.write_text(json.dumps([{"path": "a.php", "vulnerable": False}, {"path": "b.php", "vulnerable": False}]),
                          encoding="utf-8")
        return run, self.dir / "proj", prot, labels, before

    def test_replay_off_and_on(self):
        run, proj, prot, labels, before = self.make_run()
        off = combine.replay(run, proj, labels, prot, False, self.dir / "o1")
        on = combine.replay(run, proj, labels, prot, True, self.dir / "o2")
        self.assertEqual(off["files"]["a.php"]["verdict"], "REVIEW")
        self.assertEqual(on["files"]["a.php"]["verdict"], "REVIEW_LOW")
        self.assertEqual(off["evaluation"]["b_high_review_scanner_real"]["FP"], 1)
        self.assertEqual(on["evaluation"]["b_high_review_scanner_real"]["FP"], 0)
        self.assertEqual((run / "findings.json").read_text(encoding="utf-8"), before, "the stored run must not change")
        for folder in ("o1", "o2"):
            for name in ("combine_replay.json", "findings_replay.json", "report_replay.md"):
                self.assertTrue((self.dir / folder / name).exists())
        stored = json.loads((self.dir / "o2" / "findings_replay.json").read_text(encoding="utf-8"))["findings"][0]
        self.assertNotIn("old", stored["protection_check"]["notes"], "the old protection_check is made again")

    def test_command_line_runs_no_scanner_and_no_llm(self):
        run, proj, prot, labels, _ = self.make_run()
        argv = ["sastllm.py", str(proj), "--from-run", str(run), "--protect-v2", "--labels", str(labels),
                "--protections", str(prot), "--out", str(self.dir / "cli")]
        boom = mock.Mock(side_effect=AssertionError("must not be called"))
        out = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(llm, "check_ollama", boom), \
                mock.patch.object(llm, "ask_ollama", boom), mock.patch.object(llm, "_http_json", boom), \
                mock.patch.dict(scanners.RUNNERS, {k: boom for k in scanners.RUNNERS}), \
                contextlib.redirect_stdout(out):
            sastllm.main()
        self.assertIn("REVIEW_LOW 1", out.getvalue())
        self.assertTrue((self.dir / "cli" / "report_replay.md").exists())

    def test_protect_v2_alone_is_refused(self):
        argv = ["sastllm.py", str(self.dir), "--protect-v2"]
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            sastllm.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--protect-v2", err.getvalue())

    def test_missing_run_folder_is_refused(self):
        argv = ["sastllm.py", str(self.dir), "--from-run", str(self.dir / "nope")]
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            sastllm.main()
        self.assertIn("--from-run", err.getvalue())


class Helpers(unittest.TestCase):
    def test_split_args_ignores_commas_in_strings(self):
        self.assertEqual(protect_v2.split_args("\"a, b (c\", $x, f(1, 2)"), ["\"a, b (c\"", "$x", "f(1, 2)"])

    def test_php_only_blanks_html_and_keeps_positions(self):
        text = "<b>don't</b><?php echo $a; ?> it's <?= $b ?>"
        out = protect_v2.php_only(text)
        self.assertEqual(len(out), len(text))
        self.assertIn("echo $a;", out)
        self.assertIn("$b", out)
        self.assertNotIn("don", out)

    def test_split_concat_keeps_numbers_and_calls(self):
        self.assertEqual(protect_v2.split_concat("'a' . f($x . $y) . 1.5 . $z"), ["'a'", "f($x . $y)", "1.5", "$z"])


if __name__ == "__main__":
    unittest.main()
