"""Tests for the safe (offline) defaults. Fake scanners and fake Ollama only, temp files only.

Run (from the repo root): python3 -I tests/test_defaults.py -v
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

import sastllm  # noqa: E402
import scanners  # noqa: E402


def parse(*argv):
    with mock.patch.object(sys, "argv", ["sastllm.py", "target", *argv]):
        return sastllm.parse_args()


def run_main(*argv):
    """Run main(); return (exit code or None, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = None
    with mock.patch.object(sys, "argv", ["sastllm.py", *argv]), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            sastllm.main()
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


OK_RESULT = {"tool": "semgrep", "status": "ok", "findings": [], "notes": [], "seconds": 0.0}


class Defaults(unittest.TestCase):
    def test_semgrep_config_default_is_bundled_rules_not_auto(self):
        a = parse()
        self.assertEqual(a.semgrep_config, str(sastllm.DEFAULT_RULES))
        self.assertNotIn("auto", a.semgrep_config.split(","))
        self.assertTrue(a.semgrep_config_is_default)
        self.assertEqual(sastllm.DEFAULT_RULES, ROOT / "rules" / "semgrep-php")

    def test_bundled_rules_folder_exists_in_the_repo(self):
        self.assertTrue(any(sastllm.DEFAULT_RULES.rglob("*.yaml")))

    def test_explicit_semgrep_config_is_kept(self):
        a = parse("--semgrep-config", "/some/rules")
        self.assertEqual(a.semgrep_config, "/some/rules")
        self.assertFalse(a.semgrep_config_is_default)

    def test_semgrep_extra_is_added_to_the_default(self):
        a = parse("--semgrep-extra", "p/dockerfile")
        self.assertEqual(a.semgrep_config, f"{sastllm.DEFAULT_RULES},p/dockerfile")

    def test_profile_full_is_gone(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            parse("--profile", "full")

    def test_fallback_model_default_is_off(self):
        self.assertEqual(parse().fallback_model, "")
        self.assertEqual(parse("--combine").fallback_model, "")
        self.assertEqual(parse("--tools", "none").fallback_model, "")

    def test_fallback_model_explicit_is_kept(self):
        self.assertEqual(parse("--fallback-model", "qwen2.5-coder:14b").fallback_model, "qwen2.5-coder:14b")
        self.assertEqual(parse("--fallback-model", "").fallback_model, "")


class CombineDefaults(unittest.TestCase):
    def fails(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            parse(*argv)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def test_combine_turns_the_three_settings_on(self):
        a = parse("--combine")
        self.assertTrue(a.strip_comments)
        self.assertTrue(a.hide_paths)
        self.assertTrue(a.no_roles)

    def test_passing_the_old_flags_gives_the_same_arguments(self):
        plain = vars(parse("--combine", "--protect-v2"))
        explicit = vars(parse("--combine", "--protect-v2", "--strip-comments", "--hide-paths", "--no-roles"))
        self.assertEqual(plain, explicit)

    def test_keep_comments_turns_stripping_off(self):
        a = parse("--combine", "--keep-comments")
        self.assertFalse(a.strip_comments)
        self.assertTrue(a.hide_paths and a.no_roles)

    def test_show_paths_turns_hiding_off(self):
        a = parse("--combine", "--show-paths")
        self.assertFalse(a.hide_paths)
        self.assertTrue(a.strip_comments and a.no_roles)

    def test_with_roles_turns_the_role_skip_off(self):
        a = parse("--combine", "--with-roles")
        self.assertFalse(a.no_roles)
        self.assertTrue(a.strip_comments and a.hide_paths)

    def test_all_three_undo_flags_together(self):
        a = parse("--combine", "--keep-comments", "--show-paths", "--with-roles")
        self.assertFalse(a.strip_comments or a.hide_paths or a.no_roles)

    def test_contradicting_flags_are_refused(self):
        for pair in (("--strip-comments", "--keep-comments"), ("--hide-paths", "--show-paths"), ("--no-roles", "--with-roles")):
            self.assertIn("contradict", self.fails("--combine", *pair))

    def test_other_modes_keep_their_defaults(self):
        for argv in ((), ("--tools", "none"), ("--discover",)):
            a = parse(*argv)
            self.assertFalse(a.strip_comments or a.hide_paths or a.no_roles, argv)

    def test_other_modes_still_accept_the_old_flags(self):
        a = parse("--tools", "none", "--strip-comments", "--hide-paths", "--no-roles")
        self.assertTrue(a.strip_comments and a.hide_paths and a.no_roles)

    def test_undo_flags_need_combine(self):
        for flag in ("--keep-comments", "--show-paths", "--with-roles"):
            self.assertIn("only work with --combine", self.fails(flag))

    def test_from_run_does_not_change_the_settings(self):
        a = parse("--combine", "--from-run", "some_folder")
        self.assertFalse(a.strip_comments or a.hide_paths or a.no_roles)


class SemgrepEnvironment(unittest.TestCase):
    def test_env_switches_metrics_and_version_check_off(self):
        env = scanners.semgrep_env(["/rules"])
        self.assertEqual(env["SEMGREP_SEND_METRICS"], "off")
        self.assertEqual(env["SEMGREP_ENABLE_VERSION_CHECK"], "0")
        self.assertIn("PATH", env)  # the rest of the environment is kept

    def test_env_overrides_a_value_set_by_the_user(self):
        with mock.patch.dict("os.environ", {"SEMGREP_SEND_METRICS": "on"}):
            self.assertEqual(scanners.semgrep_env(["/rules"])["SEMGREP_SEND_METRICS"], "off")

    def test_env_is_not_changed_for_auto(self):
        self.assertIsNone(scanners.semgrep_env(["auto"]))

    def test_run_semgrep_passes_the_env(self):
        seen = {}

        def fake_run(cmd, timeout, env=None):
            seen["env"], seen["cmd"] = env, cmd
            Path(cmd[cmd.index("--output") + 1]).write_text(json.dumps({"results": [], "errors": []}))
            return mock.Mock(returncode=0, stderr="", stdout="")

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(scanners.shutil, "which", return_value="/usr/bin/semgrep"), \
                mock.patch.object(scanners, "_run", side_effect=fake_run):
            res = scanners.run_semgrep(Path(d), Path(d), 5, str(sastllm.DEFAULT_RULES))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(seen["env"]["SEMGREP_SEND_METRICS"], "off")
        self.assertEqual(seen["env"]["SEMGREP_ENABLE_VERSION_CHECK"], "0")
        self.assertIn(str(sastllm.DEFAULT_RULES), seen["cmd"])


class RulesAndAuto(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "app"
        self.target.mkdir()
        (self.target / "a.php").write_text("<?php echo 1;")
        self.out = Path(self.tmp.name) / "out"
        self.boom = mock.Mock(side_effect=AssertionError("scanner must not run"))

    def main(self, *extra, runners=None):
        argv = [str(self.target), "--tools", "semgrep", "--no-llm", "--out", str(self.out), *extra]
        with mock.patch.object(scanners, "RUNNERS", runners or {"semgrep": self.boom}):
            return run_main(*argv)

    def test_missing_bundled_rules_stop_with_a_clear_message(self):
        with mock.patch.object(sastllm, "DEFAULT_RULES", Path(self.tmp.name) / "no-such-rules"):
            code, out, err = self.main()
        self.assertEqual(code, 2)
        self.assertIn("bundled Semgrep rules folder is missing", err)
        self.assertIn("will not switch to \"auto\"", err)
        self.boom.assert_not_called()

    def test_missing_bundled_rules_do_not_matter_when_a_config_is_given(self):
        with mock.patch.object(sastllm, "DEFAULT_RULES", Path(self.tmp.name) / "no-such-rules"):
            code, out, err = self.main("--semgrep-config", "/my/rules", runners={"semgrep": lambda *a, **k: OK_RESULT})
        self.assertIsNone(code)

    def test_auto_is_refused_without_the_flag(self):
        code, out, err = self.main("--semgrep-config", "auto")
        self.assertEqual(code, 2)
        self.assertIn("--allow-semgrep-auto", err)
        self.assertIn("internet", err)
        self.boom.assert_not_called()

    def test_auto_inside_a_list_is_refused_too(self):
        code, out, err = self.main("--semgrep-config", "/my/rules, auto")
        self.assertEqual(code, 2)
        self.boom.assert_not_called()

    def test_auto_with_the_flag_runs_and_warns(self):
        code, out, err = self.main("--semgrep-config", "auto", "--allow-semgrep-auto",
                                   runners={"semgrep": lambda *a, **k: OK_RESULT})
        self.assertIsNone(code)
        self.assertIn("auto was used on request", err)
        self.assertIn("auto was used on request", (self.out / "report.md").read_text())

    def test_default_rules_run_without_any_warning(self):
        code, out, err = self.main(runners={"semgrep": lambda *a, **k: OK_RESULT})
        self.assertIsNone(code)
        self.assertNotIn("auto", err)

    def test_tools_none_does_not_need_the_rules(self):
        # Only another scanner is asked for, so the Semgrep rules folder is not needed. (No LLM is started.)
        gitleaks_ok = dict(OK_RESULT, tool="gitleaks")
        with mock.patch.object(sastllm, "DEFAULT_RULES", Path(self.tmp.name) / "no-such-rules"):
            with mock.patch.object(scanners, "RUNNERS", {"gitleaks": lambda *a, **k: gitleaks_ok}):
                code, out, err = run_main(str(self.target), "--tools", "gitleaks", "--no-llm",
                                          "--out", str(self.out))
        self.assertNotIn("bundled Semgrep rules", err)


class OutputFolderRemoved(unittest.TestCase):
    """The output folder is created again if it disappears during a scan (instead of crashing)."""

    def test_cache_put_recreates_the_folder(self):
        import llm
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "gone"
            cache = llm.Cache(out / "llm_cache.json")
            cache.put("k", {"v": 1})
            self.assertEqual(json.loads((out / "llm_cache.json").read_text()), {"k": {"v": 1}})

    def test_scan_survives_a_removed_output_folder(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "app"
            target.mkdir()
            (target / "a.php").write_text("<?php echo 1;")
            out = Path(d) / "out"

            def runner_that_removes_the_folder(tgt, out_dir, *a, **k):
                shutil.rmtree(out_dir)
                return OK_RESULT

            with mock.patch.object(scanners, "RUNNERS", {"semgrep": runner_that_removes_the_folder}):
                code, o, err = run_main(str(target), "--tools", "semgrep", "--no-llm", "--out", str(out))
            self.assertIsNone(code, err)
            self.assertTrue((out / "report.md").exists())
            self.assertTrue((out / "findings.json").exists())
            self.assertTrue((out / "final_result.json").exists())


class LabelsWarning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "app"
        self.target.mkdir()
        (self.target / "a.php").write_text("<?php echo 1;")
        (self.target / "b.php").write_text("<?php echo 2;")
        self.out = Path(self.tmp.name) / "out"

    def labels(self, rows):
        p = Path(self.tmp.name) / "labels.json"
        p.write_text(json.dumps([{"path": a, "vulnerable": b} for a, b in rows]))
        return p

    def run_scan(self, *extra):
        runners = {"semgrep": lambda *a, **k: OK_RESULT}
        with mock.patch.object(scanners, "RUNNERS", runners):
            return run_main(str(self.target), "--tools", "semgrep", "--no-llm", "--out", str(self.out), *extra)

    def test_helper_flags_a_labels_file_for_another_folder(self):
        p = self.labels([("x/one.php", True), ("x/two.php", False), ("a.php", True)])
        self.assertIn("does not match this folder", sastllm.labels_mismatch(p, self.target))

    def test_helper_is_quiet_when_labels_match(self):
        p = self.labels([("a.php", True), ("b.php", False), ("other.php", None)])
        self.assertIsNone(sastllm.labels_mismatch(p, self.target))

    def test_main_warns_and_keeps_going(self):
        p = self.labels([("x/one.php", True), ("x/two.php", False)])
        code, out, err = self.run_scan("--labels", str(p))
        self.assertIsNone(code)
        self.assertIn("does not match this folder", err)
        self.assertIn("--labels FILE", err)
        self.assertIn("does not match this folder", (self.out / "report.md").read_text())

    def test_labels_default_is_none_even_if_a_labels_json_is_in_the_folder(self):
        import os
        self.assertIsNone(parse().labels)
        self.labels([("x/one.php", True), ("x/two.php", False)])   # <tmp>/labels.json: must be ignored
        old = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            code, out, err = self.run_scan()
        finally:
            os.chdir(old)
        self.assertIsNone(code)
        self.assertNotIn("Labels :", out)
        self.assertNotIn("does not match", err)

    def test_missing_labels_file_is_an_error(self):
        code, out, err = self.run_scan("--labels", str(Path(self.tmp.name) / "nope.json"))
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_labels_none_still_works(self):
        code, out, err = self.run_scan("--labels", "none")
        self.assertIsNone(code)
        self.assertNotIn("does not match", err)

    def test_matching_labels_give_no_warning(self):
        p = self.labels([("a.php", True), ("b.php", False)])
        code, out, err = self.run_scan("--labels", str(p))
        self.assertNotIn("does not match", err)
        self.assertIn("Labels :", out)


if __name__ == "__main__":
    unittest.main()
