"""Tests for the local web UI: zip extraction, the job runner (fake scan), results.

No Ollama, no scanners. Temp files only.

Run (from the repo root): python3 -I tests/test_webui.py -v
"""
import http.client
import json
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import combine  # noqa: E402
import webui  # noqa: E402
import webui_report as wr  # noqa: E402
import webui_viewer as viewer  # noqa: E402


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class ExtractTests(TempCase):
    def zip_of(self, members, symlink=None):
        path = self.tmp / "in.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in members:
                zf.writestr(name, data)
            if symlink:
                info = zipfile.ZipInfo(symlink[0])
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, symlink[1])
        return path

    def rejected(self, path, pattern, **limits):
        dest = self.tmp / "job" / "code"
        with self.assertRaisesRegex(webui.ExtractError, pattern):
            webui.safe_extract(path, dest, **limits)
        self.assertFalse(dest.exists(), "nothing may be left behind")

    def test_good_zip(self):
        dest = self.tmp / "code"
        info = webui.safe_extract(self.zip_of([("index.php", "<?php"), ("a/b/c.php", "x")]), dest)
        self.assertEqual(info["files"], 2)
        self.assertEqual((dest / "a/b/c.php").read_text(), "x")

    def test_path_escape(self):
        for name in ("../evil.php", "a/../../evil.php", "a\\..\\..\\evil.php"):
            with self.subTest(name=name):
                self.rejected(self.zip_of([("ok.php", "x"), (name, "bad")]), r"'\.\.' path")
                self.assertEqual(list(self.tmp.rglob("evil.php")), [])

    def test_absolute_path(self):
        for name in ("/tmp/evil.php", "\\evil.php", "C:/evil.php"):
            with self.subTest(name=name):
                self.rejected(self.zip_of([(name, "bad")]), "absolute path")

    def test_symlink(self):
        path = self.zip_of([("ok.php", "x")], symlink=("link.php", "/etc/passwd"))
        self.rejected(path, "symlink")

    def test_zip_size_limit(self):
        self.rejected(self.zip_of([("a.php", "x" * 100)]), "over the 10-byte", max_zip_bytes=10)

    def test_unpacked_size_limit(self):
        path = self.zip_of([("a.php", "x" * 600), ("b.php", "x" * 600)])
        self.rejected(path, "unpacked size", max_unpacked_bytes=1000)

    def test_file_count_limit(self):
        path = self.zip_of([(f"{i}.php", "x") for i in range(5)])
        self.rejected(path, "file limit", max_files=4)

    def test_not_a_zip(self):
        path = self.tmp / "in.zip"
        path.write_text("hello")
        self.rejected(path, "cannot extract")

    def test_clashing_names(self):
        self.rejected(self.zip_of([("a", "x"), ("a/b.php", "y")]), "cannot extract")

    def test_git_and_macos_metadata_left_out(self):
        dest = self.tmp / "code"
        info = webui.safe_extract(self.zip_of([
            ("p/.git/config", "[core]\nfsmonitor = touch pwned"), ("p/.GIT/x", "y"),
            ("__MACOSX/p/._a.php", "junk"), ("p/a.php", "x")]), dest)
        self.assertEqual((info["files"], info["skipped"]), (1, 3))
        self.assertEqual([p.name for p in dest.rglob("*") if p.is_file()], ["a.php"])


# A fake scan: prints the same kind of lines as sastllm.py and writes a report.
FAKE_SCAN = r"""
import pathlib, signal, sys, time
signal.signal(signal.SIGINT, signal.default_int_handler)
out, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
print("Scanning ...")
print("Reviewing 2 finding(s) with fake ...")
print("  [1/2] a.php:3  REAL 1s  (ETA 0m05s)")
if mode == "fail":
    sys.exit(1)
if mode == "slow":
    try:
        time.sleep(60)
    except KeyboardInterrupt:
        (out / "report.md").write_text("partial")
        sys.exit(0)
(out / "report.md").write_text("done")
"""


class RunnerTests(TempCase):
    def setUp(self):
        super().setUp()
        self.store = webui.JobStore(self.tmp / "jobs")
        self.runner = webui.Runner(self.store)
        self.script = self.tmp / "fake.py"
        self.script.write_text(FAKE_SCAN)

    def start(self, mode):
        job = self.store.create("p.zip")
        self.runner.start(job, cmd=[sys.executable, str(self.script),
                                    str(self.store.out_dir(job)), mode])
        self.addCleanup(self.runner.stop, job, 2)
        return job

    def finished(self):
        self.runner.thread.join(20)
        self.assertIsNone(self.runner.current)

    def wait_for_log(self, job, text):
        for _ in range(200):
            if text in self.store.log_path(job).read_text():
                return
            time.sleep(0.05)
        self.fail(f"{text!r} never appeared in the log")

    def test_done(self):
        job = self.start("ok")
        self.finished()
        self.assertEqual(self.store.meta(job)["state"], "done")

    def test_failed(self):
        job = self.start("fail")
        self.finished()
        self.assertEqual(self.store.meta(job)["state"], "failed")

    def test_one_at_a_time_progress_delete_and_stop(self):
        job = self.start("slow")
        self.wait_for_log(job, "[1/2]")  # visible while running: output is unbuffered
        self.assertEqual(self.store.meta(job)["state"], "running")
        other = self.store.create("q.zip")
        with self.assertRaisesRegex(RuntimeError, "already running"):
            self.runner.start(other)
        with self.assertRaisesRegex(RuntimeError, "stop the scan"):
            self.runner.delete(job)
        self.assertTrue(self.runner.stop(job))
        self.assertEqual(self.store.meta(job)["state"], "stopped")
        self.assertEqual((self.store.out_dir(job) / "report.md").read_text(), "partial")
        self.runner.delete(job)
        self.assertFalse(self.store.exists(job))

    def used_job(self, state="done"):
        """A job that was scanned before -> (id, every file in it with its content)."""
        job = self.store.create("p.zip")
        (self.store.code_dir(job) / "sub").mkdir()
        (self.store.code_dir(job) / "sub" / "a.php").write_text("<?php echo 1;")
        (self.store.out_dir(job) / "report.md").write_text("old report")
        self.store.log_path(job).write_text("old log")
        self.store.set_state(job, state, started=1, ended=2)
        return job, self.files(job)

    def files(self, job):
        d = self.store.job_dir(job)
        return {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}

    def fake_cmd(self, mode="ok"):
        return mock.patch.object(webui, "build_scan_cmd", lambda code, out, remote=None: [
            sys.executable, str(self.script), str(out), mode])

    def test_scan_again_runs_in_a_new_job(self):
        for state in ("done", "failed", "stopped", "interrupted"):
            with self.subTest(state=state), self.fake_cmd():
                old, before = self.used_job(state)
                new = self.runner.start(old)
                self.finished()
                self.assertNotEqual(new, old)
                self.assertEqual(self.files(old), before)
                self.assertEqual((self.store.code_dir(new) / "sub" / "a.php").read_text(), "<?php echo 1;")
                self.assertEqual((self.store.out_dir(new) / "report.md").read_text(), "done")
                meta = self.store.meta(new)
                self.assertEqual((meta["id"], meta["name"], meta["state"]), (new, "p.zip", "done"))

    def test_first_scan_uses_the_job_itself(self):
        job = self.store.create("p.zip")
        with self.fake_cmd():
            self.assertEqual(self.runner.start(job), job)
        self.finished()
        self.assertEqual(len(self.store.list()), 1)

    def test_refused_scan_again_makes_no_copy(self):
        old, before = self.used_job()
        needs_consent = webui.Runner(self.store, {"host": "h"})
        with mock.patch.object(self.store, "clone") as clone:
            with self.assertRaises(webui.ConsentNeeded):
                needs_consent.start(old)
            self.start("slow")
            with self.assertRaisesRegex(RuntimeError, "already running"):
                self.runner.start(old)
        clone.assert_not_called()
        self.assertEqual(self.files(old), before)

    def test_failed_start_removes_the_copy(self):
        old, before = self.used_job()
        real_popen, started = subprocess.Popen, []

        def popen(*args, **kwargs):
            started.append(real_popen(*args, **kwargs))
            return started[-1]

        for what in (mock.patch.object(webui.subprocess, "Popen", side_effect=OSError("no")),
                     mock.patch.object(webui.shutil, "copytree", side_effect=OSError("disk full")),
                     mock.patch.object(self.store, "set_state", side_effect=OSError("disk full"))):
            with what, self.fake_cmd("slow"), self.assertRaises(OSError):
                self.runner.start(old)
            self.assertEqual([p.name for p in self.store.root.iterdir()], [old])
            self.assertIsNone(self.runner.current)
        with mock.patch.object(webui.subprocess, "Popen", popen), self.fake_cmd("slow"), \
                mock.patch.object(self.store, "set_state", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            self.runner.start(old)
        self.assertIsNotNone(started[0].returncode)  # the process did not outlive its job
        self.assertEqual(self.files(old), before)
        with self.fake_cmd():
            self.runner.start(old)  # and the next try works
        self.finished()

    def test_restart_marks_running_job_interrupted(self):
        job = self.store.create("p.zip")
        self.store.set_state(job, "running")
        webui.Runner(webui.JobStore(self.tmp / "jobs")).reconcile_startup()
        self.assertEqual(self.store.meta(job)["state"], "interrupted")

    def test_restart_keeps_every_job(self):
        jobs = {}
        for state in ("new", "running", "done", "failed", "stopped", "interrupted"):
            job, _ = self.used_job(state)
            jobs[job] = self.files(job)
        for _ in range(2):
            store = webui.JobStore(self.tmp / "jobs")
            webui.Runner(store).reconcile_startup()
        self.assertEqual({j["id"] for j in store.list()}, set(jobs))
        for job, before in jobs.items():
            after = self.files(job)
            before.pop("meta.json"), after.pop("meta.json")  # "running" becomes "interrupted"
            self.assertEqual(after, before)

    def test_scan_command(self):
        cmd = webui.build_scan_cmd("/c", "/o")
        self.assertEqual(cmd[1:], [str(ROOT / "sastllm.py"), "/c", "--combine",
                                   "--protect-v2", "--out", "/o"])

    def test_bad_job_id(self):
        for bad in ("..", "../x", "", "ABCDEF123456"):
            self.assertFalse(self.store.exists(bad))


class ParseTests(TempCase):
    def test_progress(self):
        log = ("Scanning ...\nUnique findings after merging: 2\nReviewing 2 finding(s) with m ...\n"
               "  [2/2] a.php:9  REAL 40s  (ETA 0m00s)\n")
        p = webui.parse_progress(log)
        self.assertEqual((p["done"], p["total"], p["percent"], p["eta"]), (2, 2, 100, "0m00s"))
        p = webui.parse_progress(log + "\nDiscovery: reading 67 file(s) with m ...\n")
        self.assertEqual((p["done"], p["total"], p["eta"]), (0, 67, ""))
        p = webui.parse_progress(log + "Discovery: reading 67 file(s) with m ...\n"
                                 "  [12/67] x/[1/2] y.php  0 vulnerable, 0 uncertain 9s  (ETA 41m07s)\n")
        self.assertEqual((p["done"], p["total"], p["eta"]), (12, 67, "41m07s"))
        self.assertIn("reading files", p["phase"])

    def test_finish_time(self):
        rates = webui.past_rates([])
        self.assertEqual(rates, webui.DEFAULT_SECONDS)
        # scanners still running: one finding per file is assumed, plus reading
        self.assertEqual(webui.estimate_remaining("Scanning ...\n", 10, rates), 700)
        log = "Scanning ...\nReviewing 20 finding(s) with m ...\n"
        self.assertEqual(webui.estimate_remaining(log, 10, rates), 20 * 25 + 10 * 45)
        self.assertEqual(webui.estimate_remaining(log, 10, rates, idle=9999), 950 - 25)
        # a slower machine raises the estimate as items finish
        slow = log + "".join(f"  [{i}/20] a.php:{i}  REAL 85s  (ETA 1m00s)\n" for i in range(1, 6))
        self.assertEqual(webui.estimate_remaining(slow, 10, rates), 15 * 55 + 10 * 45)
        read = log + "Discovery: reading 10 file(s) with m ...\n  [4/10] a.php  x 45s  (ETA 4m30s)\n"
        self.assertEqual(webui.estimate_remaining(read, 10, rates), 6 * 45)

    def test_cached_items_and_past_scans(self):
        log = ("Reviewing 9 finding(s) with m ...\n  [1/9] a.php:1  REAL (cached)  (ETA 0m00s)\n"
               "  [2/9] a.php:2  REAL 30s  (ETA 0m09s)\n")
        self.assertEqual(webui.step_times(log)["review"], [0, 30])
        self.assertEqual(webui.past_rates([log] * 5)["review"], 30.0)

    def test_results_table(self):
        files = {"b.php": "REVIEW", "a.php": "CLEAN", "c.php": "HIGH"}
        detail = {"source": "Semgrep + LLM", "line": 4, "evidence": "echo $_GET['q'];"}
        (self.tmp / "final_result.json").write_text(json.dumps(
            {"final_verdict": {"counts": {"HIGH": 1}, "files": files}}))
        (self.tmp / "findings.json").write_text(json.dumps(
            {"meta": {"warnings": [], "date": "2026-01-02 03:04", "model": "m", "combine": {"files": {"c.php": detail, "b.php": detail}}},
             "tools": [{"tool": "semgrep", "status": "skipped", "notes": ["not found"]}]}))
        res = webui.read_results(self.tmp)
        self.assertEqual([r["file"] for r in res["rows"]], ["c.php", "b.php"])
        self.assertEqual(res["rows"][0], {"file": "c.php", "verdict": "HIGH", **detail})
        self.assertIn("semgrep was skipped", res["warnings"][0])
        self.assertEqual((res["date"], res["model"]), ("2026-01-02 03:04", "m"))

    def test_no_results_yet(self):
        self.assertIsNone(webui.read_results(self.tmp))


def finding(number, line, cwe, llm_class=None, path="a.php", verdict=None, **review):
    """A finding shaped like the ones in findings.json."""
    llm = llm_class is not None
    item = {"id": number, "path": path, "line": line, "cwe": cwe,
            "tools": ["llm-discovery"] if llm else ["Semgrep"],
            "rules": [f"llm-discovery: {llm_class}" if llm else "Semgrep: rules.php.tainted-sql-string"],
            "messages": [f"llm-discovery: {llm_class}: because" if llm else "Semgrep: rule text"],
            "review": {"verdict": verdict or ("VULNERABLE" if llm else "REAL"), "evidence": "", "fix": "",
                       "answered_by": "m", **review}}
    if llm:
        item["origin"] = "discovery"
    return item


def write_scan(out_dir, findings, path="a.php"):
    refs = [{"id": f["id"]} for f in findings]
    (out_dir / "findings.json").write_text(json.dumps({"findings": findings, "meta": {
        "seconds": 75, "date": "d", "model": "m",
        "combine": {"counts": {"HIGH": 1}, "files": {path: {"findings": refs}}}}}))


class CategoryTests(TempCase):
    def setUp(self):
        super().setUp()
        self.cats, warning = wr.load_categories()
        self.assertEqual(warning, "")

    def category(self, cwe, llm_class=None):
        return wr.categorize(finding(1, 1, cwe, llm_class), self.cats)

    def test_cwe_variants(self):
        long = "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
        for cwe in ([long], ["CWE-89"], ["cwe-089"], ["CWE_89"], ["89"], [89], "CWE-89"):
            with self.subTest(cwe=cwe):
                self.assertEqual(self.category(cwe), "SQL injection")

    def test_first_cwe_that_is_listed_wins(self):
        self.assertEqual(self.category(["CWE-94: Code Injection", "CWE-78: OS Command"]), "Command injection")

    def test_missing_and_unknown_cwe_go_to_others(self):
        for cwe in ([], None, [""], ["unknown"], ["CWE-12345"]):
            with self.subTest(cwe=cwe):
                self.assertEqual(self.category(cwe), "Others")
        self.assertEqual(self.category([], "SQL injection"), "Others")  # no CWE: Others

    def test_model_class_name_beats_its_cwe(self):
        self.assertEqual(self.category(["CWE-94"], "Local File Inclusion (LFI)"), "File inclusion (LFI/RFI)")
        self.assertEqual(self.category(["CWE-79"], "Clickjacking"), "Others")
        self.assertEqual(self.category(["CWE-91"], "Insecure direct object reference"),
                         "IDOR / broken access control")

    def test_every_required_category_exists(self):
        names = [c["name"] for c in self.cats]
        self.assertEqual(len(names), 16)
        self.assertEqual(names[-1], "Others")

    def test_edited_and_broken_file(self):
        path = self.tmp / "c.json"
        path.write_text(json.dumps({"categories": [{"name": "Mine", "cwe": ["CWE-89"]}]}))
        cats, warning = wr.load_categories(path)
        self.assertEqual((wr.categorize(finding(1, 1, ["CWE-89"]), cats), warning), ("Mine", ""))
        self.assertEqual(wr.categorize(finding(1, 1, ["CWE-79"]), cats), "Others")
        path.write_text("{ not json")
        cats, warning = wr.load_categories(path)
        self.assertEqual([c["name"] for c in cats], ["Others"])
        self.assertIn("could not be read", warning)


class ReportTests(TempCase):
    def entries(self, *findings):
        write_scan(self.tmp, list(findings))
        return wr.build_report(self.tmp, self.tmp)

    def test_verdicts_pairing_and_dismissed(self):
        low = finding(3, 40, ["CWE-79"], "XSS")
        low["protection_check"] = {"lowered": True}
        report = self.entries(
            finding(1, 10, ["CWE-89"], "SQL injection"), finding(2, 12, ["CWE-89"]), low,
            finding(4, 60, ["CWE-89"]), finding(5, 80, ["CWE-89"], verdict="UNCERTAIN"),
            finding(6, 99, ["CWE-89"], verdict="FALSE_POSITIVE"))
        got = [(e["verdict"], e["line"], e["source"]) for e in report["entries"]]
        self.assertEqual(got, [("HIGH", 10, "Semgrep + LLM"), ("SCANNER_REAL", 60, "Semgrep"),
                               ("REVIEW_LOW", 40, "LLM"), ("SCANNER_UNCERTAIN", 80, "Semgrep")])
        self.assertEqual(report["entries"][0]["lines"], [10, 12])
        self.assertEqual(report["dismissed"], 1)

    def test_pair_of_different_categories_stays_apart(self):
        report = self.entries(finding(1, 10, ["CWE-79"], "XSS"), finding(2, 12, ["CWE-89"]))
        self.assertEqual([(e["verdict"], e["source"], e["also"]) for e in report["entries"]],
                         [("HIGH", "LLM", [12]), ("HIGH", "Semgrep", [10])])

    def test_snippet_marks_the_line_and_stays_inside_the_project(self):
        code = self.tmp / "code"
        code.mkdir()
        (code / "a.php").write_text("".join(f"line{n}\n" for n in range(1, 31)))
        (self.tmp / "secret.php").write_text("outside")
        snippet = wr.read_snippet(code, "a.php", [10], {})
        self.assertEqual([n for n, _, _ in snippet], list(range(5, 16)))
        self.assertEqual([n for n, _, flagged in snippet if flagged], [10])
        self.assertIsNone(wr.read_snippet(code, "../secret.php", [1], {}))

    def test_html_escapes_code_and_model_text(self):
        bad = "<script>alert(1)</script>"
        name = 'x"><img src=x onerror=1>.php'
        (self.tmp / name).write_text(f"<?php echo '{bad}';\n")
        item = finding(1, 1, ["CWE-79"], f"XSS {bad}", path=name, evidence=bad, fix=bad, note=bad)
        item["messages"] = [f"llm-discovery: XSS {bad}: {bad}"]
        scanner = finding(2, 90, ["CWE-89"], path=name, source=bad, sink=bad)
        scanner["messages"] = [f"Semgrep: {bad}"]
        write_scan(self.tmp, [item, scanner], path=name)
        page = wr.render_page(wr.build_report(self.tmp, self.tmp),
                              {"id": "a" * 12, "name": bad}, [bad])
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertEqual(page.count("<script"), 1)  # only our own report.js
        self.assertGreater(page.count("&lt;script&gt;alert(1)&lt;/script&gt;"), 8)
        self.assertIn('<span class="label">Model\'s explanation</span>', page)
        self.assertIn('<span class="label">Suggested fix</span>', page)
        self.assertIn('<b>Evidence line</b>', page)
        self.assertEqual(page.count("not verified"), 1)  # one line at the top, not in every box

    def test_no_fix_shows_nothing(self):
        page = wr.render_page(self.entries(finding(1, 1, ["CWE-89"])), {"id": "a" * 12, "name": "n"})
        self.assertNotIn("Suggested fix", page)


# Just enough of a browser page for report.js: it runs the real script over the
# sections and cards of a rendered page, applies filters and reads the headers back.
FAKE_DOM = r"""
const fs = require("fs");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const calls = [];
const el = (name) => ({ value: "", textContent: "", hidden: false, open: false, attrs: {},
                    setAttribute(k, v) { this.attrs[k] = v; },
                    scrollIntoView() { calls.push("scroll " + name); }, focus() { calls.push("focus " + name); },
                    handlers: {}, addEventListener(type, f) { this.handlers[type] = f; } });
const ids = {};
for (const id of ["verdict", "search", "shown", "showing", "showing-text", "show-all", "filters"]) ids[id] = el(id);
const chips = input.chips.map((c) => ({ ...el("chip " + c.category), dataset: c }));
// the address bar with its history
const urls = ["/jobs/x/report" + (input.hash || "")];
const events = {};
global.location = { pathname: "/jobs/x/report", search: "",
                    get hash() { const u = urls[urls.length - 1]; return u.includes("#") ? u.slice(u.indexOf("#")) : ""; } };
global.history = { pushState: (state, title, url) => urls.push(url) };
global.window = { addEventListener: (type, f) => { events[type] = f; } };
const sections = input.sections.map((s) => {
  const cards = s.cards.map((c) => ({ ...el(), dataset: { verdict: c.verdict, file: c.file }, low: c.low }));
  const low = cards.filter((c) => c.low);
  const lower = low.length ? { ...el("lower"), querySelectorAll: () => low.filter((c) => !c.hidden) } : null;
  const count = { ...el(), textContent: s.count };
  const more = low.length ? { ...el(), textContent: s.more, closest: () => section } : null;
  const section = { ...el(), id: s.id, name: s.name, cards, lower, count, more,
    querySelectorAll: () => cards,
    querySelector: (q) => ({ ".lower": lower, ".count": count, ".more": more })[q] };
  return section;
});
global.document = {
  getElementById: (id) => ids[id],
  querySelectorAll: (q) => q === "button.tag" ? chips : q === ".category" ? sections : sections.map((s) => s.more).filter(Boolean),
};
eval(fs.readFileSync(input.script, "utf8"));
const state = () => sections.map((s) => ({ name: s.name, header: Number(s.count.textContent),
    more: s.more && !s.more.hidden ? s.more.textContent : "",
    main: s.cards.filter((c) => !c.low && !c.hidden).length,
    low: s.cards.filter((c) => c.low && !c.hidden).length, hidden: s.hidden, open: Boolean(s.lower && s.lower.open) }));
const filter = (verdict, search) => {
  ids.verdict.value = verdict; ids.search.value = search; ids.verdict.handlers.change();
};
if (input.filters) {
  process.stdout.write(JSON.stringify(input.filters.map((f) => { filter(...f); return state(); })));
} else {
  const act = {
    load() {}, filter, chip: (category) => chips.find((c) => c.dataset.category === category).handlers.click(),
    back() { urls.pop(); events.hashchange(); }, all: () => ids["show-all"].handlers.click(),
    more: (name) => sections.find((s) => s.name === name).more.handlers.click({ preventDefault() { calls.push("prevented"); } }),
  };
  process.stdout.write(JSON.stringify(input.steps.map(([name, ...args]) => {
    calls.length = 0;
    act[name](...args);
    return { sections: state().filter((s) => !s.hidden), hash: location.hash, calls: [...calls],
             pressed: chips.filter((c) => c.attrs["aria-pressed"] === "true").map((c) => c.dataset.category),
             line: ids.showing.hidden ? "" : ids["showing-text"].textContent, shown: ids.shown.textContent };
  })));
}
"""


class HeaderCountTests(TempCase):
    """A category header must say how many cards its section shows, in every category."""

    def chips(self):
        return [{"category": c, "name": n} for c, n in
                re.findall(r'<button type="button" class="tag" data-category="([^"]*)"(?: data-name="([^"]*)")?', self.page)]

    def run_steps(self, steps, hash=""):
        """Runs report.js on the page -> what it shows after each step."""
        sections = self.sections()
        run = subprocess.run(
            ["node", "-e", FAKE_DOM], capture_output=True, text=True, timeout=30,
            input=json.dumps({"script": str(ROOT / "webui_static" / "report.js"), "sections": sections,
                              "chips": self.chips(), "steps": steps, "hash": hash}))
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def sections(self):
        # one or two findings shown and one or two lower ones in several categories
        findings = []
        for i, (cwe, verdict) in enumerate([
                ("CWE-22", "REAL"), ("CWE-22", "UNCERTAIN"), ("CWE-22", "UNCERTAIN"),
                ("CWE-89", "REAL"), ("CWE-89", "REAL"), ("CWE-79", "UNCERTAIN"),
                ("CWE-918", "REAL"), ("CWE-12345", "UNCERTAIN")]):
            findings.append(finding(i + 1, 10 * (i + 1), [cwe], verdict=verdict))
        write_scan(self.tmp, findings)
        page = wr.render_page(wr.build_report(self.tmp, self.tmp), {"id": "a" * 12, "name": "n"})
        self.page = page
        out = []
        for block in page.split('<section class="card category"')[1:]:
            section_id = re.match(r' id="([^"]+)"', block).group(1)
            block = block.split("</section>")[0]
            name, count = re.search(r'<h2>(.*?) <span class="count">(\d+)</span>', block).groups()
            more = re.search(r'<a class="more"[^>]*>(.*?)</a>', block)
            main, _, lower = block.partition('<details class="lower"')
            cards = [{"verdict": v, "file": f, "low": low}
                     for part, low in ((main, False), (lower, True))
                     for v, f in re.findall(r'data-verdict="(\w+)" data-file="([^"]*)"', part)]
            out.append({"id": section_id, "name": name, "count": count, "more": more.group(1) if more else "",
                        "cards": cards})
        return out

    def test_header_counts_match_the_cards(self):
        sections = self.sections()
        self.assertEqual(len(sections), 16)
        for s in sections:
            with self.subTest(category=s["name"]):
                low = sum(c["low"] for c in s["cards"])
                self.assertEqual(int(s["count"]), len(s["cards"]) - low)
                self.assertEqual(s["more"], f"(+{low} lower priority)" if low else "")
        traversal = next(s for s in sections if s["name"] == "Path traversal")
        self.assertEqual((traversal["count"], traversal["more"]), ("1", "(+2 lower priority)"))

    @unittest.skipUnless(shutil.which("node"), "needs node to run report.js")
    def test_header_counts_follow_the_filters(self):
        filters = [["", ""], ["SCANNER_REAL", ""], ["SCANNER_UNCERTAIN", ""], ["", "nothing"], ["", ""]]
        run = subprocess.run(
            ["node", "-e", FAKE_DOM], capture_output=True, text=True, timeout=30,
            input=json.dumps({"script": str(ROOT / "webui_static" / "report.js"),
                              "sections": self.sections(), "chips": self.chips(), "filters": filters}))
        self.assertEqual(run.returncode, 0, run.stderr)
        results = json.loads(run.stdout)
        for wanted, sections in zip(filters, results):
            for s in sections:
                with self.subTest(filter=wanted, category=s["name"]):
                    self.assertEqual(s["header"], s["main"])
                    self.assertEqual(s["more"], f"(+{s['low']} lower priority)" if s["low"] else "")
        traversal = [next(s for s in r if s["name"] == "Path traversal") for r in results]
        self.assertEqual([(s["header"], s["low"]) for s in traversal],
                         [(1, 2), (1, 0), (0, 2), (0, 0), (1, 2)])


    def test_chips_with_findings_are_buttons(self):
        self.sections()
        self.assertEqual([c["category"] for c in self.chips()],
                         ["", "sql-injection", "xss", "path-traversal", "ssrf", "others"])
        self.assertIn('data-category="" aria-pressed="true">All</button>', self.page)
        self.assertIn('<span class="tag empty">CSRF <b>0</b></span>', self.page)

    def test_category_names_that_look_alike_get_their_own_address(self):
        self.assertEqual(wr._slugs(["A B", "a+b", "A/B", "\u0416"]),
                         {"A B": "a-b", "a+b": "a-b-2", "A/B": "a-b-3", "\u0416": "category"})

    @unittest.skipUnless(shutil.which("node"), "needs node to run report.js")
    def test_category_filter(self):
        got = self.run_steps([
            ["load"], ["chip", "path-traversal"], ["chip", "sql-injection"], ["back"],
            ["chip", "path-traversal"], ["chip", "xss"], ["chip", ""], ["back"], ["all"]])
        names = [[s["name"] for s in g["sections"]] for g in got]
        path, sql, xss = ["Path traversal"], ["SQL injection"], ["XSS"]
        self.assertEqual(len(names[0]), 16)
        self.assertEqual(names[1:], [path, sql, path, names[0], xss, names[0], xss, names[0]])
        self.assertEqual([g["hash"] for g in got], [
            "", "#category=path-traversal", "#category=sql-injection", "#category=path-traversal", "",
            "#category=xss", "", "#category=xss", ""])
        for g in got:
            self.assertEqual(g["pressed"], [g["hash"].removeprefix("#category=")])
            self.assertFalse(any(s["open"] for s in g["sections"]))  # lower priority stays folded
        self.assertEqual((got[1]["sections"][0]["header"], got[1]["sections"][0]["more"]),
                         (1, "(+2 lower priority)"))
        self.assertEqual([g["line"] for g in got[:3]], [
            "", "Showing: Path traversal (1 + 2 lower priority).", "Showing: SQL injection (2)."])
        self.assertEqual([g["calls"] for g in got[:5]], [[], ["scroll filters"], ["scroll filters"], [], []])
        self.assertEqual(got[8]["calls"], ["focus chip "])

    @unittest.skipUnless(shutil.which("node"), "needs node to run report.js")
    def test_category_works_with_the_other_filters_and_a_shared_link(self):
        got = self.run_steps([
            ["load"], ["filter", "SCANNER_UNCERTAIN", ""], ["filter", "", "nothing"],
            ["filter", "SCANNER_REAL", "a.p"], ["chip", "path-traversal"], ["all"], ["more", "Path traversal"]],
            hash="#category=path-traversal")
        self.assertEqual([[(s["name"], s["header"], s["low"]) for s in g["sections"]] for g in got[:5]], [
            [("Path traversal", 1, 2)], [("Path traversal", 0, 2)], [], [("Path traversal", 1, 0)],
            [("SQL injection", 2, 0), ("Path traversal", 1, 0), ("SSRF", 1, 0)]])
        self.assertEqual([g["line"] for g in got[:6]], [
            "Showing: Path traversal (1 + 2 lower priority).",
            "Showing: Path traversal, SCANNER_UNCERTAIN (0 + 2 lower priority).",
            'Showing: Path traversal, file name "nothing" (0).',
            'Showing: Path traversal, SCANNER_REAL, file name "a.p" (1).',
            'Showing: all categories, SCANNER_REAL, file name "a.p" (4).', ""])
        self.assertEqual((got[1]["shown"], len(got[5]["sections"])), ("2 finding(s) match", 16))
        self.assertEqual((got[6]["calls"], got[6]["hash"]), (["prevented", "scroll lower"], ""))
        for bad in ("#category=nope", "#category=csrf", "#category=", "#cat-xss", "#category=%"):
            with self.subTest(hash=bad):
                self.assertEqual(len(self.run_steps([["load"]], hash=bad)[0]["sections"]), 16)


class HttpTests(TempCase):
    def setUp(self):
        super().setUp()
        self.httpd = webui.make_server(0, self.tmp / "jobs")
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.port = self.httpd.server_address[1]

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path, body, headers or {})
        res = conn.getresponse()
        return res.status, res.read()

    def test_binds_loopback_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")

    def test_other_sites_are_refused(self):
        self.assertEqual(self.request("GET", "/api/jobs", headers={"Host": "evil.example"})[0], 403)
        status, _ = self.request("POST", "/api/upload?name=a.zip", b"x",
                                 {"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        self.assertEqual(self.httpd.store.list(), [])

    def test_upload_and_delete(self):
        path = self.tmp / "p.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("index.php", "<?php")
        status, body = self.request("POST", "/api/upload?name=p.zip", path.read_bytes())
        self.assertEqual(status, 200, body)
        job = json.loads(body)["job"]["id"]
        self.assertTrue((self.httpd.store.code_dir(job) / "index.php").is_file())
        self.assertEqual(self.request("POST", f"/api/jobs/{job}/delete")[0], 200)
        self.assertFalse(self.httpd.store.job_dir(job).exists())

    def test_scan_again_answers_with_the_new_job(self):
        store = self.httpd.store
        old = store.create("p.zip")
        store.set_state(old, "done")
        harmless = [sys.executable, "-c", "pass"]
        with mock.patch.object(webui, "build_scan_cmd", lambda *a: harmless):
            status, body = self.request("POST", f"/api/jobs/{old}/start")
        self.httpd.runner.thread.join(20)
        self.assertEqual(status, 200, body)
        new = json.loads(body)["job"]["id"]
        self.assertEqual({j["id"] for j in store.list()}, {old, new})
        self.assertNotEqual(old, new)
        with mock.patch.object(webui.shutil, "copytree", side_effect=OSError("disk full")):
            status, body = self.request("POST", f"/api/jobs/{old}/start")
        self.assertEqual(status, 500)
        self.assertIn(b"disk full", body)

    def test_bad_upload_leaves_no_job(self):
        self.assertEqual(self.request("POST", "/api/upload?name=a.zip", b"not a zip")[0], 400)
        self.assertEqual(self.httpd.store.list(), [])

    def test_report_page_only_for_finished_scans(self):
        job = self.httpd.store.create("p.zip")
        write_scan(self.httpd.store.out_dir(job), [finding(1, 1, ["CWE-89"])])
        self.assertEqual(self.request("GET", f"/jobs/{job}/report")[0], 404)
        self.httpd.store.set_state(job, "done")
        status, body = self.request("GET", f"/jobs/{job}/report")
        self.assertEqual(status, 200)
        self.assertIn(b"SQL injection", body)

    def test_static_cannot_escape(self):
        self.assertEqual(self.request("GET", "/static/../webui.py")[0], 404)
        self.assertEqual(self.request("GET", "/static/app.js")[0], 200)
        self.assertEqual(self.request("GET", "/static/logo.png")[1][:4], b"\x89PNG")


class ViewerPathTests(TempCase):
    def setUp(self):
        super().setUp()
        self.code = self.tmp / "code"
        (self.code / "sub").mkdir(parents=True)
        (self.code / "sub" / "a.php").write_text("<?php")
        (self.tmp / "secret.txt").write_text("outside")
        (self.code / "link.txt").symlink_to(self.tmp / "secret.txt")
        (self.code / "linkdir").symlink_to(self.tmp)
        (self.code / "inside.php").symlink_to(self.code / "sub" / "a.php")

    def test_file_inside_is_allowed(self):
        self.assertEqual(viewer.resolve_file(self.code, "sub/a.php"), (self.code / "sub" / "a.php").resolve())

    def test_escapes_are_refused(self):
        for rel in ("../secret.txt", "sub/../../secret.txt", "sub/../sub/a.php", str(self.tmp / "secret.txt"),
                    "/etc/passwd", "\\etc\\passwd", "C:/x", "", ".", "sub", "missing.php", "a\0b",
                    "x" * 5000):
            with self.subTest(rel=rel[:40]), self.assertRaises(viewer.ViewError):
                viewer.resolve_file(self.code, rel)

    def test_symlinks_are_refused(self):
        for rel in ("link.txt", "linkdir/secret.txt", "inside.php"):
            with self.subTest(rel=rel), self.assertRaisesRegex(viewer.ViewError, "No such file"):
                viewer.resolve_file(self.code, rel)

    def test_size_line_and_binary_limits(self):
        path = self.tmp / "f"
        path.write_bytes(b"x" * 101)
        with self.assertRaisesRegex(viewer.ViewError, "larger than"):
            viewer.read_lines(path, max_bytes=100)
        self.assertEqual(len(viewer.read_lines(path, max_bytes=101)), 1)
        path.write_bytes(b"\n" * 11)
        with self.assertRaisesRegex(viewer.ViewError, "more than 10 lines"):
            viewer.read_lines(path, max_lines=10)
        path.write_bytes(b"GIF89a\0\0")
        with self.assertRaisesRegex(viewer.ViewError, "binary"):
            viewer.read_lines(path)


class ViewerHttpTests(TempCase):
    BAD = "<script>alert(1)</script>"

    def setUp(self):
        super().setUp()
        self.httpd = webui.make_server(0, self.tmp / "jobs")
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        store = self.httpd.store
        self.job = store.create("p.zip")
        self.code = store.code_dir(self.job)
        (self.code / "a.php").write_text(f"<?php\necho '{self.BAD}';\n</span></pre>\n")
        item = finding(1, 2, ["CWE-79"], f"XSS {self.BAD}")
        write_scan(store.out_dir(self.job), [item])
        store.set_state(self.job, "done")

    def get(self, kind, path, job=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.request("GET", f"/jobs/{job or self.job}/{kind}?path={path}")
        res = conn.getresponse()
        return res.status, dict(res.getheaders()), res.read().decode("utf-8", "replace")

    def test_view_escapes_the_file_and_marks_the_line(self):
        status, headers, page = self.get("file", "a.php")
        self.assertEqual(status, 200)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn("<script", page)  # the viewer has no script of its own either
        self.assertIn("echo &#x27;&lt;script&gt;alert(1)&lt;/script&gt;&#x27;;", page)
        self.assertIn("&lt;/span&gt;&lt;/pre&gt;", page)
        self.assertIn('<span id="L2" class="row flagged">', page)
        self.assertIn('<a href="#L2"><b>line 2</b> XSS &lt;script&gt;', page)
        self.assertIn("Back to results", page)
        self.assertIn("Download file", page)

    def test_download_is_plain_text_attachment(self):
        status, headers, body = self.get("raw", "a.php")
        self.assertEqual((status, body), (200, (self.code / "a.php").read_text()))
        self.assertEqual(headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertTrue(headers["Content-Disposition"].startswith("attachment;"))

    def test_hostile_file_name_cannot_add_headers(self):
        name = 'a"\r\nSet-Cookie: x=1.php'
        (self.code / name).write_text("x")
        status, headers, _ = self.get("raw", quote(name, safe=""))
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn('"\r', headers["Content-Disposition"])

    def test_paths_leaving_the_folder_are_refused_over_http(self):
        (self.tmp / "secret.txt").write_text("TOPSECRET")
        (self.code / "link.txt").symlink_to(self.tmp / "secret.txt")
        for path in ("../meta.json", "%2e%2e%2fmeta.json", "..%2f..%2f..%2fsecret.txt",
                     quote(str(self.tmp / "secret.txt"), safe=""), "link.txt"):
            for kind in ("file", "raw"):
                with self.subTest(kind=kind, path=path):
                    status, _, body = self.get(kind, path)
                    self.assertEqual(status, 404)
                    self.assertNotIn("TOPSECRET", body)
                    self.assertNotIn('"state"', body)

    def test_large_and_binary_files_show_a_message(self):
        (self.code / "big.php").write_text("SECRETWORD\n" * 120000)
        (self.code / "img.png").write_bytes(b"\x89PNG\0\0SECRETWORD")
        for name, text in (("big.php", "larger than 1024 KB"), ("img.png", "binary file")):
            status, _, page = self.get("file", name)
            self.assertEqual(status, 200)
            self.assertIn(text, page)
            self.assertNotIn("SECRETWORD", page)

    def test_deleted_job_and_deleted_code(self):
        shutil.rmtree(self.code)
        for kind in ("file", "raw"):
            status, _, page = self.get(kind, "a.php")
            self.assertEqual(status, 404)
            self.assertIn("The uploaded code was deleted", page)
        self.httpd.runner.delete(self.job)
        self.assertIn("The uploaded code was deleted", self.get("file", "a.php")[2])
        self.assertEqual(self.get("file", "a.php", job="..")[0], 404)

    def test_results_page_links_each_file_name(self):
        report = wr.build_report(self.httpd.store.out_dir(self.job), self.code)
        page = wr.render_page(report, self.httpd.store.meta(self.job))
        self.assertIn(f'href="/jobs/{self.job}/file?path=a.php#L2"><code>a.php</code></a>', page)


# Loads the real app.js with stand-in page elements and fills the Final Verdict table.
TABLE_DOM = r"""
const fs = require("fs"), vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const el = () => ({ children: [], textContent: "", dataset: {}, addEventListener() {},
  appendChild(c) { this.children.push(c); return c; }, append(...c) { this.children.push(...c); },
  replaceChildren(...c) { this.children = c; } });
const rows = [];
const body = { ...el(), replaceChildren() { rows.length = 0; }, insertRow() {
  const cells = []; rows.push(cells);
  return { insertCell() { const c = el(); cells.push(c); return c; } };
} };
const elements = { verdicts: { tBodies: [body] } };
const context = {
  document: { getElementById: (id) => elements[id] || (elements[id] = el()), createElement: () => el() },
  window: { addEventListener() {} }, location: { hash: "" },
  fetch: () => new Promise(() => {}), setTimeout() {}, clearTimeout() {}, encodeURIComponent,
};
vm.runInNewContext(fs.readFileSync(input.script, "utf8"), context);
context.fillVerdictTable(input.job, input.rows);
const link = (c) => c.children.length ? { text: c.children[0].textContent, href: c.children[0].href } : null;
process.stdout.write(JSON.stringify(rows.map((c) => ({ file: link(c[0]), line: link(c[3]) }))));
"""


@unittest.skipUnless(shutil.which("node"), "needs node to run app.js")
class VerdictTableLinkTests(TempCase):
    def test_links_open_the_viewer_at_the_row_line(self):
        httpd = webui.make_server(0, self.tmp / "jobs")
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        job = httpd.store.create("p.zip")
        httpd.store.set_state(job, "done")
        names = {"sub dir/a&b#1?.php": 12, "login.php": 3}
        for name in names:
            path = httpd.store.code_dir(job) / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("x\n" * 20)
        rows = [{"file": n, "verdict": "HIGH", "source": "LLM", "line": line, "evidence": "x"}
                for n, line in names.items()]
        rows.append({"file": "login.php", "verdict": "REVIEW", "source": "LLM", "line": None, "evidence": ""})
        run = subprocess.run(["node", "-e", TABLE_DOM], capture_output=True, text=True, timeout=30,
                             input=json.dumps({"script": str(ROOT / "webui_static" / "app.js"),
                                               "job": job, "rows": rows}))
        self.assertEqual(run.returncode, 0, run.stderr)
        table = json.loads(run.stdout)
        for row, (name, line) in zip(table, names.items()):
            with self.subTest(file=name):
                url = f"/jobs/{job}/file?path={quote(name, safe='')}&from=table#L{line}"
                self.assertEqual(row["file"], {"text": name, "href": url})
                self.assertEqual(row["line"], {"text": str(line), "href": url})
                conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
                self.addCleanup(conn.close)
                conn.request("GET", url.split("#")[0])
                res = conn.getresponse()
                page = res.read().decode()
                self.assertEqual(res.status, 200)
                self.assertIn(f'<span id="L{line}"', page)  # the line the link jumps to
                self.assertIn(f'href="/#job/{job}">&larr; Back to results', page)
        # a row without a line: the file opens at the top and the line cell has no link
        self.assertNotIn("#L", table[2]["file"]["href"])
        self.assertIsNone(table[2]["line"])


# Runs app.js with stand-in elements and works the delete buttons and their box.
DELETE_DOM = r"""
const fs = require("fs"), vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const posts = [];
let focused = null;
const el = (id) => ({ id, children: [], textContent: "", dataset: {}, attrs: {}, handlers: {}, hidden: false,
  classList: { toggle() {} }, addEventListener(type, f) { this.handlers[type] = f; },
  setAttribute(k, v) { this.attrs[k] = v; }, focus() { focused = this.id; },
  appendChild(c) { this.children.push(c); return c; }, append(...c) { this.children.push(...c); },
  replaceChildren(...c) { this.children = c; } });
const ids = { confirm: Object.assign(el("confirm"), { open: false, showModal() { this.open = true; },
  close() { this.open = false; this.handlers.close(); },
  getBoundingClientRect: () => ({ left: 100, right: 500, top: 100, bottom: 300 }) }) };
const context = {
  document: { getElementById: (id) => ids[id] || (ids[id] = el(id)), createElement: (tag) => el(tag), body: el("body") },
  window: { addEventListener() {} }, location: { hash: `#job/${input.jobs[0].id}` },
  setTimeout() {}, clearTimeout() {}, encodeURIComponent,
  fetch: (url, options) => {
    if (options && options.method === "POST") posts.push(url);
    const data = url === "/api/jobs" ? { jobs: input.jobs, running: input.jobs[1].id }
                                     : { job: input.jobs[0], log_tail: "" };
    return Promise.resolve({ ok: true, json: () => Promise.resolve(data) });
  },
};
vm.runInNewContext(fs.readFileSync(input.script, "utf8"), context);
const settle = () => new Promise((done) => setTimeout(done, 20));
(async () => {
  await settle();
  const box = ids.confirm, out = {};
  const x = (i) => ids.jobs.children[i].children[1];
  const click = (downX, upX) => {
    box.handlers.mousedown({ target: box, clientX: downX, clientY: 200 });
    box.handlers.click({ target: box, clientX: upX, clientY: 200 });
  };
  out.label = [x(0).attrs["aria-label"], x(0).dataset.tip, x(0).type];
  x(1).handlers.click();
  out.running = { open: box.open, error: ids.error.textContent };
  x(0).handlers.click();
  out.asked = { open: box.open, focused, name: ids["confirm-name"].textContent, error: ids.error.textContent };
  ids["confirm-cancel"].handlers.click();
  out.cancel = box.open;
  ids.delete.handlers.click();
  out.button = box.open;
  click(200, 200); click(200, 20);  // inside; pressed inside and let go outside
  out.inside = box.open;
  click(20, 20);
  out.dim = box.open;
  x(0).handlers.click();
  box.close();                      // what the browser does on Esc
  await ids["confirm-delete"].handlers.click();  // nothing is asked any more
  await settle();
  out.before = [...posts];
  x(0).handlers.click();
  await ids["confirm-delete"].handlers.click();
  await settle();
  Object.assign(out, { posts, open: box.open, hash: context.location.hash, after: focused });
  process.stdout.write(JSON.stringify(out));
})();
"""


class DeleteBoxTests(unittest.TestCase):
    STATIC = ROOT / "webui_static"

    @unittest.skipUnless(shutil.which("node"), "needs node to run app.js")
    def test_only_the_delete_button_deletes(self):
        done, running = "a" * 12, "b" * 12
        jobs = [{"id": done, "name": "<b>shop</b>.zip", "created": 1, "state": "stopped"},
                {"id": running, "name": "q.zip", "created": 1, "state": "running"}]
        run = subprocess.run(["node", "-e", DELETE_DOM], capture_output=True, text=True, timeout=30,
                             input=json.dumps({"script": str(self.STATIC / "app.js"), "jobs": jobs}))
        self.assertEqual(run.returncode, 0, run.stderr)
        got = json.loads(run.stdout)
        self.assertEqual(got["label"], ["Delete this scan", "Delete this scan", "button"])
        self.assertFalse(got["running"]["open"])
        self.assertIn("Stop it first", got["running"]["error"])
        self.assertEqual((got["asked"]["open"], got["asked"]["focused"], got["asked"]["error"]),
                         (True, "confirm-cancel", ""))
        self.assertTrue(got["asked"]["name"].startswith("<b>shop</b>.zip ("))
        self.assertEqual([got[k] for k in ("cancel", "button", "inside", "dim")], [False, True, True, False])
        self.assertEqual(got["before"], [])
        self.assertEqual(got["posts"], [f"/api/jobs/{done}/delete"])
        self.assertEqual((got["open"], got["hash"], got["after"]), (False, "", "new-scan"))

    def test_box_says_what_is_deleted(self):
        html = (self.STATIC / "index.html").read_text()
        box = html[html.index('<dialog id="confirm"'):]
        box = box[:box.index("</dialog>")]
        for part in ("uploaded code and all results", "cannot be undone", ">Cancel</button>", ">Delete</button>",
                     'aria-labelledby="confirm-title"', 'id="confirm-cancel" autofocus'):
            self.assertIn(part, box)
        self.assertNotRegex((self.STATIC / "app.js").read_text(), r"\bconfirm\(")  # no browser popup


# Runs help.js with stand-in elements: what it renders and how it reacts.
HELP_DOM = r"""
const fs = require("fs"), vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const events = {}, log = [];
const el = (tag) => ({ tag, children: [], textContent: "", hidden: false, style: {}, dataset: {}, attrs: {},
  offsetWidth: 100, offsetHeight: 40, handlers: {},
  addEventListener(type, f) { this.handlers[type] = f; },
  appendChild(c) { this.children.push(c); return c; }, replaceChildren(...c) { this.children = c; },
  setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; } });
const ids = {};
const classes = new Set();
const dialog = () => Object.assign(el("dialog"), { open: false,
  classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c) },
  showModal() { this.open = true; log.push("open"); }, close() { this.open = false; log.push("close"); },
  getBoundingClientRect: () => ({ left: 560 }) });
const timers = [];
let reducedMotion = false;
const context = {
  document: { getElementById: (id) => ids[id] || (ids[id] = id === "help" ? dialog() : el(id)),
              createElement: el, addEventListener: (type, f) => { events[type] = f; } },
  window: { innerWidth: 1000, innerHeight: 700, addEventListener() {},
            matchMedia: () => ({ matches: reducedMotion }) },
  setTimeout: (f, ms) => timers.push({ f, ms }), clearTimeout() {},
  fetch: (url) => { log.push("fetch " + url); return Promise.resolve({ json: () => Promise.resolve(input.data) }); },
};
context.document.getElementById("tip").hidden = true;
vm.runInNewContext(fs.readFileSync(input.script, "utf8"), context);
setImmediate(() => {
  const bold = [], plain = [];
  const walk = (n) => { (n.tag === "strong" ? bold : plain).push(n.textContent); n.children.forEach(walk); };
  ids["help-body"].children.forEach(walk);
  const panel = ids.help, opener = ids["help-open"];
  opener.focus = () => log.push("focus icon");
  const esc = { key: "Escape", prevented: false, preventDefault() { this.prevented = true; } };
  const click = (downX, upX, target) => {
    panel.handlers.mousedown({ target, clientX: downX }); panel.handlers.click({ target, clientX: upX });
  };
  // one way of closing: what happened at once, and what after the slide-out timer
  const closeBy = (act) => {
    opener.handlers.click();
    const start = log.length, from = timers.length;
    act();
    const atOnce = { log: log.slice(start), closing: classes.has("closing"), open: panel.open };
    const waits = timers.slice(from);
    waits.forEach((t) => t.f());
    return { atOnce, delays: waits.map((t) => t.ms), log: log.slice(start),
             closing: classes.has("closing"), open: panel.open };
  };
  const ways = {
    button: closeBy(() => ids["help-close"].handlers.click()),
    escape: closeBy(() => panel.handlers.keydown(esc)),
    twice: closeBy(() => { panel.handlers.keydown(esc); ids["help-close"].handlers.click(); }),
    dim: closeBy(() => click(100, 100, panel)),
  };
  opener.handlers.click();
  click(700, 700, panel);       // the panel's own padding
  click(700, 100, panel);       // text selected inside, mouse released outside
  click(100, 100, el("li"));    // something in the panel
  const stayedOpen = panel.open && !classes.has("closing") && timers.length === 4;
  reducedMotion = true;
  ways.reduced = closeBy(() => ids["help-close"].handlers.click());
  const target = el("li");
  Object.assign(target, { closest: () => target, matches: () => true, getBoundingClientRect: () => ({ left: 0, top: 0, bottom: 20 }) });
  target.dataset.verdictTip = "REVIEW";
  events.focusin({ target });
  const focused = { text: ids.tip.textContent, shown: !ids.tip.hidden, described: target.attrs["aria-describedby"] };
  events.keydown({ key: "Escape" });
  process.stdout.write(JSON.stringify({ bold, plain: plain.join(""), log, focused, ways, stayedOpen, escPrevented: esc.prevented,
    afterEscape: ids.tip.hidden, title: ids["help-title"].textContent }));
});
"""


class HelpPanelTests(unittest.TestCase):
    STATIC = ROOT / "webui_static"

    def setUp(self):
        self.html = (self.STATIC / "index.html").read_text()
        self.data = json.loads((self.STATIC / "help.json").read_text())

    def test_every_verdict_and_source_is_explained(self):
        items = [item for section in self.data["sections"] for item in section["items"]]
        text = "\n".join(items)
        for verdict in combine.VERDICTS + ("KNOWN_FALSE",):
            with self.subTest(verdict=verdict):
                self.assertTrue(any(item.startswith(f"**{verdict}**: ") for item in items))
        for name in ("Scanner + LLM", "Scanner only", "LLM only", "Evidence line"):
            self.assertIn(f"**{name}**: ", text)
        self.assertIn("are not verified", text)
        self.assertIn("Nothing is deleted", text)

    @unittest.skipUnless(shutil.which("node"), "needs node to run help.js")
    def test_names_are_bold_and_panel_and_tooltip_work(self):
        run = subprocess.run(["node", "-e", HELP_DOM], capture_output=True, text=True, timeout=30,
                             input=json.dumps({"script": str(self.STATIC / "help.js"), "data": self.data}))
        self.assertEqual(run.returncode, 0, run.stderr)
        got = json.loads(run.stdout)
        for name in (*combine.VERDICTS, "KNOWN_FALSE", "Scanner + LLM", "Scanner only", "LLM only"):
            with self.subTest(name=name):
                self.assertIn(name, got["bold"])
        self.assertNotIn("**", got["plain"])
        self.assertEqual(got["title"], "What do the results mean?")
        self.assertEqual(got["log"][0], "fetch /static/help.json")
        for way in ("button", "escape", "twice", "dim"):
            with self.subTest(closed_by=way):
                w = got["ways"][way]
                # first the slide-out runs while the panel is still open, then it closes
                self.assertEqual(w["atOnce"], {"log": [], "closing": True, "open": True})
                self.assertEqual(w["delays"], [270])
                self.assertEqual((w["log"], w["closing"], w["open"]), (["close", "focus icon"], False, False))
        self.assertTrue(got["stayedOpen"])
        self.assertTrue(got["escPrevented"])  # or the browser would close it without the slide
        reduced = got["ways"]["reduced"]
        self.assertEqual(reduced["atOnce"], {"log": ["close", "focus icon"], "closing": False, "open": False})
        self.assertEqual(reduced["delays"], [])
        self.assertEqual(got["focused"], {"text": "Only the AI model found it, and the evidence line exists "
                                          "in the file. Check it by hand.", "shown": True, "described": "tip"})
        self.assertTrue(got["afterEscape"])

    def test_icon_sits_in_the_scans_panel_and_is_sharp(self):
        head = self.html[self.html.index('<div class="side-head">'):self.html.index('<ul id="jobs">')]
        for part in ('class="logo"', "<h2>Scans</h2>", 'id="help-open"'):
            self.assertIn(part, head)
        self.assertNotIn("help-open", self.html[:self.html.index("</header>")])
        css = (self.STATIC / "style.css").read_text()
        self.assertRegex(css, r"\.icon-button \{[^}]*width: 80px")
        shown = int(re.search(r'src="/static/help.png" width="(\d+)"', head).group(1))
        pixels = int.from_bytes((self.STATIC / "help.png").read_bytes()[16:20], "big")
        self.assertGreaterEqual(pixels, 3 * shown)  # enough for high density screens

    def test_animation_length_and_reduced_motion(self):
        css = (self.STATIC / "style.css").read_text()
        times = {int(t) for t in re.findall(r"animation: (?:help|dim)-(?:in|out) (\d+)ms", css)}
        self.assertEqual(times, {270})
        self.assertIn("SLIDE_MS = 270", (self.STATIC / "help.js").read_text())
        reduced = css[css.index("@media (prefers-reduced-motion: reduce)"):]
        self.assertIn("animation: none", reduced[:reduced.index("\n}")])

    def test_icon_and_panel_are_keyboard_accessible(self):
        button = re.search(r'<button [^>]*id="help-open"[^>]*>', self.html).group(0)
        for part in ('type="button"', 'aria-label="What do the results mean?"', 'aria-haspopup="dialog"',
                     'data-tip="What do the results mean?"'):
            self.assertIn(part, button)
        self.assertNotIn("tabindex", button)  # a real button is already in the tab order
        self.assertIn('<dialog id="help" aria-labelledby="help-title">', self.html)
        self.assertIn('<button type="button" id="help-close" aria-label="Close">', self.html)
        self.assertIn("showModal()", (self.STATIC / "help.js").read_text())  # Esc closes it
        self.assertIn("el.tabIndex = 0", (self.STATIC / "app.js").read_text())

    def test_nothing_is_loaded_from_another_host(self):
        # anything a page could load: src, href, url(), @import, fetch() with a host in it
        remote = re.compile(r"""(?:src|href)\s*=\s*["'`]?\s*(?:https?:)?//|url\(\s*["']?\s*(?:https?:)?//|"""
                            r"""@import|fetch\(\s*["'`](?:https?:)?//|https?://(?!www\.w3\.org/2000/svg)""")
        for path in self.STATIC.iterdir():
            if path.suffix in (".html", ".js", ".css", ".json"):
                with self.subTest(file=path.name):
                    self.assertIsNone(remote.search(path.read_text()))


if __name__ == "__main__":
    unittest.main()
