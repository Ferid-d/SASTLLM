"""Tests for the local web UI: zip extraction, the job runner (fake scan), results.

No Ollama, no scanners. Temp files only.

Run (from the repo root): python3 -I tests/test_webui.py -v
"""
import http.client
import json
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import webui  # noqa: E402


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

    def test_restart_marks_running_job_interrupted(self):
        job = self.store.create("p.zip")
        self.store.set_state(job, "running")
        webui.Runner(webui.JobStore(self.tmp / "jobs")).reconcile_startup()
        self.assertEqual(self.store.meta(job)["state"], "interrupted")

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

    def test_bad_upload_leaves_no_job(self):
        self.assertEqual(self.request("POST", "/api/upload?name=a.zip", b"not a zip")[0], 400)
        self.assertEqual(self.httpd.store.list(), [])

    def test_static_cannot_escape(self):
        self.assertEqual(self.request("GET", "/static/../webui.py")[0], 404)
        self.assertEqual(self.request("GET", "/static/app.js")[0], 200)


if __name__ == "__main__":
    unittest.main()
