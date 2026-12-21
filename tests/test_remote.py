"""Remote model mode (--llm-provider). No test here calls a real service: the scans
use a fake provider, and the Claude adapter talks to a fake server on 127.0.0.1.

    python3 -I tests/test_remote.py
"""
import contextlib
import http.client
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import llm  # noqa: E402
import providers  # noqa: E402
import sastllm  # noqa: E402
import scanners  # noqa: E402
import webui  # noqa: E402
import webui_report  # noqa: E402
from test_default_mode_requests import PROJECT, fake_answer, fake_scanner  # noqa: E402

KEY = "sk-test-never-in-any-output-0123456789"
PASSWORD = "Xq7-zkP2m9RtLw4v"  # on line 2 of config.php


class FakeProvider(providers.Provider):
    """A provider without a network. `script(model, messages, schema)` may return a
    Reply or raise; None means "answer like the fake model"."""
    name, label, host, base_url = "anthropic", "Claude", "fake.invalid", "https://fake.invalid"

    def __init__(self, model="claude-sonnet-5-5", script=None, **kw):
        super().__init__(model, **kw)
        self.script, self.sent, self.checked, self.waits = script, [], [], []
        self.sleep = self.waits.append

    def check(self, model):
        self.checked.append(model)

    def send(self, model, messages, schema):
        self.sent.append(messages)
        reply = self.script(model, messages, schema) if self.script else None
        if reply is None:
            answer = fake_answer({"model": model, "messages": messages, "format": schema})
            reply = providers.Reply(answer["message"]["content"], input_tokens=10, output_tokens=5)
        return reply


def gitleaks(status="ok"):
    """Gitleaks stand-in that writes the redacted report the masking reads."""
    def run(target, out_dir, timeout):
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "gitleaks.json").write_text(json.dumps(
            [{"File": str(target / "config.php"), "StartLine": 2, "EndLine": 2, "Match": "REDACTED"}]))
        res = fake_scanner("gitleaks")(target, out_dir, timeout)
        return {**res, "status": status}
    return run


class ScanCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.target, self.out = self.tmp / "project", self.tmp / "out"
        for name, text in PROJECT.items():
            (self.target / name).parent.mkdir(parents=True, exist_ok=True)
            (self.target / name).write_text(text)

    def scan(self, provider, *args, key=KEY, gitleaks_status="ok", allow=True):
        """One run of sastllm.main() in remote mode -> (exit code, printed text)."""
        argv = ["sastllm.py", str(self.target), "--combine", "--llm-provider", "anthropic",
                *(["--allow-remote"] if allow else []), "--out", str(self.out), *args]
        printed, self.made = io.StringIO(), []

        def make(parsed, given_key):
            self.made.append(given_key)
            return provider

        env = {providers.KEY_VAR: key} if key else {}
        code = 0
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, env), \
                mock.patch.object(sastllm, "make_provider", make), \
                mock.patch.dict(scanners.RUNNERS, {"semgrep": fake_scanner("semgrep"),
                                                   "gitleaks": gitleaks(gitleaks_status)}), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            os.environ.pop(providers.KEY_VAR, None) if not key else None
            try:
                sastllm.main()
            except SystemExit as e:
                code = e.code
            self.key_left_in_env = providers.KEY_VAR in os.environ
        return code, printed.getvalue()

    def output(self, name):
        return (self.out / name).read_text()

    def remote_facts(self):
        return json.loads(self.output("findings.json"))["meta"]["remote"]


class ConsentTests(ScanCase):
    def test_nothing_is_sent_without_allow_remote(self):
        fake = FakeProvider()
        code, text = self.scan(fake, allow=False)
        self.assertEqual(code, 2)
        self.assertIn("SENT TO AN EXTERNAL SERVICE", text)
        self.assertIn("in full", text)
        self.assertIn("--allow-remote", text)
        self.assertEqual((self.made, fake.sent, fake.checked), ([], [], []))
        self.assertFalse(self.out.exists())
        self.assertNotIn(KEY, text)

    def test_key_comes_only_from_the_environment(self):
        fake = FakeProvider()
        code, text = self.scan(fake, key="")
        self.assertEqual(code, 2)
        self.assertIn(providers.KEY_VAR, text)
        self.assertEqual(fake.sent, [])
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(
                sys, "argv", ["sastllm.py", str(self.target), "--api-key", KEY]):
            with self.assertRaises(SystemExit):
                sastllm.parse_args()  # there is no such option

    def test_options_that_need_the_local_model_are_refused(self):
        for extra in (["--yes-no-score"], ["--score-limit", "0.4"]):
            with self.subTest(extra=extra):
                code, _ = self.scan(FakeProvider(), *extra)
                self.assertEqual(code, 2)


class RemoteScanTests(ScanCase):
    def test_report_says_remote_and_no_output_holds_the_key(self):
        fake = FakeProvider()
        code, text = self.scan(fake)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.made, [KEY])
        self.assertFalse(self.key_left_in_env)  # child processes never see it
        self.assertEqual(fake.checked, ["claude-sonnet-5-5"])
        report = self.output("report.md").splitlines()
        self.assertTrue(report[2].startswith("> **REMOTE MODE:**"), report[:5])
        self.assertIn("claude-sonnet-5-5", report[2])
        self.assertIn("**not measured**", self.output("report.md"))
        self.assertNotIn("**INCOMPLETE:**", self.output("report.md"))
        facts = self.remote_facts()
        self.assertEqual((facts["provider"], facts["model"], facts["files_not_read"]),
                         ("anthropic", "claude-sonnet-5-5", []))
        self.assertNotIn("read", facts)
        self.assertGreater(facts["requests"], 0)
        for path in self.out.iterdir():
            self.assertNotIn(KEY, path.read_text(), path.name)
        self.assertNotIn(KEY, text)
        self.assertIsNone(llm.REMOTE)

    def test_every_file_gets_the_full_question_and_no_score_is_asked(self):
        fake = FakeProvider()
        self.scan(fake)
        discovery = json.loads(self.output("findings.json"))["meta"]["discovery"]
        self.assertIsNone(discovery["score_limit"])
        self.assertEqual((discovery["scores"], discovery["below_limit"]), ({}, {}))
        self.assertTrue(any("safe_marker" in m[-1]["content"] for m in fake.sent))

    def test_gitleaks_values_are_masked_and_evidence_still_matches(self):
        def script(model, messages, schema):
            if "vulnerabilities" in schema["properties"] and "__HIDDEN_" in messages[-1]["content"]:
                hidden = next(l for l in messages[-1]["content"].splitlines() if "__HIDDEN_" in l)
                return providers.Reply(json.dumps({"vulnerabilities": [{
                    "bug_class": "hardcoded secret", "cwe": "CWE-798", "source": "", "sink": "",
                    "line": 2, "evidence": hidden.split("  ", 2)[-1].strip(), "severity": "high",
                    "confidence": "high", "description": "password in code", "fix": "move it"}]}))

        fake = FakeProvider(script=script)
        code, text = self.scan(fake)
        self.assertEqual(code, 0, text)
        sent = json.dumps(fake.sent)
        self.assertNotIn(PASSWORD, sent)
        self.assertIn("__HIDDEN_1__", sent)
        found = [f for f in json.loads(self.output("findings.json"))["findings"]
                 if f.get("origin") == "discovery" and f["path"] == "config.php"]
        self.assertEqual(found[0]["review"]["verdict"], "VULNERABLE")  # found in the real file
        self.assertEqual(self.remote_facts()["masked_values"], 1)

    def test_nothing_is_sent_when_gitleaks_fails(self):
        fake = FakeProvider()
        code, text = self.scan(fake, gitleaks_status="failed")
        self.assertEqual(code, 2)
        self.assertIn("cannot be masked", text)
        self.assertEqual(fake.sent, [])

    def test_a_safe_stop_writes_an_incomplete_report(self):
        def script(model, messages, schema):
            if len(fake.sent) > 5:
                raise providers.RemoteStop("the API key was rejected (HTTP 401)")

        fake = FakeProvider(script=script)
        code, text = self.scan(fake)
        self.assertEqual(code, 3)
        self.assertEqual(len(fake.sent), 6)  # nothing more is sent after the stop
        report = self.output("report.md")
        self.assertIn("**INCOMPLETE:**", report)
        self.assertIn("The scan stopped early: the API key was rejected", report)
        unread = self.remote_facts()["files_not_read"]
        self.assertTrue(unread)
        for path in unread:
            self.assertIn(f"> - `{path}`", report)
        self.assertTrue((self.out / "final_result.json").exists())

    def test_a_refused_file_is_listed_as_not_read(self):
        def script(model, messages, schema):
            if "vulnerabilities" in schema["properties"] and "poc_marker" in messages[-1]["content"]:
                return providers.Reply(refused=True)

        fake = FakeProvider(script=script)
        code, text = self.scan(fake)
        self.assertEqual(code, 0, text)
        facts = self.remote_facts()
        self.assertEqual(facts["files_not_read"], ["exploit/poc.php"])
        self.assertEqual(facts["refusals"], 1)  # not sent a second time
        self.assertIn("**INCOMPLETE:** 1 file(s)", self.output("report.md"))
        self.assertIn("INCOMPLETE", text)

    def test_remote_and_local_answers_are_cached_apart(self):
        fake = FakeProvider()
        self.scan(fake)
        first = len(fake.sent)
        remote_keys = set(json.loads(self.output("llm_cache.json")))
        again = FakeProvider()
        self.scan(again)
        self.assertEqual(again.sent, [])  # all from the cache
        other = FakeProvider(model="claude-opus-5-5")
        self.scan(other, "--model", "claude-opus-5-5")
        self.assertEqual(len(other.sent), first)  # another model, other keys
        messages = [{"role": "user", "content": "x"}]
        remote = providers.RemoteCache(fake, self.tmp / "c.json")
        self.assertNotEqual(remote.key("m", messages), llm.Cache.key("m", messages))
        self.assertTrue(remote_keys)

    def test_fallback_answers_are_marked_and_not_cached(self):
        def script(model, messages, schema):
            answer = fake_answer({"model": model, "messages": messages, "format": schema})
            return providers.Reply(answer["message"]["content"], served_by="claude-sonnet-5")

        self.scan(FakeProvider(script=script))
        self.assertFalse((self.out / "llm_cache.json").exists())
        self.assertIn("Answered by the fallback model claude-sonnet-5.", self.output("findings.json"))
        self.assertEqual(self.remote_facts()["fallback_models"], ["claude-sonnet-5"])

    def test_replay_of_a_remote_run_stays_marked(self):
        self.scan(FakeProvider())
        replay = self.tmp / "replay"
        with mock.patch.object(sys, "argv", ["sastllm.py", str(self.target), "--from-run", str(self.out),
                                             "--out", str(replay)]), contextlib.redirect_stdout(io.StringIO()):
            sastllm.main()
        self.assertTrue((replay / "report_replay.md").read_text().startswith("> **REMOTE MODE:**"))


class LimitTests(unittest.TestCase):
    MESSAGES = [{"role": "user", "content": "code"}]

    def failing(self, error, **kw):
        def script(model, messages, schema):
            raise error
        return FakeProvider(script=script, **kw)

    def test_three_attempts_then_no_more_for_that_call(self):
        fake = self.failing(providers.Retry("HTTP 529", wait=500))
        for _ in range(2):
            with self.assertRaises(providers.CallFailed):
                fake.ask("m", self.MESSAGES, {})
        self.assertEqual(len(fake.sent), 3)
        self.assertEqual(fake.waits, [60, 60])  # never longer than a minute

    def test_waits_grow_without_a_server_hint(self):
        fake = self.failing(providers.Retry("timed out"))
        with self.assertRaises(providers.CallFailed):
            fake.ask("m", self.MESSAGES, {})
        self.assertEqual(fake.waits, [2, 8])

    def test_five_failed_calls_in_a_row_stop_the_scan(self):
        fake = self.failing(providers.CallFailed("HTTP 400"))
        for n in range(4):
            with self.assertRaises(providers.CallFailed):
                fake.ask("m", [{"role": "user", "content": str(n)}], {})
        with self.assertRaises(providers.RemoteStop):
            fake.ask("m", [{"role": "user", "content": "5"}], {})

    def test_request_limit(self):
        fake = FakeProvider(max_requests=2, script=lambda *a: providers.Reply("{}"))
        for n in range(2):
            fake.ask("m", [{"role": "user", "content": str(n)}], {})
        with self.assertRaises(providers.RemoteStop):
            fake.ask("m", self.MESSAGES, {})
        self.assertEqual(len(fake.sent), 2)

    def test_masking(self):
        line = "$db = new mysqli('localhost', 'root', 'Xq7-zkP2m9RtLw4v'); // AKIAZ7Q4HJ2M9PLK3XWT"
        found = providers.secrets_on_line(line)
        self.assertIn(PASSWORD, found)
        self.assertIn("AKIAZ7Q4HJ2M9PLK3XWT", found)
        self.assertEqual(providers.secrets_on_line("MIIEowIBAAKCAQEA+abc"), ["MIIEowIBAAKCAQEA+abc"])
        masker = providers.Masker(['pa"ss\\word', "secret-value"])
        masked = masker.mask('a pa"ss\\word b secret-value c')
        self.assertNotIn("secret-value", masked)
        self.assertNotIn('pa"ss', masked)
        answer = masker.unmask(json.dumps({"evidence": masked}))
        self.assertEqual(json.loads(answer)["evidence"], 'a pa"ss\\word b secret-value c')


class FakeServerCase(unittest.TestCase):
    """A fake server on 127.0.0.1 that records requests and sends the queued answers."""
    SCHEMA = {"type": "object", "properties": {"list": {"type": "array", "items": {
        "type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]}}}, "required": ["list"]}
    MESSAGES = [{"role": "system", "content": "rules"}, {"role": "user", "content": "code"}]

    def setUp(self):
        test = self
        self.seen, self.answers = [], []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def handle_one(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                test.seen.append((self.command, self.path, dict(self.headers), body))
                status, obj, headers = test.answers.pop(0)
                data = json.dumps(obj).encode()
                self.send_response(status)
                for k, v in {"content-type": "application/json", "request-id": "req_1", **headers}.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = handle_one

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_address[1]}"
        env = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1", "ANTHROPIC_AUTH_TOKEN": "other-token",
                                           "ANTHROPIC_API_KEY": "other-key",
                                           "ANTHROPIC_BASE_URL": "http://elsewhere.invalid"})
        env.start()
        self.addCleanup(env.stop)


@unittest.skipUnless(importlib.util.find_spec("anthropic"), "needs: pip install -r requirements-remote.txt")
class ClaudeAdapterTests(FakeServerCase):
    """The real SDK against a fake server: what goes out, and what errors become."""

    def provider(self, model="claude-sonnet-5-5"):
        p = providers.AnthropicProvider(KEY, model, base_url=self.url, timeout=10)
        p.sleep = lambda s: None
        return p

    def message(self, content, stop="end_turn", model="claude-sonnet-5-5"):
        return 200, {"id": "msg_1", "type": "message", "role": "assistant", "model": model,
                     "content": content, "stop_reason": stop, "stop_sequence": None,
                     "usage": {"input_tokens": 7, "output_tokens": 3}}, {}

    def error(self, status, kind, **headers):
        return status, {"type": "error", "error": {"type": kind, "message": f"echo {KEY} and code"}}, headers

    def test_request(self):
        self.answers = [self.message([{"type": "text", "text": '{"list": []}'}])]
        p = self.provider()
        self.assertEqual(p.ask("claude-sonnet-5-5", self.MESSAGES, self.SCHEMA), '{"list": []}')
        _, path, headers, body = self.seen[0]
        headers = {k.lower(): v for k, v in headers.items()}
        self.assertTrue(path.startswith("/v1/messages"))
        # the only credential is ours: not the other key or token in the environment
        self.assertEqual(headers.get("authorization"), f"Bearer {KEY}")
        self.assertNotIn("x-api-key", headers)
        self.assertEqual(headers["anthropic-beta"], "server-side-fallback-2026-07-01")
        self.assertEqual((body["model"], body["fallbacks"], body["system"]), ("claude-sonnet-5-5", "default", "rules"))
        self.assertEqual(body["messages"], [{"role": "user", "content": "code"}])
        self.assertNotIn("temperature", body)
        self.assertEqual(body["output_config"]["effort"], "medium")
        schema = body["output_config"]["format"]["schema"]
        self.assertFalse(schema["additionalProperties"])
        self.assertFalse(schema["properties"]["list"]["items"]["additionalProperties"])
        self.assertEqual((p.input_tokens, p.output_tokens), (7, 3))

    def test_refusal_and_fallback(self):
        self.answers = [self.message([], stop="refusal"),
                        self.message([{"type": "text", "text": "half"},
                                      {"type": "fallback", "from": {"model": "claude-sonnet-5-5"},
                                       "to": {"model": "claude-sonnet-5"}},
                                      {"type": "text", "text": "{}"}], model="claude-sonnet-5")]
        p = self.provider()
        with self.assertRaises(providers.CallFailed):
            p.ask("claude-sonnet-5-5", self.MESSAGES, self.SCHEMA)
        self.assertEqual(p.ask("claude-sonnet-5-5", [{"role": "user", "content": "2"}], self.SCHEMA), "{}")
        self.assertEqual(p.last_served, "claude-sonnet-5")

    def test_errors_never_repeat_the_server_text(self):
        for status, kind in ((401, "authentication_error"), (403, "permission_error"),
                             (404, "not_found_error"), (402, "billing_error")):
            with self.subTest(status=status):
                self.answers = [self.error(status, kind)]
                with self.assertRaises(providers.RemoteStop) as caught:
                    self.provider().ask("claude-sonnet-5-5", self.MESSAGES, self.SCHEMA)
                self.assertIn(f"HTTP {status}, {kind}, request req_1", str(caught.exception))
                self.assertNotIn(KEY, str(caught.exception))
                self.assertNotIn("echo", str(caught.exception))

    def test_rate_limit_is_retried_three_times_only(self):
        self.answers = [self.error(429, "rate_limit_error", **{"retry-after": "7"})] * 3
        p, waits = self.provider(), []
        p.sleep = waits.append
        with self.assertRaises(providers.CallFailed):
            p.ask("claude-sonnet-5-5", self.MESSAGES, self.SCHEMA)
        self.assertEqual((len(self.seen), waits), (3, [7.0, 7.0]))

    def test_redirects_are_not_followed(self):
        self.answers = [(307, {}, {"location": self.url + "/elsewhere"})]
        with self.assertRaises(providers.RemoteStop):
            self.provider().ask("claude-sonnet-5-5", self.MESSAGES, self.SCHEMA)
        self.assertEqual(len(self.seen), 1)

    def test_check_sends_no_code(self):
        self.answers = [self.error(404, "not_found_error")]
        with self.assertRaises(providers.RemoteStop):
            self.provider("claude-nope").check("claude-nope")
        method, path, _, body = self.seen[0]
        self.assertEqual((method, path, body), ("GET", "/v1/models/claude-nope", None))


class OpenAIAdapterTests(FakeServerCase):
    def provider(self, key=KEY):
        p = providers.OpenAIProvider(key, "my-model", self.url + "/v1/", timeout=10)
        p.sleep = lambda s: None
        return p

    def completion(self, content, finish="stop", **message):
        return 200, {"choices": [{"message": {"content": content, **message}, "finish_reason": finish}],
                     "usage": {"prompt_tokens": 7, "completion_tokens": 3}}, {}

    def test_request(self):
        self.answers = [self.completion('{"list": []}')]
        p = self.provider()
        self.assertEqual(p.ask("my-model", self.MESSAGES, self.SCHEMA), '{"list": []}')
        _, path, headers, body = self.seen[0]
        self.assertEqual((path, headers["Authorization"]), ("/v1/chat/completions", f"Bearer {KEY}"))
        self.assertEqual((body["model"], body["temperature"], body["messages"]), ("my-model", 0, self.MESSAGES))
        self.assertFalse(body["response_format"]["json_schema"]["schema"]["additionalProperties"])
        self.assertEqual((p.input_tokens, p.output_tokens), (7, 3))

    def test_no_key_no_header(self):
        self.answers = [self.completion("{}")]
        self.provider(key="").ask("my-model", self.MESSAGES, self.SCHEMA)
        self.assertNotIn("Authorization", self.seen[0][2])

    def test_addresses(self):
        for good in ("https://llm.example.internal/v1", "http://localhost:8000/v1", "http://127.0.0.1/v1",
                     "http://[::1]:8000/v1"):
            self.assertEqual(providers.check_url(good), good)
        for bad in ("http://10.0.0.5:8000/v1", "http://llm.example.internal/v1", "ftp://x/v1", "llm:8000",
                    "https://user:pw@host/v1", "https://host/v1?key=abc"):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                providers.check_url(bad)

    def test_errors_and_redirects(self):
        for status in (401, 402, 403, 404):
            self.answers = [(status, {"error": {"message": f"echo {KEY}"}}, {})]
            with self.subTest(status=status), self.assertRaises(providers.RemoteStop) as caught:
                self.provider().ask("my-model", self.MESSAGES, self.SCHEMA)
            self.assertNotIn(KEY, str(caught.exception))
        self.seen.clear()
        self.answers = [(307, {}, {"location": self.url + "/elsewhere"})]
        with self.assertRaises(providers.RemoteStop):
            self.provider().ask("my-model", self.MESSAGES, self.SCHEMA)
        self.assertEqual(len(self.seen), 1)

    def test_rate_limit_refusal_and_cut_off(self):
        self.answers = [(429, {}, {"retry-after": "7"})] * 3
        p, waits = self.provider(), []
        p.sleep = waits.append
        with self.assertRaises(providers.CallFailed):
            p.ask("my-model", self.MESSAGES, self.SCHEMA)
        self.assertEqual((len(self.seen), waits), (3, [7.0, 7.0]))
        self.answers = [self.completion(None, refusal="no"), self.completion("{", finish="length")]
        for text in ("a", "b"):
            with self.assertRaises(providers.CallFailed):
                p.ask("my-model", [{"role": "user", "content": text}], self.SCHEMA)
        self.assertEqual(p.refusals, 1)

    def test_check_sends_no_code(self):
        self.answers = [(200, {"data": [{"id": "my-model"}]}, {}), (200, {"data": [{"id": "other"}]}, {})]
        self.provider().check("my-model")
        with self.assertRaises(providers.RemoteStop):
            self.provider().check("my-model")
        self.assertEqual([(m, p, b) for m, p, _, b in self.seen], [("GET", "/v1/models", None)] * 2)


class OpenAIEndToEndTests(ScanCase):
    """A whole scan through sastllm.py against a fake server on localhost."""

    def test_full_scan(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, obj):
                data = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.reply({"data": [{"id": "my-model"}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(body)
                schema = body["response_format"]["json_schema"]["schema"]
                answer = fake_answer({"model": body["model"], "messages": body["messages"], "format": schema})
                self.reply({"choices": [{"message": answer["message"], "finish_reason": "stop"}]})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}/v1"
        argv = ["sastllm.py", str(self.target), "--combine", "--llm-provider", "openai-compatible",
                "--llm-url", url, "--model", "my-model", "--allow-remote", "--out", str(self.out)]
        printed = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {providers.KEY_VAR: KEY}), \
                mock.patch.dict(scanners.RUNNERS, {"semgrep": fake_scanner("semgrep"), "gitleaks": gitleaks()}), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            sastllm.main()
        self.assertTrue(seen)
        self.assertNotIn(PASSWORD, json.dumps(seen))
        facts = self.remote_facts()
        self.assertEqual((facts["provider"], facts["host"], facts["files_not_read"]),
                         ("openai-compatible", url.split("/")[2], []))
        for path in self.out.iterdir():
            self.assertNotIn(KEY, path.read_text(), path.name)
        self.assertNotIn(KEY, printed.getvalue())


REMOTE = {"provider": "openai-compatible", "host": "llm.example.internal", "model": "my-model",
          "url": "https://llm.example.internal/v1"}


class WebRemoteTests(unittest.TestCase):
    def serve(self, remote):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        httpd = webui.make_server(0, Path(tmp.name) / "jobs", remote)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        job = httpd.store.create("p.zip")
        (httpd.store.code_dir(job) / "a.php").write_text("<?php echo 1;")
        return httpd, job

    def request(self, httpd, method, path):
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path)
        res = conn.getresponse()
        return res.status, res.read().decode()

    def start(self, httpd, job, query=""):
        """POST start with a harmless command in place of the scan -> (status, body, commands)."""
        built = []
        real = webui.build_scan_cmd

        def harmless(code, out, remote=None):
            built.append(real(code, out, remote))
            return [sys.executable, "-c", "import os; print(os.environ.get('SASTLLM_API_KEY', 'no key'))"]

        with mock.patch.object(webui, "build_scan_cmd", harmless), \
                mock.patch.dict(os.environ, {providers.KEY_VAR: KEY}):
            status, body = self.request(httpd, "POST", f"/api/jobs/{job}/start{query}")
        if httpd.runner.thread:
            httpd.runner.thread.join(20)
        return status, body, built

    def test_no_scan_starts_without_consent(self):
        httpd, job = self.serve(REMOTE)
        for query in ("", "?allow_remote=0", "?allow_remote="):
            status, body, built = self.start(httpd, job, query)
            self.assertEqual((status, built), (400, []), query)
            self.assertIn("llm.example.internal", body)
        with self.assertRaises(webui.ConsentNeeded):
            httpd.runner.start(job)  # no other caller can skip it either
        self.assertEqual(httpd.store.meta(job)["state"], "new")

        status, body, built = self.start(httpd, job, "?allow_remote=1")
        self.assertEqual(status, 200, body)
        self.assertEqual(built[0][-7:], ["--llm-provider", "openai-compatible", "--model", "my-model",
                                         "--allow-remote", "--llm-url", "https://llm.example.internal/v1"])
        self.assertEqual(httpd.store.meta(job)["remote"]["host"], "llm.example.internal")
        for path in ("/api/jobs", f"/api/jobs/{job}", f"/api/jobs/{job}/results"):
            text = self.request(httpd, "GET", path)[1]
            if path == "/api/jobs":
                self.assertEqual(json.loads(text)["remote"],
                                 {k: REMOTE[k] for k in ("provider", "host", "model")})
            if "log_tail" not in text:
                self.assertNotIn(KEY, text, path)

    def test_local_server_is_as_before(self):
        httpd, job = self.serve(None)
        status, body, built = self.start(httpd, job)
        self.assertEqual(status, 200, body)
        self.assertNotIn("--allow-remote", built[0])
        self.assertIn("no key", httpd.store.log_path(job).read_text())  # not passed to a local scan
        self.assertIsNone(json.loads(self.request(httpd, "GET", "/api/jobs")[1])["remote"])

    def test_server_settings(self):
        env = {providers.KEY_VAR: KEY}
        self.assertIsNone(webui.remote_config("ollama", None, None, env))
        claude = webui.remote_config("anthropic", None, None, env)
        self.assertEqual((claude["model"], claude["host"]), ("claude-sonnet-5-5", "api.anthropic.com"))
        self.assertNotIn(KEY, json.dumps(claude))
        for bad in (("anthropic", None, None, {}), ("openai-compatible", None, "m", env),
                    ("openai-compatible", "https://h/v1", None, env),
                    ("openai-compatible", "http://h.internal/v1", "m", env),
                    ("ollama", "https://h/v1", None, env)):
            with self.subTest(args=bad[:3]), self.assertRaises(ValueError):
                webui.remote_config(*bad)

    def test_page_warns_and_wording_follows_the_run(self):
        html = (ROOT / "webui_static" / "index.html").read_text()
        for part in ('id="allow-remote"', "sends your source code to an external service"):
            self.assertIn(part, html)
        self.assertIn('Boolean(remote && !$("allow-remote").checked)',
                      (ROOT / "webui_static" / "app.js").read_text())
        report = {"entries": [], "dismissed": 0, "not_counted": 0, "categories": [], "file_counts": {},
                  "seconds": 1, "date": "", "model": "m", "warnings": []}
        job = {"id": "a" * 12, "name": "p"}
        local = webui_report.render_page(report, job)
        self.assertIn("written by the local model", local)
        remote = webui_report.render_page({**report, "remote": {"host": "h<x>", "model": "m"}}, job)
        self.assertIn("written by the remote model", remote)
        self.assertIn("the code was sent to h&lt;x&gt;", remote)
        self.assertIn("is not measured", remote)
        self.assertNotIn("not measured", local)


if __name__ == "__main__":
    unittest.main()
