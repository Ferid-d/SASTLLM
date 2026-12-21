"""Remote model providers (--llm-provider). Off by default: with the provider
"ollama" nothing in this file is used and nothing leaves the machine.

In remote mode every prompt goes through Provider.ask(), which masks secrets,
limits attempts and requests, and stops the scan on errors that would repeat.
Error messages are written here: the server's own reply is never printed or
stored, so it cannot leak the API key or code into a report or a log.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import llm

KEY_VAR = "SASTLLM_API_KEY"
DEFAULT_CLAUDE_MODEL = "claude-sonnet-5-5"
MAX_ATTEMPTS = 3             # per call, including the first
MAX_WAIT = 60                # longest pause between attempts, seconds
MAX_FAILED_IN_ROW = 5        # then the scan stops
DEFAULT_MAX_REQUESTS = 500   # per scan
MAX_TOKENS = 16000           # includes the model's thinking
EFFORT = "medium"
OPENAI_MAX_TOKENS = 4096     # many self-hosted servers have small context windows
# models that accept the server-side refusal fallback
FALLBACK_MODELS = {"claude-sonnet-5-5", "claude-opus-5-5", "claude-opus-5",
                   "claude-fable-5-1", "claude-fable-5-2"}


class RemoteStop(Exception):
    """Stop the whole scan. Deliberately not a subclass of anything the per-file
    retry loops catch."""


class CallFailed(OSError):
    """This one call failed. Handled like any failed model request."""


class Retry(Exception):
    """One attempt failed in a way that may work later."""

    def __init__(self, message, wait=None):
        super().__init__(message)
        self.wait = wait


class Reply:
    def __init__(self, text="", served_by=None, refused=False, cut_off=False,
                 input_tokens=0, output_tokens=0):
        self.text, self.served_by, self.refused, self.cut_off = text, served_by, refused, cut_off
        self.input_tokens, self.output_tokens = input_tokens, output_tokens


# ------------------------------------------------------------ secret masking

_LITERAL = re.compile(r"'((?:\\.|[^'\\]){6,})'|\"((?:\\.|[^\"\\]){6,})\"")
_TOKEN = re.compile(r"(?=[A-Za-z0-9+/_\-]*[0-9])(?=[A-Za-z0-9+/_\-]*[A-Za-z])[A-Za-z0-9+/_\-]{16,}={0,2}")


def secrets_on_line(line):
    """What to hide on a line Gitleaks flagged. Its report is redacted, so this takes
    every longer string literal and key-like token, or else the whole line."""
    found = [a or b for a, b in _LITERAL.findall(line)] + _TOKEN.findall(line)
    if not found and len(line.strip()) >= 6:
        found = [line.strip()]
    return found


def secrets_from_gitleaks(report_path, target):
    """The strings to mask, from the Gitleaks report of this run."""
    try:
        findings = json.loads(Path(report_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    target = Path(target).resolve()
    secrets = []
    for f in findings or []:
        path = (target / str(f.get("File", ""))).resolve()  # an absolute File stays as it is
        if target not in path.parents and path != target:
            continue
        try:
            lines = path.read_text(errors="replace").splitlines()
        except OSError:
            continue
        first = int(f.get("StartLine") or 0)
        last = max(first, int(f.get("EndLine") or first))
        for n in range(max(first, 1), min(last, len(lines)) + 1):
            secrets += secrets_on_line(lines[n - 1])
    return secrets


class Masker:
    def __init__(self, secrets=()):
        self.secrets = sorted(set(secrets), key=len, reverse=True)
        self._find = re.compile("|".join(map(re.escape, self.secrets))) if self.secrets else None

    def mask(self, text):
        if not self._find:
            return text
        return self._find.sub(lambda m: f"__HIDDEN_{self.secrets.index(m.group(0)) + 1}__", text)

    def unmask(self, answer):
        """Put the values back into a JSON answer, so the evidence line still matches
        the file. The values never left this machine."""
        def back(m):
            n = int(m.group(1))
            return json.dumps(self.secrets[n - 1])[1:-1] if 0 < n <= len(self.secrets) else m.group(0)
        return re.sub(r"__HIDDEN_(\d+)__", back, answer)


# ------------------------------------------------------------ the common part

class Provider:
    name = label = host = base_url = ""

    def __init__(self, model, max_requests=DEFAULT_MAX_REQUESTS):
        self.model = model
        self.max_requests = max_requests
        self.masker = Masker()
        self.sleep = time.sleep
        self.requests = self.input_tokens = self.output_tokens = 0
        self.refusals = self.fallback_answers = self._failed_in_row = 0
        self.fallback_models = set()
        self.last_served = None  # the fallback model that wrote the last answer, else None
        self._failed = {}        # call -> message: a failed call is not sent a second time

    # -- implemented by each provider --
    def check(self, model):
        """Raise RemoteStop when the key or the model is wrong. Sends no code."""
        raise NotImplementedError

    def send(self, model, messages, schema):
        """One HTTP attempt -> Reply. Raises Retry, CallFailed or RemoteStop."""
        raise NotImplementedError

    # -- used by llm.ask_ollama() --
    def ask(self, model, messages, schema=None):
        self.last_served = None
        call = hashlib.sha256(json.dumps([model, messages]).encode()).hexdigest()
        if call in self._failed:
            raise CallFailed(self._failed[call])
        masked = [{**m, "content": self.masker.mask(m["content"])} for m in messages]
        for attempt in range(1, MAX_ATTEMPTS + 1):
            if self.requests >= self.max_requests:
                raise RemoteStop(f"the request limit of {self.max_requests} was reached (--max-requests)")
            self.requests += 1
            try:
                reply = self.send(model, masked, schema)
                break
            except Retry as e:
                if attempt == MAX_ATTEMPTS:
                    self._fail(call, f"{e} ({MAX_ATTEMPTS} attempts)")
                self.sleep(min(e.wait if e.wait is not None else 2 * 4 ** (attempt - 1), MAX_WAIT))
            except CallFailed as e:
                self._fail(call, str(e))
        self.input_tokens += reply.input_tokens
        self.output_tokens += reply.output_tokens
        if reply.refused:  # the service works, so this does not count towards the limit of failures
            self.refusals += 1
            self._failed_in_row = 0
            self._failed[call] = "the model declined this request"
            raise CallFailed(self._failed[call])
        if reply.cut_off:
            self._fail(call, "the answer was cut off at the token limit")
        self._failed_in_row = 0
        if reply.served_by:
            self.last_served = reply.served_by
            self.fallback_answers += 1
            self.fallback_models.add(reply.served_by)
        return self.masker.unmask(reply.text)

    def _fail(self, call, message):
        self._failed[call] = message
        self._failed_in_row += 1
        if self._failed_in_row >= MAX_FAILED_IN_ROW:
            raise RemoteStop(f"{MAX_FAILED_IN_ROW} calls failed in a row. Last error: {message}")
        raise CallFailed(message)

    def cache_namespace(self):
        return f"{self.name}\n{self.base_url}\neffort={EFFORT}"

    def facts(self):
        """For the report and findings.json. Never holds the key."""
        return {"provider": self.name, "host": self.host, "model": self.model,
                "requests": self.requests, "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens, "refusals": self.refusals,
                "fallback_answers": self.fallback_answers,
                "fallback_models": sorted(self.fallback_models),
                "masked_values": len(self.masker.secrets)}


class RemoteCache(llm.Cache):
    """The same cache, with provider, address and effort in every key, so remote and
    local answers never mix. Answers from a fallback model are not kept."""

    def __init__(self, provider, path, enabled=True):
        super().__init__(path, enabled)
        self.provider = provider

    def key(self, model, messages):
        return llm.Cache.key(self.provider.cache_namespace() + "\n" + model, messages)

    def put(self, key, value):
        if not self.provider.last_served:
            super().put(key, value)


# ------------------------------------------------------------ Claude

def strict_schema(schema):
    """Claude wants every object closed."""
    if isinstance(schema, list):
        return [strict_schema(v) for v in schema]
    if not isinstance(schema, dict):
        return schema
    out = {k: strict_schema(v) for k, v in schema.items()}
    if out.get("type") == "object":
        out["additionalProperties"] = False
    return out


class AnthropicProvider(Provider):
    name, label = "anthropic", "Claude"

    def __init__(self, api_key, model, max_requests=DEFAULT_MAX_REQUESTS, timeout=300,
                 base_url="https://api.anthropic.com"):
        super().__init__(model, max_requests)
        try:
            import anthropic
        except ImportError:
            raise RemoteStop("the anthropic package is not installed. "
                             "Run: pip install -r requirements-remote.txt") from None
        self.sdk = anthropic
        self.base_url, self.host = base_url, re.sub(r"^https?://", "", base_url)
        # only SASTLLM_API_KEY: no other key, token, login or address may be picked up
        for var in [v for v in os.environ if v.startswith("ANTHROPIC_")]:
            del os.environ[var]
        self.client = anthropic.Anthropic(
            api_key=api_key, base_url=base_url, max_retries=0, timeout=timeout,
            http_client=anthropic.DefaultHttpxClient(follow_redirects=False))

    def _describe(self, e):
        """Status, error type and request id only, never the server's text."""
        body = e.body if isinstance(e.body, dict) else {}
        kind = (body.get("error") or {}).get("type") if isinstance(body.get("error"), dict) else None
        parts = [f"HTTP {e.status_code}"]
        if isinstance(kind, str) and re.fullmatch(r"[a-z_]{1,40}", kind):
            parts.append(kind)
        rid = getattr(e, "request_id", None)
        if isinstance(rid, str) and re.fullmatch(r"[A-Za-z0-9_\-]{1,80}", rid):
            parts.append(f"request {rid}")
        return ", ".join(parts)

    def _error(self, e):
        """An SDK exception -> RemoteStop, Retry or CallFailed."""
        sdk = self.sdk
        if isinstance(e, sdk.APIConnectionError):  # includes timeouts
            return Retry("timed out" if isinstance(e, sdk.APITimeoutError) else "connection failed")
        if not isinstance(e, sdk.APIStatusError):
            return CallFailed(f"unreadable answer ({type(e).__name__})")
        status, said = e.status_code, self._describe(e)
        if status == 401:
            return RemoteStop(f"the API key was rejected ({said})")
        if status in (402, 403):
            return RemoteStop(f"the account may not make this request: check billing and access ({said})")
        if status == 404:
            return RemoteStop(f"unknown model or address ({said})")
        if 300 <= status < 400:
            return RemoteStop(f"the server answered with a redirect, which is not followed ({said})")
        if isinstance(e, getattr(sdk, "EnforcedSpendLimitReachedError", ())):
            return RemoteStop(f"the spend limit is reached ({said})")
        headers = e.response.headers
        if headers.get("x-should-retry") == "false":
            return CallFailed(said)
        if status in (408, 409, 429) or status >= 500:
            try:
                wait = max(0.0, float(headers.get("retry-after")))
            except (TypeError, ValueError):
                wait = None
            return Retry(said, wait)
        return CallFailed(said)

    def check(self, model):
        try:
            self.client.models.retrieve(model)
        except self.sdk.AnthropicError as e:
            error = self._error(e)
            raise RemoteStop(f"cannot use {model}: {error}") from None

    def send(self, model, messages, schema):
        params = {
            "model": model, "max_tokens": MAX_TOKENS,
            "system": "\n\n".join(m["content"] for m in messages if m["role"] == "system"),
            "messages": [m for m in messages if m["role"] != "system"],
            "output_config": {"format": {"type": "json_schema", "schema": strict_schema(schema)}},
        }
        if "haiku-4-5" not in model:  # that model has no effort setting
            params["output_config"]["effort"] = EFFORT
        try:
            if model in FALLBACK_MODELS:  # a refused request is answered by another model
                response = self.client.beta.messages.create(
                    betas=["server-side-fallback-2026-07-01"], fallbacks="default", **params)
            else:
                response = self.client.messages.create(**params)
        except self.sdk.AnthropicError as e:
            raise self._error(e) from None
        usage = response.usage
        tokens = {"input_tokens": usage.input_tokens or 0, "output_tokens": usage.output_tokens or 0}
        if response.stop_reason == "refusal":
            return Reply(refused=True, **tokens)
        blocks = list(response.content)
        switched = [i for i, b in enumerate(blocks) if b.type == "fallback"]
        fell_back = bool(switched) or any(
            getattr(i, "type", "") == "fallback_message" for i in getattr(usage, "iterations", None) or [])
        if switched:  # only the text of the model that finished the answer
            blocks = blocks[switched[-1] + 1:]
        return Reply("".join(b.text for b in blocks if b.type == "text"),
                     served_by=response.model if fell_back else None,
                     cut_off=response.stop_reason == "max_tokens", **tokens)


# ------------------------------------------------------------ OpenAI-compatible URL

def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url):
    """The base URL of an OpenAI-compatible server (usually ends in /v1), or
    ValueError. https only, except on this machine: the key and the code travel on it."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("--llm-url must be a full address, for example https://host/v1")
    if u.username or u.password or u.query or u.fragment:
        raise ValueError("--llm-url must not hold a password, a ? or a # (it is written to the report)")
    if u.scheme == "http" and not is_loopback(u.hostname):
        raise ValueError("--llm-url must use https, because the key and your code travel on it "
                         "(http is only allowed for localhost)")
    return url.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key and the code to another address."""

    def redirect_request(self, *a):
        return None  # urllib then raises the 3xx as an HTTPError


class OpenAIProvider(Provider):
    """Chat completions with a JSON schema, as served by OpenAI, vLLM, llama.cpp and others."""
    name, label = "openai-compatible", "OpenAI-compatible server"

    def __init__(self, api_key, model, url, max_requests=DEFAULT_MAX_REQUESTS, timeout=300):
        super().__init__(model, max_requests)
        self.base_url = check_url(url)
        self.host = urlsplit(self.base_url).netloc
        self.timeout = timeout
        self._key = api_key
        handlers = [_NoRedirect()]
        if is_loopback(urlsplit(self.base_url).hostname):
            handlers.append(urllib.request.ProxyHandler({}))  # never through a proxy
        self._opener = urllib.request.build_opener(*handlers)

    def _request(self, path, payload=None):
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        data = None if payload is None else json.dumps(payload).encode()
        try:
            req = urllib.request.Request(self.base_url + path, data=data, headers=headers)
            with self._opener.open(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                raise self._error(e) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
            reason = getattr(e, "reason", e)
            raise Retry("timed out" if isinstance(reason, TimeoutError) else "connection failed") from None
        except ValueError:  # not JSON, or a key with characters no header can carry
            raise CallFailed("unreadable answer or request") from None

    def _error(self, e):
        said = f"HTTP {e.code}"
        if e.code == 401:
            return RemoteStop(f"the API key was rejected ({said})")
        if e.code in (402, 403):
            return RemoteStop(f"the account may not make this request: check billing and access ({said})")
        if e.code == 404:
            return RemoteStop(f"unknown model or address; --llm-url usually ends in /v1 ({said})")
        if 300 <= e.code < 400:
            return RemoteStop(f"the server answered with a redirect, which is not followed ({said})")
        if e.code in (408, 409, 429) or e.code >= 500:
            try:
                wait = max(0.0, float(e.headers.get("retry-after")))
            except (TypeError, ValueError):
                wait = None
            return Retry(said, wait)
        return CallFailed(said)

    def check(self, model):
        try:
            listed = {m.get("id") for m in self._request("/models").get("data", [])}
        except (RemoteStop, Retry, CallFailed) as e:
            raise RemoteStop(f"cannot reach {self.host}: {e}") from None
        except (AttributeError, TypeError):
            raise RemoteStop(f"{self.host} did not send a list of models") from None
        if model not in listed:
            raise RemoteStop(f"{self.host} does not offer the model {model}")

    def send(self, model, messages, schema):
        data = self._request("/chat/completions", {
            "model": model, "messages": messages, "temperature": 0, "max_tokens": OPENAI_MAX_TOKENS,
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "answer", "strict": True, "schema": strict_schema(schema)}}})
        try:
            choice = data["choices"][0]
            message, finish = choice["message"], choice.get("finish_reason")
            usage = data.get("usage") or {}
            tokens = {"input_tokens": int(usage.get("prompt_tokens") or 0),
                      "output_tokens": int(usage.get("completion_tokens") or 0)}
            if message.get("refusal") or finish == "content_filter":
                return Reply(refused=True, **tokens)
            return Reply(str(message.get("content") or ""), cut_off=finish == "length", **tokens)
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            raise CallFailed("unreadable answer") from None
