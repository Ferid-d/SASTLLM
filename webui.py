#!/usr/bin/env python3
"""Local web UI for sastllm (Phase 1).

A tiny HTTP server, standard library only, that binds to 127.0.0.1. You upload a
zip of a PHP project, it extracts it safely into a job folder, runs

    python3 sastllm.py <code> --combine --protect-v2 --out <job>/out

as a subprocess (one scan at a time), shows progress parsed from the log, and
shows the FINAL VERDICT table when the scan is done.

It never changes the scan: it only shells out to sastllm.py. Nothing leaves the
machine, unless the server was started with --llm-provider; then each scan must
be confirmed in the browser before the code is sent. Start it with:

    python3 webui.py              # then open http://127.0.0.1:8005/

Jobs live in ~/.sastllm/webui_jobs, outside this repository on purpose: Semgrep
follows git ignore rules, so code inside an ignored folder could be skipped.

The zip extraction and the scan runner live in this file as plain functions and
classes so the tests can drive them without a browser or Ollama.
"""
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlparse, parse_qs

import discovery
import providers
import webui_report
import webui_viewer
from combine import VERDICTS

ROOT = Path(__file__).resolve().parent
SASTLLM = ROOT / "sastllm.py"
DEFAULT_JOBS = Path.home() / ".sastllm" / "webui_jobs"
STOP_GRACE = 30  # seconds sastllm gets to write its partial report before it is killed

# Never extracted. A .git folder from a zip could make git (which the scanners
# call) run commands from its config; __MACOSX is macOS metadata, not project code.
SKIP_PARTS = {".git", "__macosx"}

# ---- limits for the uploaded zip ------------------------------------------
MAX_ZIP_BYTES = 50 * 1024 * 1024        # 50 MB on disk
MAX_UNPACKED_BYTES = 500 * 1024 * 1024  # 500 MB unpacked (zip-bomb guard)
MAX_FILES = 5000                        # member count


class ExtractError(Exception):
    """A zip we refuse to extract (unsafe path, symlink, or over a limit)."""


def _is_symlink(info):
    """True if a ZipInfo entry stores a symlink (unix mode in the high bits)."""
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def _parts(name):
    return [p for p in re.split(r"[\\/]+", name) if p not in ("", ".")]


def safe_extract(zip_path, dest, *, max_zip_bytes=MAX_ZIP_BYTES,
                 max_unpacked_bytes=MAX_UNPACKED_BYTES, max_files=MAX_FILES):
    """Extract zip_path into dest, rejecting anything unsafe. Returns a summary.

    Refuses: a zip over max_zip_bytes; absolute member paths; any '..'; symlinks;
    more than max_files members; a total unpacked size over max_unpacked_bytes.
    Every member is checked before the first one is written. Members under .git or
    __MACOSX are left out. Nothing from the zip is ever executed, and no file gets
    an executable bit. Raises ExtractError and removes dest on any problem.
    """
    zip_path = Path(zip_path)
    dest = Path(dest)
    size = zip_path.stat().st_size
    if size > max_zip_bytes:
        raise ExtractError(f"zip is {size} bytes, over the {max_zip_bytes}-byte limit")
    try:
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                raise ExtractError(f"{len(infos)} members, over the {max_files}-file limit")

            wanted, total, skipped = [], 0, 0
            for info in infos:
                name = info.filename
                if _is_symlink(info):
                    raise ExtractError(f"symlink in zip: {name!r}")
                if name.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", name):
                    raise ExtractError(f"absolute path in zip: {name!r}")
                parts = _parts(name)
                if ".." in parts:
                    raise ExtractError(f"'..' path in zip: {name!r}")
                if info.is_dir() or not parts:
                    continue
                if any(p.lower() in SKIP_PARTS for p in parts):
                    skipped += 1
                    continue
                # zipfile never returns more than file_size bytes for a member,
                # so the declared sizes are a real upper bound.
                total += info.file_size
                if total > max_unpacked_bytes:
                    raise ExtractError(f"unpacked size over the {max_unpacked_bytes}-byte limit")
                wanted.append((info, parts))

            dest.mkdir(parents=True, exist_ok=True)
            for info, parts in wanted:
                out = dest.joinpath(*parts)
                out.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
    except ExtractError:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError,
            zlib.error, ValueError) as e:  # damaged, encrypted, or clashing names
        shutil.rmtree(dest, ignore_errors=True)
        raise ExtractError(f"cannot extract this zip: {e}") from e
    return {"files": len(wanted), "bytes": total, "skipped": skipped}


# ---- progress parsing ------------------------------------------------------
_STEP = re.compile(r"^\[(\d+)/(\d+)\] ")
_ETA = re.compile(r"\(ETA (\d+m\d\ds)\)$")
_HEADER = re.compile(r"^(?:Reviewing (\d+) finding|Discovery: reading (\d+) file)")
_TOOK = re.compile(r" (?:(\d+)s|\((cached)\))  \(ETA \d+m\d\ds\)$")


def parse_progress(log_text):
    """Turn sastllm's log into a small progress dict for the UI.

    Reads the plain lines it prints: 'Scanning ...', 'Reviewing N finding(s)',
    'Discovery: reading K file(s)' and the per-step '[n/N] ... (ETA 3m05s)'.
    The counters and the ETA belong to the current step only.
    """
    phase, done, total, eta, last = "starting", 0, 0, "", ""
    for raw in log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        last = line
        new_phase = None
        if line.startswith("Scanning"):
            new_phase = "Step 1 of 3: scanners"
        elif line.startswith("Reviewing "):
            new_phase = "Step 2 of 3: reviewing scanner findings"
        elif line.startswith("Discovery: reading"):
            new_phase = "Step 3 of 3: reading files"
        if new_phase:
            h = _HEADER.match(line)
            phase, done, eta = new_phase, 0, ""
            total = int(h.group(1) or h.group(2)) if h else 0
            continue
        m = _STEP.match(line)
        if m:
            done, total = int(m.group(1)), int(m.group(2))
            e = _ETA.search(line)
            if e:
                eta = e.group(1)
    percent = int(done * 100 / total) if total else 0
    return {"phase": phase, "done": done, "total": total,
            "percent": percent, "eta": eta, "last": last}


# ---- finish time -----------------------------------------------------------
# Seconds per item before anything was measured here. From one full run of 73
# minutes (67 scanner findings, 62 file parts, qwen2.5-coder:7b, CPU only).
DEFAULT_SECONDS = {"review": 25.0, "read": 45.0}
PRIOR_WEIGHT = 5  # the starting value counts like this many measured items


def step_times(log_text):
    """Seconds each finished item took, per step. A cached answer counts as 0."""
    times, step = {"review": [], "read": []}, None
    for raw in log_text.splitlines():
        line = raw.strip()
        if line.startswith("Reviewing "):
            step = "review"
        elif line.startswith("Discovery: reading"):
            step = "read"
        elif step and _STEP.match(line):
            m = _TOOK.search(line)
            if m:
                times[step].append(int(m.group(1) or 0))
    return times


def past_rates(logs):
    """Starting seconds per item: what earlier scans on this machine measured
    (cached answers left out), else the defaults."""
    seen = {"review": [], "read": []}
    for text in logs:
        for step, values in step_times(text).items():
            seen[step] += [v for v in values if v]
    return {step: sum(v) / len(v) if len(v) >= PRIOR_WEIGHT else DEFAULT_SECONDS[step]
            for step, v in seen.items()}


def estimate_remaining(log_text, code_files, priors, idle=0.0):
    """Rough seconds until the whole scan ends (all steps, not only this one).

    code_files is how many files the last step will read; idle is the time since
    the log last changed, which is already spent on the current item."""
    times = step_times(log_text)
    rate = {s: (sum(times[s]) + priors[s] * PRIOR_WEIGHT) / (len(times[s]) + PRIOR_WEIGHT)
            for s in priors}
    p = parse_progress(log_text)
    if p["phase"].startswith("Step 3"):
        step, seconds = "read", (p["total"] - p["done"]) * rate["read"]
    else:
        # during the scanners the number of findings is unknown: assume one per file
        findings = p["total"] - p["done"] if p["phase"].startswith("Step 2") else code_files
        step, seconds = "review", findings * rate["review"] + code_files * rate["read"]
    return int(max(seconds - min(idle, rate[step]), 30))


# ---- job store -------------------------------------------------------------
def remote_config(provider, url, model, env):
    """The server's remote model settings, or None for the local Ollama. Raises
    ValueError when they are incomplete, so the server does not start half set up."""
    if provider == "ollama":
        if url or model:
            raise ValueError("--llm-url and --model only work with --llm-provider")
        return None
    if provider == "anthropic":
        if url:
            raise ValueError("--llm-url only works with --llm-provider openai-compatible")
        if not env.get(providers.KEY_VAR):
            raise ValueError(f"set the API key in the environment variable {providers.KEY_VAR}")
        return {"provider": provider, "host": "api.anthropic.com",
                "model": model or providers.DEFAULT_CLAUDE_MODEL, "url": None}
    if not url or not model:
        raise ValueError("--llm-provider openai-compatible needs --llm-url and --model")
    url = providers.check_url(url)
    return {"provider": provider, "host": urlparse(url).netloc, "model": model, "url": url}


def public_remote(remote):
    """What a page may know about the remote model. Never the key."""
    return {k: remote[k] for k in ("provider", "host", "model")} if remote else None


class ConsentNeeded(RuntimeError):
    pass


def build_scan_cmd(code_dir, out_dir, remote=None):
    """The exact command a scan runs. Kept in one place so tests can see it. The
    remote flags are added only for a server in remote mode, after consent."""
    cmd = [sys.executable, str(SASTLLM), str(code_dir),
           "--combine", "--protect-v2", "--out", str(out_dir)]
    if remote:
        cmd += ["--llm-provider", remote["provider"], "--model", remote["model"], "--allow-remote"]
        if remote["url"]:
            cmd += ["--llm-url", remote["url"]]
    return cmd


def scan_env(job_dir, remote=None):
    """Environment of the scan process. It changes nothing in the scan itself."""
    env = dict(os.environ)
    if not remote:
        env.pop(providers.KEY_VAR, None)  # a local scan has no use for it
    env["PYTHONUNBUFFERED"] = "1"  # otherwise progress lines arrive in large late blocks
    # git (called by the scanners) must not pick up a repository around or inside
    # the upload, and must never run a command named in one.
    env["GIT_CEILING_DIRECTORIES"] = str(job_dir)
    env["GIT_CONFIG_COUNT"] = "2"
    env["GIT_CONFIG_KEY_0"], env["GIT_CONFIG_VALUE_0"] = "safe.bareRepository", "explicit"
    env["GIT_CONFIG_KEY_1"], env["GIT_CONFIG_VALUE_1"] = "core.fsmonitor", "false"
    return env


class JobStore:
    """Jobs on disk under one root. Each job folder holds meta.json, code/, out/."""

    def __init__(self, root):
        self.root = Path(root).expanduser()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root = self.root.resolve()

    def job_dir(self, job_id):
        if not re.fullmatch(r"[0-9a-f]{12}", job_id):
            raise ValueError("bad job id")
        return self.root / job_id

    def create(self, name):
        job_id = uuid.uuid4().hex[:12]
        d = self.job_dir(job_id)
        (d / "code").mkdir(parents=True)
        (d / "out").mkdir()
        self.write_meta(job_id, {"id": job_id, "name": name,
                                 "created": time.time(), "state": "new"})
        return job_id

    def clone(self, job_id):
        """A fresh "new" job with a copy of this job's code, for scanning it again.
        meta.json comes last, so a half copied job is never listed or scanned."""
        old = self.meta(job_id)
        new_id = uuid.uuid4().hex[:12]
        d = self.job_dir(new_id)
        try:
            (d / "out").mkdir(parents=True)
            shutil.copytree(self.code_dir(job_id), d / "code", symlinks=True)
            meta = {"id": new_id, "name": old["name"], "created": time.time(), "state": "new"}
            if "extracted" in old:
                meta["extracted"] = old["extracted"]
            self.write_meta(new_id, meta)
        except BaseException:
            self.delete(new_id)
            raise
        return new_id

    def code_dir(self, job_id):
        return self.job_dir(job_id) / "code"

    def out_dir(self, job_id):
        return self.job_dir(job_id) / "out"

    def log_path(self, job_id):
        return self.job_dir(job_id) / "scan.log"

    def meta(self, job_id):
        return json.loads((self.job_dir(job_id) / "meta.json").read_text(encoding="utf-8"))

    def write_meta(self, job_id, meta):
        # write then rename, so a page poll never reads a half written file
        path = self.job_dir(job_id) / "meta.json"
        tmp = path.with_suffix(f".{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def set_state(self, job_id, state, **extra):
        meta = self.meta(job_id)
        meta["state"] = state
        meta.update(extra)
        self.write_meta(job_id, meta)
        return meta

    def exists(self, job_id):
        try:
            return (self.job_dir(job_id) / "meta.json").is_file()
        except ValueError:
            return False

    def list(self):
        jobs = []
        for d in self.root.iterdir():
            if self.exists(d.name):
                try:
                    jobs.append(self.meta(d.name))
                except (OSError, ValueError):
                    pass
        jobs.sort(key=lambda m: m.get("created", 0), reverse=True)
        return jobs

    def delete(self, job_id):
        shutil.rmtree(self.job_dir(job_id), ignore_errors=True)


class Runner:
    """Runs one scan at a time. Thread-safe. The live process is kept in memory;
    its state is also written to the job's meta.json so a page reload recovers."""

    def __init__(self, store, remote=None):
        self.store = store
        self.remote = remote  # None = local Ollama
        self.lock = threading.Lock()
        self.proc = None
        self.thread = None
        self.current = None  # job_id of the running scan
        self._stop_requested = False

    def start(self, job_id, cmd=None, allow_remote=False):
        """Start a scan and return the id of the job it runs in. A job that was
        already used keeps its results: the scan runs in a new copy of it."""
        if self.remote and not allow_remote:  # checked here, so no caller can skip it
            raise ConsentNeeded(f"confirm that the code may be sent to {self.remote['host']}")
        with self.lock:
            if self.current is not None:
                raise RuntimeError("a scan is already running")
            clone = None
            if self.store.meta(job_id)["state"] != "new":
                job_id = clone = self.store.clone(job_id)
            try:
                self._launch(job_id, cmd)
            except BaseException:
                if self.proc is not None:  # started, but its state could not be saved
                    self._signal(self.proc, signal.SIGKILL)
                    self.proc.wait()
                self.proc = self.current = None
                if clone:
                    self.store.delete(clone)
                raise
        return job_id

    def _launch(self, job_id, cmd):
        code = self.store.code_dir(job_id)
        argv = cmd if cmd is not None else build_scan_cmd(code, self.store.out_dir(job_id), self.remote)
        with open(self.store.log_path(job_id), "wb") as log:
            # Its own process group, so Stop also reaches Semgrep and Gitleaks.
            self.proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                cwd=str(ROOT), env=scan_env(self.store.job_dir(job_id), self.remote),
                start_new_session=True)
        self.current = job_id
        self._stop_requested = False
        self.store.set_state(job_id, "running", started=time.time(), ended=None,
                             remote=public_remote(self.remote),
                             returncode=None, code_files=len(discovery.list_files(
                                 code, self.store.out_dir(job_id))))
        self.thread = threading.Thread(target=self._wait, args=(job_id, self.proc), daemon=True)
        self.thread.start()

    def _wait(self, job_id, proc):
        rc = proc.wait()
        with self.lock:
            if self._stop_requested:
                final = "stopped"
            else:
                final = "done" if rc == 0 else "failed"
            try:
                self.store.set_state(job_id, final, returncode=rc, ended=time.time())
            finally:
                self.proc = None
                self.current = None

    def _signal(self, proc, sig):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass

    def stop(self, job_id, grace=STOP_GRACE):
        """Stop the running scan. SIGINT (not SIGTERM) so sastllm's own
        KeyboardInterrupt handler writes the partial report before it exits."""
        with self.lock:
            if self.current != job_id or self.proc is None:
                return False
            self._stop_requested = True
            proc, thread = self.proc, self.thread
            self._signal(proc, signal.SIGINT)
        thread.join(grace)
        if thread.is_alive():
            self._signal(proc, signal.SIGKILL)
            thread.join(grace)
        return True

    def delete(self, job_id):
        with self.lock:
            if self.current == job_id:
                raise RuntimeError("stop the scan before deleting the job")
            self.store.delete(job_id)

    def reconcile_startup(self):
        """On server start no scan is running: a job still marked 'running' comes
        from a previous server process and is marked 'interrupted'."""
        for meta in self.store.list():
            if meta.get("state") == "running":
                self.store.set_state(meta["id"], "interrupted")


# ---- results ---------------------------------------------------------------
def read_results(out_dir):
    """The FINAL VERDICT table, the same rows as in report.md.

    final_result.json has the verdict per file; findings.json (meta.combine) has
    the source, line and evidence that belong to that verdict. Nothing is
    recomputed here."""
    out_dir = Path(out_dir)
    try:
        final = json.loads((out_dir / "final_result.json").read_text(encoding="utf-8"))
        data = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    verdict_block = final.get("final_verdict") or {}
    meta = data.get("meta") or {}
    details = (meta.get("combine") or {}).get("files") or {}

    rows = []
    for path, verdict in (verdict_block.get("files") or {}).items():
        if verdict == "CLEAN":
            continue
        d = details.get(path) or {}
        rows.append({"file": path, "verdict": verdict, "source": d.get("source", ""),
                     "line": d.get("line"), "evidence": d.get("evidence", "")})
    order = {v: i for i, v in enumerate(VERDICTS)}
    rows.sort(key=lambda r: (order.get(r["verdict"], len(order)), r["file"]))

    # Anything that makes the table incomplete must be visible next to it.
    warnings = list(meta.get("warnings") or []) + list(meta.get("discovery_warnings") or [])
    for t in data.get("tools") or []:
        if t.get("status") != "ok":
            warnings.append(f"{t.get('tool')} was {t.get('status')}: " + "; ".join(t.get("notes") or []))
    failed = (meta.get("discovery") or {}).get("failed_files") or []
    if failed:
        warnings.append(f"The model failed on {len(failed)} file(s): " + ", ".join(failed[:10]))
    remote = meta.get("remote") or {}
    return {"counts": verdict_block.get("counts", {}), "rows": rows,
            "remote": {k: remote.get(k) for k in ("provider", "host", "model")} if remote else None,
            "warnings": list(dict.fromkeys(warnings)),
            "date": meta.get("date", ""), "model": meta.get("model", "")}


# ---- HTTP server -----------------------------------------------------------
STATIC_DIR = ROOT / "webui_static"
STATIC_TYPES = {".html": "text/html; charset=utf-8",
                ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".png": "image/png",
                ".json": "application/json"}


class Handler(BaseHTTPRequestHandler):
    server_version = "sastllm-webui"

    # these are set on the server instance in serve()
    @property
    def store(self):
        return self.server.store

    @property
    def runner(self):
        return self.server.runner

    def log_message(self, *a):
        pass  # keep the console for the scan output only

    # -- helpers --
    def _local_request(self):
        """Only our own page may talk to this server. The Host check stops DNS
        rebinding (another site reading results), the Origin check stops another
        site from uploading, starting or deleting through your browser."""
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host") not in hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in hosts}

    def _send(self, code, body=b"", ctype="application/octet-stream", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj), "application/json")

    def _err(self, code, msg):
        self._json({"error": msg}, code)

    def _job_from(self, parts):
        return parts[2] if self.store.exists(parts[2]) else None

    # -- routing --
    def do_GET(self):
        if not self._local_request():
            return self._err(403, "local requests only")
        u = urlparse(self.path)
        path = u.path
        if path == "/" or path == "/index.html":
            return self._static("index.html")
        if path.startswith("/static/"):
            return self._static(path[len("/static/"):])
        if path == "/api/jobs":
            return self._json({"jobs": self.store.list(), "running": self.runner.current,
                               "max_zip_bytes": MAX_ZIP_BYTES,
                               "remote": public_remote(self.runner.remote)})

        parts = [p for p in path.split("/") if p]
        # /jobs/<id>/report: the findings by category, as a page
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "report":
            return self._report_page(parts[1])
        # /jobs/<id>/file?path=... shows one uploaded file, /jobs/<id>/raw downloads it
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] in ("file", "raw"):
            query = parse_qs(u.query)
            rel = (query.get("path") or [""])[0]
            return self._file(parts[1], rel, download=parts[2] == "raw",
                              from_table=query.get("from") == ["table"])
        # /api/jobs/<id>[/results|/download/<f>]
        if len(parts) >= 3 and parts[0] == "api" and parts[1] == "jobs":
            job_id = self._job_from(parts)
            if job_id is None:
                return self._err(404, "no such job")
            if len(parts) == 3:
                return self._job_detail(job_id)
            if len(parts) == 4 and parts[3] == "results":
                res = read_results(self.store.out_dir(job_id))
                return self._json({"results": res})
            if len(parts) == 5 and parts[3] == "download":
                return self._download(job_id, parts[4])
        return self._err(404, "not found")

    def do_POST(self):
        if not self._local_request():
            return self._err(403, "local requests only")
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        if u.path == "/api/upload":
            return self._upload(parse_qs(u.query))
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "jobs":
            job_id = self._job_from(parts)
            if job_id is None:
                return self._err(404, "no such job")
            action = parts[3]
            if action == "start":
                return self._start(job_id, parse_qs(u.query))
            if action == "stop":
                return self._stop(job_id)
            if action == "delete":
                return self._delete(job_id)
        return self._err(404, "not found")

    # -- static --
    def _static(self, rel):
        rel = rel.lstrip("/")
        target = (STATIC_DIR / rel).resolve()
        if STATIC_DIR.resolve() not in target.parents or not target.is_file():
            return self._err(404, "not found")
        ctype = STATIC_TYPES.get(target.suffix, "application/octet-stream")
        self._send(200, target.read_bytes(), ctype)

    # -- upload (raw zip body; filename in ?name=) --
    def _upload(self, query):
        name = (query.get("name") or ["project.zip"])[0]
        name = os.path.basename(name) or "project.zip"
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._err(400, "bad Content-Length")
        if length <= 0:
            return self._err(400, "empty upload")
        if length > MAX_ZIP_BYTES:
            return self._err(413, f"zip over the {MAX_ZIP_BYTES}-byte limit")

        job_id = self.store.create(name)
        zip_path = self.store.job_dir(job_id) / "upload.zip"
        remaining = length
        with open(zip_path, "wb") as f:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 1024 * 1024))
                if not chunk:
                    break
                f.write(chunk)
                remaining -= len(chunk)
        try:
            info = safe_extract(zip_path, self.store.code_dir(job_id))
        except ExtractError as e:
            self.store.delete(job_id)
            return self._err(400, f"rejected zip: {e}")
        finally:
            zip_path.unlink(missing_ok=True)
        self.store.set_state(job_id, "new", extracted=info)
        return self._json({"job": self.store.meta(job_id)})

    def _start(self, job_id, query):
        try:
            job_id = self.runner.start(job_id, allow_remote=query.get("allow_remote") == ["1"])
        except ConsentNeeded as e:
            return self._err(400, str(e))
        except RuntimeError as e:
            return self._err(409, str(e))
        except OSError as e:  # for example a full disk while the code is copied
            return self._err(500, f"the scan could not be started: {e}")
        return self._json({"job": self.store.meta(job_id)})

    def _stop(self, job_id):
        ok = self.runner.stop(job_id)
        return self._json({"stopped": ok, "job": self.store.meta(job_id)})

    def _delete(self, job_id):
        try:
            self.runner.delete(job_id)
        except RuntimeError as e:
            return self._err(409, str(e))
        return self._json({"deleted": True})

    def _job_detail(self, job_id):
        meta = self.store.meta(job_id)
        log = self.store.log_path(job_id)
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        progress = parse_progress(text) if text else None
        remaining = None
        # no finish estimate for a remote scan: the starting values are for a local model
        if meta.get("state") == "running" and text and not meta.get("remote"):
            others = (self.store.log_path(j["id"]) for j in self.store.list()
                      if j["id"] != job_id and not j.get("remote"))
            priors = past_rates(f.read_text(encoding="utf-8", errors="replace")
                                for f in others if f.exists())
            remaining = estimate_remaining(text, meta.get("code_files", 0), priors,
                                           idle=time.time() - log.stat().st_mtime)
        out = self.store.out_dir(job_id)
        return self._json({
            "job": meta,
            "progress": progress,
            "remaining_seconds": remaining,
            "log_tail": "\n".join(text.splitlines()[-12:]),
            "has_report": (out / "report.md").exists(),
            "has_findings": (out / "findings.json").exists(),
            "has_results": (out / "final_result.json").exists(),
            "category_page": meta.get("state") == "done" and (out / "final_result.json").exists(),
        })

    def _report_page(self, job_id):
        if not self.store.exists(job_id) or self.store.meta(job_id).get("state") != "done":
            return self._err(404, "no finished scan with this id")
        out = self.store.out_dir(job_id)
        report = webui_report.build_report(out, self.store.code_dir(job_id))
        if report is None:
            return self._err(404, "this scan left no results")
        warnings = (read_results(out) or {}).get("warnings", [])
        page = webui_report.render_page(report, self.store.meta(job_id), warnings)
        self._send(200, page.encode("utf-8", "replace"), "text/html; charset=utf-8")

    def _html(self, page, code=200):
        self._send(code, page.encode("utf-8", "replace"), "text/html; charset=utf-8")

    def _file(self, job_id, rel, download, from_table=False):
        try:
            code_dir = self.store.code_dir(job_id)
        except ValueError:
            return self._err(404, "no such job")
        # a deleted job takes its code with it, so a saved link lands here
        if not self.store.exists(job_id) or not code_dir.is_dir() or not any(code_dir.iterdir()):
            return self._html(webui_viewer.message_page("File not available", webui_viewer.DELETED), 404)
        done = self.store.meta(job_id).get("state") == "done"
        back = f"/jobs/{job_id}/report" if done and not from_table else f"/#job/{job_id}"
        try:
            path = webui_viewer.resolve_file(code_dir, rel)
        except webui_viewer.ViewError as e:
            return self._html(webui_viewer.message_page("File not available", str(e), back), 404)
        if download:
            return self._send_file(path)
        report = webui_report.build_report(self.store.out_dir(job_id), code_dir) if done else None
        entries = [e for e in (report or {}).get("entries", []) if e["file"] == rel]
        try:
            lines, message = webui_viewer.read_lines(path), ""
        except webui_viewer.ViewError as e:
            lines, message = None, str(e)
        self._html(webui_viewer.render_file(job_id, rel, lines, entries, back, message))

    def _send_file(self, path):
        """The file as a download: plain text type, never something a browser would run."""
        name = path.name
        plain = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "file"
        with open(path, "rb") as f:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(os.fstat(f.fileno()).st_size))
            # the name comes from the zip: only safe characters or percent codes reach the header
            self.send_header("Content-Disposition",
                             f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(name, safe='', errors='replace')}")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            shutil.copyfileobj(f, self.wfile)

    def _download(self, job_id, fname):
        allowed = {"report.md": "text/markdown; charset=utf-8",
                   "findings.json": "application/json"}
        if fname not in allowed:
            return self._err(404, "not downloadable")
        target = self.store.out_dir(job_id) / fname
        if not target.is_file():
            return self._err(404, "not ready")
        self._send(200, target.read_bytes(), allowed[fname],
                   extra={"Content-Disposition": f'attachment; filename="{fname}"'})


def make_server(port, jobs_root, remote=None):
    """Bind to 127.0.0.1 (never another address) and attach the job store."""
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.store = JobStore(jobs_root)
    httpd.runner = Runner(httpd.store, remote)
    return httpd


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def serve(port=8005, jobs_root=None, remote=None):
    httpd = make_server(port, jobs_root or DEFAULT_JOBS, remote)  # binds first: a second copy fails here
    httpd.runner.reconcile_startup()
    # A real SIGINT handler even if started with "&": the scan inherits the default
    # and Stop works. SIGTERM and a closed terminal also stop the running scan.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, _interrupt)
    if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:
        signal.signal(signal.SIGHUP, _interrupt)
    print(f"sastllm web UI on http://127.0.0.1:{httpd.server_address[1]}/  (jobs in {httpd.store.root})")
    if remote:
        print(f"REMOTE MODE: a scan you confirm in the browser sends the uploaded code to {remote['host']} "
              f"(model {remote['model']}).\nThe page itself stays on this machine. Press Ctrl+C to stop.", flush=True)
    else:
        print("Local only. Nothing is sent to the internet. Press Ctrl+C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        if httpd.runner.current:
            print("Stopping the running scan ...", flush=True)
            httpd.runner.stop(httpd.runner.current)
        httpd.server_close()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Local web UI for sastllm (binds to 127.0.0.1).")
    ap.add_argument("--port", type=int, default=8005)
    ap.add_argument("--jobs", default=None, help=f"jobs folder (default {DEFAULT_JOBS})")
    ap.add_argument("--llm-provider", choices=["ollama", "anthropic", "openai-compatible"], default="ollama",
                    help="ollama (default): local. Other choices SEND the uploaded code to that service, "
                         f"after a confirmation in the browser; the key is read from {providers.KEY_VAR}")
    ap.add_argument("--llm-url", default=None, help="base URL for --llm-provider openai-compatible")
    ap.add_argument("--model", default=None, help="remote model name")
    args = ap.parse_args()
    try:
        remote = remote_config(args.llm_provider, args.llm_url, args.model, os.environ)
    except ValueError as e:
        ap.error(str(e))
    serve(args.port, args.jobs, remote)
