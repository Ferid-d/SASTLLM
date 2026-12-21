"use strict";
// All text from the server (file names, code lines) is set with textContent only:
// it comes from the uploaded project and must never be parsed as HTML.
const $ = (id) => document.getElementById(id);
let timer = null;
let maxZip = 0;
let resultsFor = "";  // job id whose results table is already drawn
let generation = 0;   // drops answers that arrive after the page moved on

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

function showError(message) {
  $("error").textContent = message;
  $("error").hidden = !message;
}

function cell(row, text, cls) {
  const td = row.insertCell();
  td.textContent = text === null || text === undefined ? "" : String(text);
  if (cls) td.className = cls;
  return td;
}

function jobId() {
  const m = location.hash.match(/^#job\/([0-9a-f]{12})$/);
  return m ? m[1] : null;
}

async function showHome() {
  const gen = generation;
  const data = await api("/api/jobs");
  if (gen !== generation) return;
  maxZip = data.max_zip_bytes;
  const body = $("jobs").tBodies[0];
  body.replaceChildren();
  for (const job of data.jobs) {
    const row = body.insertRow();
    const link = document.createElement("a");
    link.href = `#job/${job.id}`;
    link.textContent = job.name;
    row.insertCell().appendChild(link);
    cell(row, new Date(job.created * 1000).toLocaleString());
    cell(row, job.state);
  }
  $("no-jobs").hidden = data.jobs.length > 0;
}

function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
}

async function showResults(id) {
  if (resultsFor === id) return;
  const { results } = await api(`/api/jobs/${id}/results`);
  if (jobId() !== id) return;
  const body = $("verdicts").tBodies[0];
  body.replaceChildren();
  $("warnings").replaceChildren();
  $("warnings").hidden = true;
  if (!results) {
    $("summary").textContent = "No result files found for this job.";
    return;
  }
  for (const text of results.warnings) {
    const li = document.createElement("li");
    li.textContent = text;
    $("warnings").appendChild(li);
  }
  $("warnings").hidden = results.warnings.length === 0;
  const counts = Object.entries(results.counts).map(([k, v]) => `${k} ${v}`);
  $("summary").textContent = counts.join(" | ");
  for (const r of results.rows) {
    const row = body.insertRow();
    cell(row, r.file, "code");
    cell(row, r.verdict, `v-${r.verdict}`);
    cell(row, r.source);
    cell(row, r.line);
    cell(row, r.evidence, "code");
  }
  $("verdicts").hidden = results.rows.length === 0;
  resultsFor = id;
}

async function showJob(id) {
  const gen = generation;
  const [d, list] = await Promise.all([api(`/api/jobs/${id}`), api("/api/jobs")]);
  if (gen !== generation) return;
  const job = d.job;
  const running = job.state === "running";
  $("job-name").textContent = job.name;

  const notes = {
    stopped: "Stopped. The downloads are partial and not final.",
    failed: "The scan failed. See the log below.",
    interrupted: "The server was restarted during this scan. Start it again.",
  };
  let state = `State: ${job.state}`;
  if (job.started) state += ` · time ${duration((job.ended || Date.now() / 1000) - job.started)}`;
  if (notes[job.state]) state += ` · ${notes[job.state]}`;
  if (!running && list.running) state += " · another scan is running";
  $("job-state").textContent = state;

  $("start").hidden = running;
  $("start").disabled = Boolean(list.running);
  $("start").textContent = job.state === "new" ? "Start scan" : "Scan again";
  $("stop").hidden = !running;
  $("delete").disabled = running;

  const p = d.progress;
  $("progress").hidden = !running || !p;
  if (running && p) {
    $("phase").textContent = p.phase;
    if (p.total) $("bar").value = p.percent; else $("bar").removeAttribute("value");
    $("counts").textContent = p.total
      ? `${p.done} of ${p.total} · ETA for this step ${p.eta || "unknown"}` : "";
  }

  $("downloads").hidden = running || !(d.has_report || d.has_findings);
  for (const [el, name, there] of [["dl-report", "report.md", d.has_report],
                                   ["dl-findings", "findings.json", d.has_findings]]) {
    $(el).href = `/api/jobs/${id}/download/${name}`;
    $(el).hidden = !there;
  }

  $("results").hidden = job.state !== "done";
  if (job.state === "done") await showResults(id); else resultsFor = "";
  $("log").textContent = d.log_tail;
  $("log-box").hidden = !d.log_tail;
  if (job.state === "failed") $("log-box").open = true;
}

async function refresh() {
  clearTimeout(timer);
  const gen = ++generation;
  const id = jobId();
  $("home").hidden = Boolean(id);
  $("job").hidden = !id;
  try {
    if (id) await showJob(id); else await showHome();
  } catch (e) {
    if (gen === generation) showError(e.message);
  }
  if (gen === generation) timer = setTimeout(refresh, 2000);
}

async function action(name) {
  const id = jobId();
  if (name === "delete" && !confirm("Delete this job, its uploaded code and its results?")) return;
  showError("");
  $(name).disabled = true;
  try {
    await api(`/api/jobs/${id}/${name}`, { method: "POST" });
    if (name === "delete") location.hash = "";
  } catch (e) {
    showError(e.message);
  }
  $(name).disabled = false;
  refresh();
}

$("upload").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = $("zip").files[0];
  if (!file) return;
  showError("");
  if (maxZip && file.size > maxZip) {
    showError(`The zip is over the ${Math.floor(maxZip / 1048576)} MB limit.`);
    return;
  }
  $("upload-status").textContent = "Uploading and extracting ...";
  try {
    const data = await api(`/api/upload?name=${encodeURIComponent(file.name)}`,
                           { method: "POST", body: file });
    event.target.reset();
    location.hash = `#job/${data.job.id}`;
  } catch (e) {
    showError(e.message);
  }
  $("upload-status").textContent = "";
});

for (const name of ["start", "stop", "delete"]) $(name).addEventListener("click", () => action(name));
window.addEventListener("hashchange", () => { showError(""); resultsFor = ""; refresh(); });
refresh();
