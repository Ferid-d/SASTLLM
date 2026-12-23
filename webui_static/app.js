"use strict";
// All text from the server (file names, code lines) is set with textContent only:
// it comes from the uploaded project and must never be parsed as HTML.
const $ = (id) => document.getElementById(id);
let timer = null;
let maxZip = 0;
let resultsFor = "";  // job id whose results table is already drawn
let generation = 0;   // drops answers that arrive after the page moved on
let sidebarShown = "";
let openJob = null;   // the job shown on the page
let asked = null;     // the job the confirmation box is about
let pressedDim = false;
let starting = false;  // a start request is on its way (copying the code can take a moment)
let remote = null;    // the server's remote model settings, or null for the local model

// The verdicts the report counts as vulnerable; the other ones are listed but not counted.
const VULNERABLE = ["HIGH", "SCANNER_REAL", "REVIEW"];
const SOURCES = { both: "Scanner + LLM", llm: "LLM only", scanner: "Scanner only" };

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

function make(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = String(text);
  return el;
}

function finishText(seconds) {
  const minutes = Math.max(1, Math.round(seconds / 60));
  const end = new Date(Date.now() + seconds * 1000)
    .toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return `It will finish in approximately ${minutes} ${minutes === 1 ? "minute" : "minutes"} (around ${end}).`;
}

function remoteText(r) {
  return `Every code file is sent in full to ${r.host} (${r.provider}, model ${r.model}), ` +
         "including any password or key written in it. What Gitleaks finds is masked, but it does not " +
         "find everything. It costs money, and the provider's data terms apply.";
}

function showSidebar(data) {
  maxZip = data.max_zip_bytes;
  remote = data.remote || null;
  $("no-jobs").hidden = data.jobs.length > 0;
  const current = jobId();
  // rebuild only on a change, so keyboard focus survives the 2 second poll
  const signature = JSON.stringify([current, data.jobs.map((j) => [j.id, j.state])]);
  if (signature === sidebarShown) return;
  sidebarShown = signature;
  $("jobs").replaceChildren(...data.jobs.map((job) => {
    const link = make("a", "", job.name);
    link.href = `#job/${job.id}`;
    if (job.id === current) link.setAttribute("aria-current", "page");
    link.appendChild(make("small", "", `${new Date(job.created * 1000).toLocaleDateString()} · ${job.state}`));
    const x = make("button", "delete-x", "\u00d7");
    x.type = "button";
    x.setAttribute("aria-label", "Delete this scan");
    x.dataset.tip = "Delete this scan";
    x.addEventListener("click", () => askDelete(job));
    const li = make("li");
    li.append(link, x);
    return li;
  }));
}

async function showHome() {
  const gen = generation;
  const data = await api("/api/jobs");
  if (gen !== generation) return;
  $("title").textContent = "PHP Code Scan";
  showSidebar(data);
  $("home-note").textContent = remote
    ? `Remote mode. Uploading stays on this machine; when you start the scan, ${remoteText(remote)}`
    : "The scan runs on this machine. Your code is not sent anywhere.";
}

function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, "0")}s`;
}

// items: [css class, label, count]. A ring with one slice per non-zero count.
function donut(items, unit) {
  const NS = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    return el;
  };
  const total = items.reduce((sum, item) => sum + item[2], 0);
  const svg = svgEl("svg", { viewBox: "0 0 200 200", class: "donut", role: "img",
                             "aria-label": `${total} ${unit}` });
  const radius = 84;
  const length = 2 * Math.PI * radius;
  const slices = items.filter((item) => item[2] > 0);
  const gap = slices.length > 1 ? 2 : 0;
  let start = 0;
  for (const [cls, label, count] of total ? slices : [["v-none", "none", 1]]) {
    const part = (count / (total || 1)) * length;
    const slice = svgEl("circle", {
      class: cls, cx: 100, cy: 100, r: radius, transform: "rotate(-90 100 100)",
      "stroke-dasharray": `${Math.max(part - gap, 1)} ${length}`, "stroke-dashoffset": -start,
    });
    const tip = svgEl("title", {});
    tip.textContent = `${label}: ${total ? count : 0}`;
    slice.appendChild(tip);
    svg.appendChild(slice);
    start += part;
  }
  const number = svgEl("text", { x: 100, y: 103, class: "number" });
  number.textContent = total;
  const word = svgEl("text", { x: 100, y: 124, class: "unit" });
  word.textContent = unit;
  svg.append(number, word);
  return svg;
}

function legendItem(cls, label, count) {
  const li = make("li", cls);
  li.append(make("span", "swatch"), make("span", "", label));
  if (count !== undefined) li.appendChild(make("b", "", count));
  return li;
}

// Marks an element that shows a verdict, so help.js can give it a tooltip.
function withMeaning(el, verdict) {
  el.dataset.verdictTip = verdict;
  el.tabIndex = 0;  // reachable with the keyboard
  return el;
}

function sourceKind(source) {
  const tools = source.split(" + ");
  if (!tools.includes("LLM")) return "scanner";
  return tools.length > 1 ? "both" : "llm";
}

function drawDashboard(jobId, results) {
  const verdicts = Object.entries(results.counts);
  const count = (v) => results.counts[v] || 0;
  $("n-files").textContent = verdicts.reduce((sum, [, n]) => sum + n, 0);
  $("n-clean").textContent = count("CLEAN");
  $("n-vulnerable").textContent = VULNERABLE.reduce((sum, v) => sum + count(v), 0);
  $("chips").replaceChildren(...VULNERABLE.map((v) => {
    const chip = make("span", `v-${v}`, count(v));
    chip.title = v;
    return chip;
  }));
  $("chip-keys").replaceChildren(...VULNERABLE.map((v) => legendItem(`v-${v}`, v)));

  $("verdict-donut").replaceChildren(
    donut(verdicts.map(([v, n]) => [`v-${v}`, v, n]), "files"));
  $("verdict-legend").replaceChildren(...verdicts.map(([v, n]) => withMeaning(legendItem(`v-${v}`, v, n), v)));

  const bySource = { both: 0, llm: 0, scanner: 0 };
  for (const r of results.rows) {
    if (VULNERABLE.includes(r.verdict)) bySource[sourceKind(r.source)] += 1;
  }
  const sources = Object.entries(SOURCES).map(([key, label]) => [`s-${key}`, label, bySource[key]]);
  $("source-donut").replaceChildren(donut(sources, "files"));
  $("source-legend").replaceChildren(...sources.map((item) => legendItem(...item)));

  fillVerdictTable(jobId, results.rows);
}

// A link to the file viewer, at the line this table row is about.
function viewerLink(jobId, row, text) {
  const link = make("a", "file", text);
  const line = row.line ? `#L${row.line}` : "";
  link.href = `/jobs/${jobId}/file?path=${encodeURIComponent(row.file)}&from=table${line}`;
  return link;
}

function fillVerdictTable(jobId, rows) {
  const body = $("verdicts").tBodies[0];
  body.replaceChildren();
  for (const r of rows) {
    const row = body.insertRow();
    cell(row, "", "code").appendChild(viewerLink(jobId, r, r.file));
    const badge = make("span", `badge v-${r.verdict}`);
    badge.append(make("span", "swatch"), make("span", "", r.verdict));
    row.insertCell().appendChild(withMeaning(badge, r.verdict));
    cell(row, r.source);
    const lineCell = cell(row, "");
    if (r.line) lineCell.appendChild(viewerLink(jobId, r, r.line));
    cell(row, r.evidence, "code");
  }
}

async function showResults(id) {
  if (resultsFor === id) return;
  const { results } = await api(`/api/jobs/${id}/results`);
  if (jobId() !== id) return;
  $("no-results").hidden = Boolean(results);
  $("dashboard").hidden = !results;
  const warnings = results ? results.warnings : [];
  $("warnings").replaceChildren(...warnings.map((text) => make("li", "", text)));
  $("warnings").hidden = warnings.length === 0;
  if (!results) return;
  drawDashboard(id, results);
  const used = results.remote;
  $("remote-note").hidden = !used;
  $("remote-note").textContent = used
    ? `Remote scan: the code was sent to ${used.host} (model ${used.model}). ` +
      "Explanations and fixes were written by that model and are not verified. " +
      "Accuracy with this model is not measured."
    : "";
  const date = results.date ? `Scan date: ${results.date}` : "";
  $("job-state").dataset.scan = [date, results.model ? `Model: ${results.model}` : ""]
    .filter(Boolean).join(" · ");
  resultsFor = id;
}

async function showJob(id) {
  const gen = generation;
  const [d, list] = await Promise.all([api(`/api/jobs/${id}`), api("/api/jobs")]);
  if (gen !== generation) return;
  const job = d.job;
  const running = job.state === "running";
  openJob = job;
  $("title").textContent = job.name;
  showSidebar(list);

  const notes = {
    stopped: "Stopped. The downloads are partial and not final.",
    failed: job.remote
      ? "The remote scan stopped. See the log below; a partial report.md lists what was not checked."
      : "The scan failed. See the log below.",
    interrupted: "The server was restarted during this scan. Start it again.",
  };
  let state = `State: ${job.state}`;
  if (job.started) state += ` · time ${duration((job.ended || Date.now() / 1000) - job.started)}`;
  if (notes[job.state]) state += ` · ${notes[job.state]}`;
  document.body.dataset.remote = job.remote ? "1" : "";  // for the wording of the help panel
  if (!running && list.running) state += " · another scan is running";

  $("start").hidden = running;
  $("consent").hidden = running || !remote;
  if (remote) $("consent-text").textContent = remoteText(remote);
  $("start").disabled = starting || Boolean(list.running) || Boolean(remote && !$("allow-remote").checked);
  $("start").textContent = job.state === "new" ? "Start scan" : "Scan again";
  $("start").classList.toggle("primary", job.state !== "done");
  $("open-findings").hidden = !d.category_page;
  $("open-findings").href = `/jobs/${id}/report`;
  $("stop").hidden = !running;
  $("delete").disabled = running;

  const p = d.progress;
  $("progress").hidden = !running || !p;
  if (running && p) {
    $("phase").textContent = p.phase;
    $("bar").value = p.percent;
    $("counts").textContent = p.total ? `${p.done} of ${p.total} done in this step` : "";
    $("estimate").hidden = !d.remaining_seconds;
    if (d.remaining_seconds) $("finish").textContent = finishText(d.remaining_seconds);
  }

  for (const [el, name, there] of [["dl-report", "report.md", d.has_report],
                                   ["dl-findings", "findings.json", d.has_findings]]) {
    $(el).href = `/api/jobs/${id}/download/${name}`;
    $(el).hidden = running || !there;
  }

  $("results").hidden = job.state !== "done";
  if (job.state === "done") {
    await showResults(id);
    if (gen !== generation) return;
    const scan = $("job-state").dataset.scan;
    if (scan) state = `${scan} · took ${duration(job.ended - job.started)}`;
    if (list.running) state += " · another scan is running";
  } else {
    resultsFor = "";
  }
  $("job-state").textContent = state;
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

function askDelete(job) {
  if (job.state === "running") {
    showError("This scan is running. Stop it first, then delete it.");
    return;
  }
  showError("");
  asked = job;
  // the date tells scans of the same upload apart
  $("confirm-name").textContent = `${job.name} (${new Date(job.created * 1000).toLocaleString()})`;
  $("confirm").showModal();
  $("confirm-cancel").focus();
}

async function deleteAsked() {
  const job = asked;
  $("confirm").close();
  if (!job) return;
  try {
    await api(`/api/jobs/${job.id}/delete`, { method: "POST" });
    $("new-scan").focus();  // the button that opened the box is about to go
    if (jobId() === job.id) location.hash = "";
  } catch (e) {
    showError(e.message);
  }
  refresh();
}

// a click on the dimmed page has the dialog as its target, outside its own box
function onDim(event) {
  const box = $("confirm").getBoundingClientRect();
  return event.target === $("confirm") && (event.clientX < box.left || event.clientX > box.right ||
                                           event.clientY < box.top || event.clientY > box.bottom);
}

async function action(name) {
  const id = jobId();
  showError("");
  $(name).disabled = true;
  if (name === "start") starting = true;
  try {
    const consent = name === "start" && remote && $("allow-remote").checked ? "?allow_remote=1" : "";
    const { job } = await api(`/api/jobs/${id}/${name}${consent}`, { method: "POST" });
    if (name === "start") $("allow-remote").checked = false;  // every scan is confirmed again
    // "Scan again" runs in a new job, so the old results stay: show the new one
    if (name === "start" && job.id !== id && jobId() === id) location.hash = `#job/${job.id}`;
  } catch (e) {
    showError(e.message);
  }
  if (name === "start") starting = false;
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

for (const name of ["start", "stop"]) $(name).addEventListener("click", () => action(name));
$("delete").addEventListener("click", () => {
  if (openJob && openJob.id === jobId()) askDelete(openJob);
});
// Esc closes a modal dialog by itself; only the Delete button deletes
$("confirm-cancel").addEventListener("click", () => $("confirm").close());
$("confirm-delete").addEventListener("click", deleteAsked);
$("confirm").addEventListener("mousedown", (event) => { pressedDim = onDim(event); });
$("confirm").addEventListener("click", (event) => { if (pressedDim && onDim(event)) $("confirm").close(); });
$("confirm").addEventListener("close", () => { asked = null; });
$("allow-remote").addEventListener("change", () => refresh());
window.addEventListener("hashchange", () => {
  openJob = null;
  showError("");
  resultsFor = "";
  $("allow-remote").checked = false;  // consent is for one job only
  delete $("job-state").dataset.scan;
  $("job-state").textContent = "";
  $("results").hidden = true;
  refresh();
});
refresh();
