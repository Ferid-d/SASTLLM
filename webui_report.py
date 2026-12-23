"""The web UI's results page: the findings of a finished scan, grouped by category.

It only reads what the scan stored (findings.json) and the uploaded code. It runs
no model and no scanner and changes no file. Scanned code and model text are
untrusted: every value goes through esc() before it is put into HTML.
"""
import html
import json
import re
from pathlib import Path
from urllib.parse import quote

import llm
from combine import LINE_DISTANCE, VERDICTS

CATEGORY_FILE = Path(__file__).resolve().parent / "webui_categories.json"
OTHERS = "Others"
MAIN = ("HIGH", "SCANNER_REAL", "REVIEW")
LOWER = ("REVIEW_LOW", "SCANNER_UNCERTAIN", "KNOWN_FALSE")
ORDER = {v: i for i, v in enumerate(MAIN + LOWER)}
CONTEXT = 5
MAX_LINE_CHARS = 300
_CWE = re.compile(r"(?:CWE[-_ ]?|^\s*)0*(\d+)", re.IGNORECASE)


# ---------------------------------------------------------------- categories
def cwe_ids(values):
    """[89, ...] from any of: "CWE-89: Improper ...", "cwe_089", "89", 89."""
    if isinstance(values, (str, int)):
        values = [values]
    ids = []
    for value in values or []:
        m = _CWE.search(str(value))
        if m:
            ids.append(int(m.group(1)))
    return ids


def load_categories(path=CATEGORY_FILE):
    """-> (categories, warning). A broken file must not break the page."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        cats = []
        for c in data["categories"]:
            words = [re.escape(str(w).lower()) for w in c.get("classes", [])]
            cats.append({"name": str(c["name"]), "cwe": set(cwe_ids(c.get("cwe"))),
                         "words": re.compile(r"\b(?:%s)\b" % "|".join(words)) if words else None})
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return ([{"name": OTHERS, "cwe": set(), "words": None}],
                f"{Path(path).name} could not be read ({e}); everything is listed under Others.")
    if not any(c["name"] == OTHERS for c in cats):
        cats.append({"name": OTHERS, "cwe": set(), "words": None})
    return cats, ""


def class_name(item):
    """The class the model gave its own finding ("" for scanner findings)."""
    for rule in item.get("rules") or []:
        if rule.startswith("llm-discovery: "):
            return rule.split(": ", 1)[1]
    return ""


def categorize(item, cats):
    ids = cwe_ids(item.get("cwe"))
    if not ids:
        return OTHERS
    name = class_name(item).lower()
    if name:
        for c in cats:
            if c["words"] and c["words"].search(name):
                return c["name"]
    for number in ids:
        for c in cats:
            if number in c["cwe"]:
                return c["name"]
    return OTHERS


# ---------------------------------------------------------------- findings
def _is_llm(item):
    return item.get("origin") == "discovery"


def _marked_false(item):
    return (item.get("feedback") or {}).get("answer") == "false"


def finding_verdicts(data):
    """[(item, verdict, partners)] for every finding behind a file verdict.

    The same rules as combine.classify_file, applied to the stored data: an LLM and
    a scanner finding within LINE_DISTANCE lines are HIGH; partners are the ids of
    the findings on the other side that are that close."""
    findings = data.get("findings") or []
    by_id = {f["id"]: f for f in findings}
    files = (((data.get("meta") or {}).get("combine") or {}).get("files")) or {}
    out = []
    for path, info in files.items():
        items = [by_id[r["id"]] for r in info.get("findings") or [] if r.get("id") in by_id]
        llm_items = [i for i in items if _is_llm(i) and not _marked_false(i)]
        scan = [i for i in items if not _is_llm(i) and not _marked_false(i)]
        near = {}
        for l in llm_items:
            for s in scan:
                if abs(l["line"] - s["line"]) <= LINE_DISTANCE:
                    near.setdefault(l["id"], []).append(s["id"])
                    near.setdefault(s["id"], []).append(l["id"])
        for item in llm_items + scan:
            review = (item.get("review") or {}).get("verdict")
            if item["id"] in near:
                verdict = "HIGH"
            elif _is_llm(item):
                lowered = (item.get("protection_check") or {}).get("lowered")
                verdict = "REVIEW_LOW" if lowered else "REVIEW"
            elif review == "REAL":
                verdict = "SCANNER_REAL"
            elif review in ("UNCERTAIN", "NOT_REVIEWED"):
                verdict = "SCANNER_UNCERTAIN"
            else:
                verdict = "SCANNER_DISMISSED"
            out.append((item, verdict, near.get(item["id"], [])))
        out += [(f, "KNOWN_FALSE", []) for f in findings if f.get("path") == path and _marked_false(f)]
    return out


def _scanner_name(item):
    rule = (item.get("rules") or ["finding"])[0].split(": ", 1)[-1]
    words = rule.rsplit(".", 1)[-1].replace("-", " ").replace("_", " ")
    words = re.sub(r"\b(sql|ssrf|ssl|xss|api|csrf)\b", lambda m: m.group(1).upper(), words)
    return words[:1].upper() + words[1:]


def _scanner_tools(item):
    return [t for t in item.get("tools") or [] if t != "llm-discovery"]


def _model_says(item):
    review = item.get("review") or {}
    if _is_llm(item):
        message = (item.get("messages") or [""])[0]
        return message.removeprefix(f"llm-discovery: {class_name(item)}: ")
    if not review.get("answered_by") or not (review.get("source") or review.get("sink")):
        return ""
    says = f"Input: {review.get('source') or '-'} → sink: {review.get('sink') or '-'}."
    if review.get("sanitization"):
        says += f" Protection present: {review['sanitization']}."
    if review.get("exploitable"):
        says += f" Exploitable: {review['exploitable']}."
    if review.get("verdict") == "FALSE_POSITIVE":
        says += " It judged this scanner finding a false positive."
    return says


def _entry(item, verdict, cats):
    review = item.get("review") or {}
    tools = ["LLM"] if _is_llm(item) else _scanner_tools(item)
    return {"file": item["path"], "line": item["line"], "lines": [item["line"]],
            "name": class_name(item) or _scanner_name(item), "category": categorize(item, cats),
            "verdict": verdict, "source": " + ".join(tools),
            "evidence": review.get("evidence") or "", "model": _model_says(item),
            "rule": "" if _is_llm(item) else " ".join(m.split(": ", 1)[-1] for m in item.get("messages") or []),
            "note": review.get("note") or "", "fix": review.get("fix") or "", "also": []}


def build_entries(data, cats):
    """-> (entries, dismissed). A paired LLM and scanner finding of the same category
    become one entry ("Semgrep + LLM"); other pairs stay separate and name each other."""
    triples = finding_verdicts(data)
    by_id = {item["id"]: item for item, _, _ in triples}
    shown = {item["id"]: _entry(item, verdict, cats) for item, verdict, _ in triples
             if verdict != "SCANNER_DISMISSED"}
    used = set()
    for item, _, partners in triples:
        if not _is_llm(item) or item["id"] not in shown:
            continue
        entry = shown[item["id"]]
        same = [by_id[p] for p in partners if p not in used and p in shown
                and shown[p]["category"] == entry["category"]]
        if not same:
            continue
        other = min(same, key=lambda s: abs(s["line"] - item["line"]))
        merged = shown.pop(other["id"])
        used.add(other["id"])
        entry["source"] = f"{merged['source']} + LLM"
        entry["lines"] = sorted({entry["line"], other["line"]})
        entry["rule"] = merged["rule"]
        entry["fix"] = entry["fix"] or merged["fix"]
    for item, _, partners in triples:
        entry = shown.get(item["id"])
        if entry and len(entry["lines"]) == 1 and " + " not in entry["source"]:
            entry["also"] = sorted({by_id[p]["line"] for p in partners})
    entries = sorted(shown.values(), key=lambda e: (ORDER[e["verdict"]], e["file"], e["line"]))
    return entries, sum(1 for _, v, _ in triples if v == "SCANNER_DISMISSED")


def read_snippet(code_dir, path, flagged, cache):
    """[(number, text, is_flagged)] around the flagged lines, or None."""
    if path not in cache:
        root = Path(code_dir).resolve()
        inside = root in (root / path).resolve().parents
        loaded = llm.read_lines(root, path) if inside else None
        cache[path] = loaded[0] if loaded else None
    lines = cache[path]
    if not lines:
        return None
    first = max(1, min(flagged) - CONTEXT)
    last = min(len(lines), max(flagged) + CONTEXT)
    out = []
    for n in range(first, last + 1):
        text = lines[n - 1]
        if len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + " …"
        out.append((n, text, n in flagged))
    return out


def build_report(out_dir, code_dir, category_file=CATEGORY_FILE):
    """Everything the page shows, or None when the scan left no results."""
    try:
        data = json.loads((Path(out_dir) / "findings.json").read_text(encoding="utf-8"))
        meta = data["meta"]
        combined = meta["combine"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    cats, warning = load_categories(category_file)
    entries, dismissed = build_entries(data, cats)
    counted = {item["id"] for item, _, _ in finding_verdicts(data)}
    not_counted = sum(1 for f in data.get("findings") or [] if _is_llm(f) and f["id"] not in counted)
    cache = {}
    for e in entries:
        e["snippet"] = read_snippet(code_dir, e["file"], e["lines"], cache)
    return {"entries": entries, "dismissed": dismissed, "not_counted": not_counted, "categories": [c["name"] for c in cats],
            "file_counts": combined.get("counts") or {}, "seconds": meta.get("seconds") or 0,
            "date": meta.get("date", ""), "model": meta.get("model", ""),
            "remote": meta.get("remote"),
            "warnings": [warning] if warning else []}


# ---------------------------------------------------------------- HTML
def esc(value):
    return html.escape(str("" if value is None else value), quote=True)


def _duration(seconds):
    minutes, secs = divmod(int(round(seconds)), 60)
    return f"{minutes}m{secs:02d}s"


def badge(verdict):
    v = esc(verdict)
    return f'<span class="badge v-{v}"><span class="swatch"></span>{v}</span>'


def _finding_html(e, job_id):
    link = f'/jobs/{job_id}/file?path={quote(e["file"], safe="")}#L{int(e["line"])}'
    lines = ", ".join(str(n) for n in e["lines"])
    out = [f'<article class="finding" data-verdict="{esc(e["verdict"])}" data-file="{esc(e["file"].lower())}">',
           f'<h3>{esc(e["name"])}</h3>',
           f'<p class="where"><a class="file" href="{esc(link)}"><code>{esc(e["file"])}</code></a> · line {esc(lines)} · {badge(e["verdict"])}'
           f' · found by {esc(e["source"])}</p>']
    if e["snippet"]:
        out.append('<pre class="source">' + "".join(
            f'<span class="{"row flagged" if flag else "row"}"><span class="no">{n}</span>{esc(text)}\n</span>'
            for n, text, flag in e["snippet"]) + "</pre>")
    else:
        out.append('<p class="hint">The code of this file could not be read.</p>')
    if e["evidence"]:
        out.append(f'<p><b>Evidence line</b> <code>{esc(e["evidence"])}</code></p>')
    if e["also"]:
        near = ", ".join(str(n) for n in e["also"])
        out.append(f'<p class="hint">HIGH because another tool flagged line {esc(near)} close by.</p>')
    if e["rule"]:
        out.append(f'<p><b>Scanner rule</b> {esc(e["rule"])}</p>')
    if e["model"]:
        out.append(f'<div class="claim"><span class="label">Model\'s explanation</span>{esc(e["model"])}</div>')
    if e["fix"]:
        out.append(f'<div class="claim"><span class="label">Suggested fix</span>{esc(e["fix"])}</div>')
    if e["note"]:
        out.append(f'<p class="hint">Tool note: {esc(e["note"])}</p>')
    out.append("</article>")
    return "\n".join(out)


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "category"


def _slugs(names):
    """{name: slug} for ids and #category=...; the category file is editable, so two
    names may give the same slug."""
    slugs = {}
    for name in names:
        slug = base = _slug(name)
        number = 2
        while slug in slugs.values():
            slug, number = f"{base}-{number}", number + 1
        slugs[name] = slug
    return slugs


def render_page(report, job, warnings=()):
    """The whole page. job is the job's meta (id, name); warnings come from the scan."""
    entries = report["entries"]
    groups = {name: ([], []) for name in report["categories"]}
    for e in entries:
        groups[e["category"]][0 if e["verdict"] in MAIN else 1].append(e)
    slugs = _slugs(groups)
    per_verdict = {v: sum(1 for e in entries if e["verdict"] == v) for v in MAIN + LOWER}
    job_link = f'/#job/{esc(job["id"])}'

    out = ['<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>SASTLLM findings · {esc(job["name"])}</title>',
           '<link rel="icon" href="/static/favicon.png" type="image/png">',
           '<link rel="stylesheet" href="/static/style.css">', '</head>', '<body>',
           '<div class="window">', '<div class="dots" aria-hidden="true"><i></i><i></i><i></i></div>',
           '<header><div><p class="eyebrow">SASTLLM · findings by category</p>',
           f'<h1>{esc(job["name"])}</h1></div>',
           f'<a class="button" href="{job_link}">&larr; Back to the scan</a></header>',
           '<div class="report">']
    remote = report.get("remote")
    all_warnings = list(warnings) + report["warnings"]
    if remote:
        all_warnings.insert(0, f'Remote scan: the code was sent to {remote.get("host")} '
                               f'(model {remote.get("model")}). Accuracy with this model is not measured.')
    if all_warnings:
        out.append('<ul class="notice bad">' + "".join(f"<li>{esc(w)}</li>" for w in all_warnings) + "</ul>")

    out += ['<div class="card summary">', '<h2>Summary</h2>',
            f'<p class="hint">Scan date: {esc(report["date"])} · Model: {esc(report["model"])} · '
            f'Scan time: {_duration(report["seconds"])}</p>',
            f'<p class="hint">Explanations and fixes are written by the {"remote" if remote else "local"} '
            'model and are not verified. The evidence line is checked in the file.</p>',
            '<h4>Findings by verdict</h4>', '<p class="tags">']
    out += [f'<span class="tag">{badge(v)} <b>{n}</b></span>' for v, n in per_verdict.items()]
    out += ['</p>', '<h4>Files by verdict</h4>', '<p class="tags">']
    out += [f'<span class="tag">{badge(v)} <b>{esc(report["file_counts"].get(v, 0))}</b></span>'
            for v in VERDICTS]
    out += ['</p>', '<h4 id="by-category">Findings by category</h4>',
            '<p class="tags" role="group" aria-labelledby="by-category">',
            '<button type="button" class="tag" data-category="" aria-pressed="true">All</button>']
    for name, (main, lower) in groups.items():
        extra = f' <small>+{len(lower)} lower</small>' if lower else ""
        inside = f'{esc(name)} <b>{len(main)}</b>{extra}'
        out.append(f'<button type="button" class="tag" data-category="{slugs[name]}" data-name="{esc(name)}" '
                   f'aria-pressed="false">{inside}</button>' if main or lower
                   else f'<span class="tag empty">{inside}</span>')
    out += ['</p>']
    if report["dismissed"]:
        out.append(f'<p class="hint">Not listed: {report["dismissed"]} scanner finding(s) the model '
                   'dismissed as false positives. They are in report.md.</p>')
    if report["not_counted"]:
        out.append(f'<p class="hint">Not listed: {report["not_counted"]} model claim(s) that no verdict counts '
                   '(for example, the evidence line is not in the code). They are in report.md.</p>')
    out += ['<p class="hint">LLM-assisted. Review each finding before you act on it.</p>', '</div>']

    out += ['<div class="card filters" id="filters">', '<label>Verdict <select id="verdict"><option value="">All</option>']
    out += [f'<option value="{v}">{v}</option>' for v in MAIN + LOWER]
    out += ['</select></label>',
            '<label>File name <input id="search" type="search" placeholder="e.g. login.php"></label>',
            '<span class="hint" id="shown"></span>', '</div>',
            '<p class="hint" id="showing" hidden><span id="showing-text" role="status"></span> '
            '<button type="button" class="link" id="show-all">Show all</button></p>']

    for name, (main, lower) in groups.items():
        more = (f' <a class="more" href="#cat-{slugs[name]}-lower">(+{len(lower)} lower priority)</a>'
                if lower else "")
        out.append(f'<section class="card category" id="cat-{slugs[name]}">'
                   f'<h2>{esc(name)} <span class="count">{len(main)}</span>{more}</h2>')
        out += [_finding_html(e, job["id"]) for e in main]
        if lower:
            out.append(f'<details class="lower" id="cat-{slugs[name]}-lower"><summary>Lower priority</summary>')
            out += [_finding_html(e, job["id"]) for e in lower]
            out.append("</details>")
        out.append("</section>")
    out += ['</div>', '</div>', '<script src="/static/report.js"></script>', '</body>', '</html>']
    return "\n".join(out)
