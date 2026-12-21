"""Report writers: report.md (for people) and findings.json (for later measurement)."""
import json
import re
from datetime import datetime
from pathlib import Path

import combine
import evaluate
from llm import snippet_for_report

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
VERDICT_LABEL = {
    "REAL": "REAL",
    "VULNERABLE": "VULNERABLE (LLM discovery, no scanner finding)",
    "UNCERTAIN": "UNCERTAIN (check by hand)",
    "FALSE_POSITIVE": "FALSE POSITIVE",
    "NOT_REVIEWED": "NOT REVIEWED",
    "NON_APPLICATION": "NOT PART OF THE APPLICATION",
}


def _fence(code):
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    return "`" * max(3, longest + 1)


def _sort_key(item):
    rv = item["review"]
    return (SEVERITY_ORDER.get(rv.get("severity", "info"), 5), item["path"], item["line"])


MARKED_FALSE_TAG = "[marked false by a human, not counted]"


def is_marked_false(item):
    """True when --use-feedback matched this finding to a human "false" answer (combine.run sets it)."""
    return (item.get("feedback") or {}).get("answer") == "false"


def _finding_block(n, item, target):
    rv = item["review"]
    code = snippet_for_report(target, item["path"], item["line"])
    fence = _fence(code)
    tag = f" {MARKED_FALSE_TAG}" if is_marked_false(item) else ""
    lines = [
        f"### {n}. `{item['path']}` line {item['line']}{tag}",
        "",
        f"- **Verdict:** {VERDICT_LABEL.get(rv['verdict'], rv['verdict'])}",
    ]
    if rv["verdict"] == "NON_APPLICATION":
        role = item.get("file_role", {})
        lines.append(f"- **File role:** {role.get('role', '-')} (confidence: {role.get('confidence', '-')})")
    elif rv["verdict"] != "NOT_REVIEWED":
        lines.append(f"- **LLM severity / confidence:** {rv.get('severity', '-')} / {rv.get('confidence', '-')}")
        if rv.get("source") or rv.get("sink"):
            lines.append(f"- **Source → sink:** {rv.get('source', '-')} → {rv.get('sink', '-')}")
        if rv.get("sanitization") or rv.get("exploitable"):
            lines.append(f"- **Sanitization present:** {rv.get('sanitization', '-')}  |  "
                          f"**Exploitable:** {rv.get('exploitable', '-')}")
        if item.get("second_opinion"):
            so = item["second_opinion"]
            agree_word = "agreed" if so.get("agreed") else "DISAGREED"
            lines.append(f"- **Second opinion ({so['model']}):** first={so['first_verdict']}  "
                          f"second={so['second_verdict']}  ({agree_word})")
    lines += [
        f"- **Found by:** {', '.join(item['tools'])}",
        f"- **Rules:** {'; '.join(item['rules'])}",
        "",
        f"{fence}",
        code,
        f"{fence}",
        "",
    ]
    if rv.get("evidence"):
        lines.append(f"**Evidence:** `{rv['evidence']}`")
        lines.append("")
    if rv.get("note"):
        lines.append(f"**Note:** {rv['note']}")
        lines.append("")
    if rv.get("fix") and rv["verdict"] in ("REAL", "UNCERTAIN"):
        lines.append(f"**Suggested fix:** {rv['fix']}")
        lines.append("")
    return "\n".join(lines)


def compute_counts(items):
    counts = {"REAL": 0, "VULNERABLE": 0, "UNCERTAIN": 0, "FALSE_POSITIVE": 0, "NON_APPLICATION": 0, "NOT_REVIEWED": 0}
    for it in items:
        counts[it["review"]["verdict"]] = counts.get(it["review"]["verdict"], 0) + 1
    return counts


def _findings_payload(items, tool_results, meta, counts):
    return {
        "meta": meta,
        "counts": counts,
        "tools": [{"tool": r["tool"], "status": r["status"], "findings": len(r["findings"]),
                   "seconds": round(r["seconds"], 1), "notes": r["notes"]} for r in tool_results],
        "findings": items,
    }


def checkpoint(out_dir, items, tool_results, meta):
    """Write findings.json with whatever has been reviewed so far. Cheap enough to
    call after every single finding, so stopping (or a crash) mid-scan does not
    lose the work already done. Written atomically (tmp file + rename).
    """
    counts = compute_counts(items)
    payload = _findings_payload(items, tool_results, meta, counts)
    final = out_dir / "findings.json"
    final.parent.mkdir(parents=True, exist_ok=True)   # the output folder may have been removed during a long scan
    tmp = final.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False))
    tmp.replace(final)
    return counts


def build_final_result(items, counts, labels_path=None):
    """Summarize the run: which files are vulnerable (>=1 REAL finding), which files
    had the two models disagree, and (if labels_path exists) precision/recall
    against a hand-labeled answer key.
    """
    # findings a human marked false (--use-feedback) stay in the report but do not make a file vulnerable
    marked_false = [it for it in items if is_marked_false(it)]
    items = [it for it in items if not is_marked_false(it)]
    vulnerable_files = sorted({it["path"] for it in items
                               if it["review"]["verdict"] in evaluate.FOUND_VERDICTS})
    disagreements = sorted({
        it["path"] for it in items
        if it.get("second_opinion") and it["second_opinion"].get("agreed") is False
    })
    evaluation = None
    if labels_path and Path(labels_path).exists():
        try:
            labels = evaluate.load_labels(labels_path)
            evaluation = evaluate.compute(labels, items)
        except (OSError, ValueError, KeyError) as e:
            evaluation = {"error": str(e)}
    return {
        "counts": counts,
        "vulnerable_files": vulnerable_files,
        "disagreements": disagreements,
        "evaluation": evaluation,
        **({"marked_false_by_human": len(marked_false)} if marked_false else {}),
    }


def _final_result_md(fr):
    lines = ["## FINAL RESULT", "", "| Verdict | Count |", "|---|---|"]
    for k in ("REAL", "VULNERABLE", "UNCERTAIN", "FALSE_POSITIVE", "NON_APPLICATION", "NOT_REVIEWED"):
        lines.append(f"| {k} | {fr['counts'].get(k, 0)} |")
    lines.append("")

    lines.append(f"**Vulnerable files ({len(fr['vulnerable_files'])}, >=1 REAL or VULNERABLE finding):**")
    lines.append("")
    lines += [f"- `{p}`" for p in fr["vulnerable_files"]] or ["(none)"]
    lines.append("")
    if fr.get("marked_false_by_human"):
        lines.append(f"{fr['marked_false_by_human']} finding(s) {MARKED_FALSE_TAG} are left out of this list "
                     "(--use-feedback); they are still listed above.")
        lines.append("")

    lines.append(f"**Files where the two models disagreed ({len(fr['disagreements'])}):**")
    lines.append("")
    lines += [f"- `{p}`" for p in fr["disagreements"]] or ["(none)"]
    lines.append("")

    if fr["evaluation"] is not None:
        ev = fr["evaluation"]
        lines.append("**Evaluation against labels.json (file-level; null labels ignored):**")
        lines.append("")
        if "error" in ev:
            lines.append(f"- could not evaluate: {ev['error']}")
            lines.append("")
        else:
            if ev["partial_run"]:
                lines.append("- **WARNING: partial run, numbers not final** "
                              "(at least one labeled file has a finding that was never reviewed).")
            r, p = ev["recall"], ev["precision"]
            lines.append(f"- Recall (FOUND_REAL / vulnerable files; VULNERABLE counts as REAL): "
                          f"{r:.2f}" if r is not None else "- Recall: n/a")
            lines.append(f"- Precision (labeled-vulnerable files with REAL / all labeled files with REAL): "
                          f"{p:.2f}" if p is not None else "- Precision: n/a")
            lines.append(f"- Vulnerable files (labeled): {ev['vulnerable_files_total']}  |  "
                          f"Safe files (labeled): {ev['safe_files_total']}")
            lines.append("")
            for key in evaluate.OUTCOME_ORDER:
                files = ev["outcomes"][key]
                lines.append(f"- **{key}** ({evaluate.OUTCOME_DESC[key]}): {len(files)}")
                lines += [f"  - `{fp}`" for fp in files]
            lines.append("")
            if ev["ignored_paths"]:
                lines.append(f"- Findings on {len(ev['ignored_paths'])} file(s) with a null/missing "
                              "label were ignored.")
        lines.append("")
    return lines


def write_reports(out_dir, target, items, tool_results, meta, labels_path=None):
    counts = compute_counts(items)

    md = [
        "# SAST Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Date:** {meta['date']}",
        f"- **Tools requested:** {', '.join(meta['tools'])}",
        f"- **Model:** {meta['model'] if meta['llm'] else 'not used (--no-llm)'}",
        f"- **Total time:** {meta['seconds']:.0f}s",
        "",
        "## Summary",
        "",
        f"Unique findings after merging: **{len(items)}**",
        "",
        "| Verdict | Count |",
        "|---|---|",
        f"| REAL | {counts['REAL']} |",
        f"| VULNERABLE (LLM discovery, less reliable) | {counts['VULNERABLE']} |",
        f"| UNCERTAIN | {counts['UNCERTAIN']} |",
        f"| FALSE POSITIVE | {counts['FALSE_POSITIVE']} |",
        f"| NOT PART OF THE APPLICATION (attack/PoC, test, docs files) | {counts['NON_APPLICATION']} |",
        f"| NOT REVIEWED | {counts['NOT_REVIEWED']} |",
        "",
        "## Tool status",
        "",
        "| Tool | Status | Findings | Time |",
        "|---|---|---|---|",
    ]
    for r in tool_results:
        md.append(f"| {r['tool']} | {r['status']} | {len(r['findings'])} | {r['seconds']:.0f}s |")
    if not tool_results:
        md.append("| (none) | not run (--tools none) | 0 | 0s |")
    if meta.get("combine"):
        md += [""] + combine.render_md(meta["combine"])
    disc = meta.get("discovery")
    if disc:
        md += ["", "## LLM discovery", "",
               f"- Files read by the model: {disc['files']} ({disc['parts']} prompt part(s))",
               f"- Files skipped as not part of the application: {len(disc['skipped_non_app'])}",
               f"- Files where discovery FAILED (counted as nothing found): {len(disc['failed_files'])}"]
        md += [f"  - `{p}`" for p in disc["failed_files"]]
        md.append(f"- Settings: hide paths = {'on' if disc.get('hide_paths') else 'off'}, "
                  f"strip comments = {'on' if disc.get('strip_comments') else 'off'}")
        if disc.get("reason_first"):
            md.append("- Reason first: on. The model's reasoning for every file, also for files with no "
                      "bug listed, is in `reasoning.json` (it can be wrong)")
        if disc.get("hide_paths"):
            named = disc.get("files_with_real_name", {})
            md.append(f"- Prompts that still contain the real file name in the code: "
                      f"{disc.get('prompts_with_real_name', 0)} of {disc['parts']} "
                      f"({len(named)} file(s); the code was not changed)")
            md += [f"  - `{p}`: {', '.join(names)}" for p, names in sorted(named.items())]
        if disc.get("score_limit") is not None:
            below = disc["below_limit"]
            md.append(f"- Yes/no score: on, limit {disc['score_limit']:g}. Files not above the limit, so no "
                      f"full answer was asked: {len(below)} (a low score does not prove the file is safe)")
            md += [f"  - `{p}`: score {s:.2f}" for p, s in sorted(below.items(), key=lambda x: -x[1])]
            md.append(f"- Files where the score failed (normal full answer used): {len(disc['score_failed_files'])}")
            md += [f"  - `{p}`" for p in disc["score_failed_files"]]
    for w in meta.get("warnings", []):
        md.insert(8, f"> **Warning:** {w}")
        md.insert(9, "")
    if meta.get("remote"):
        md[2:2] = combine.remote_notice(meta["remote"])
    notes = [(r["tool"], n) for r in tool_results for n in r["notes"]]
    if notes:
        md += ["", "Notes:", ""]
        md += [f"- **{tool}:** {note}" for tool, note in notes]
    md += [
        "",
        "> The LLM can be wrong. UNCERTAIN means the model was unsure or failed. "
        "FALSE POSITIVE findings are listed at the end so you can audit them.",
        "",
    ]

    groups = [
        ("Real findings", lambda i: i["review"]["verdict"] == "REAL"),
        ("LLM discovery: vulnerable (found by the model alone, no scanner finding; less reliable)",
         lambda i: i["review"]["verdict"] == "VULNERABLE"),
        ("Uncertain findings", lambda i: i["review"]["verdict"] == "UNCERTAIN"),
        ("Not reviewed by the LLM", lambda i: i["review"]["verdict"] == "NOT_REVIEWED"),
        ("Dismissed as false positives", lambda i: i["review"]["verdict"] == "FALSE_POSITIVE"),
        ("Findings in files that are not part of the application (attack/PoC, test, docs files)",
         lambda i: i["review"]["verdict"] == "NON_APPLICATION"),
    ]
    n = 0
    for title, test in groups:
        chosen = sorted((i for i in items if test(i)), key=_sort_key)
        if not chosen:
            continue
        md += [f"## {title} ({len(chosen)})", ""]
        for item in chosen:
            n += 1
            md.append(_finding_block(n, item, target))

    final_result = build_final_result(items, counts, labels_path=labels_path)
    if meta.get("combine"):
        cb = meta["combine"]
        final_result["final_verdict"] = {"counts": cb["counts"],
                                         "files": {p: f["verdict"] for p, f in cb["files"].items()},
                                         "evaluation": cb["evaluation"]}
    md += _final_result_md(final_result)

    Path(out_dir).mkdir(parents=True, exist_ok=True)   # the output folder may have been removed during a long scan
    (out_dir / "report.md").write_text("\n".join(md) + "\n")

    payload = _findings_payload(items, tool_results, meta, counts)
    (out_dir / "findings.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False))
    (out_dir / "final_result.json").write_text(json.dumps(final_result, indent=2, ensure_ascii=False))
    return counts, final_result


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")
