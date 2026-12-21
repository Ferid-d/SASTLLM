"""combine.py: the final verdict per file (--combine). Pure script, no LLM, no Ollama.

Input: the merged findings of one run (scanner findings with the v1 LLM review, and LLM discovery
findings). Output: one verdict per file, notes from a protection check, and file-level
TP/FP/FN/TN against a labels file. No finding is ever deleted or changed. LLM text is never
used as a label: the verdict comes from where findings are, their lines, and the v1 verdict
the existing review step already stored.

Verdicts (a file gets the first one that applies):
  HIGH               a scanner finding and an LLM finding in the same file, lines within 5
  SCANNER_REAL       scanner finding only, v1 review says REAL
  REVIEW             LLM finding only, its evidence line exists in the file
  REVIEW_LOW         like REVIEW, but the protection check found an approved protection
  SCANNER_UNCERTAIN  scanner finding only, v1 review says UNCERTAIN or NOT_REVIEWED
  SCANNER_DISMISSED  scanner finding only, v1 review says FALSE_POSITIVE (not counted)
  CLEAN              nothing found
"""
import json
import re
from pathlib import Path

VERDICTS = ("HIGH", "SCANNER_REAL", "REVIEW", "REVIEW_LOW", "SCANNER_UNCERTAIN",
            "SCANNER_DISMISSED", "CLEAN")
VIEWS = {"a_high_only": ("HIGH",),
         "b_high_review_scanner_real": ("HIGH", "REVIEW", "SCANNER_REAL")}
LINE_DISTANCE = 5
PHP_SUFFIXES = (".php", ".inc", ".phtml")


# ---------------------------------------------------------------- protections file

def load_protections(path):
    """-> (eligible entries, other entries). Eligible = status "approved" and use_in_checks true."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    eligible = [e for e in data if e.get("status") == "approved" and e.get("use_in_checks") is True]
    others = [e for e in data if e not in eligible]
    return eligible, others


def _cwes(value):
    if isinstance(value, str):
        value = [value]
    return {f"CWE-{n}" for v in value or [] for n in re.findall(r"CWE-(\d+)", str(v), re.I)}


# ---------------------------------------------------------------- PHP text helpers

SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"}
VAR = re.compile(r"\$[A-Za-z_]\w*")
ASSIGN = re.compile(r"^\s*(\$[A-Za-z_]\w*)\s*(\.?=)(?!=)\s*(.*?)\s*;?\s*$")


def _mask(text):
    """Single-quoted strings become spaces (same length), so indexes stay valid. A ' inside a
    double-quoted string is ordinary text: "... '$id'" keeps its variable."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(text[i:j] if c == '"' else " " * (j - i))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _balanced_end(text, open_idx):
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _operand_end(text, pos):
    """End of the operand a cast applies to: (...), $var[..]->x, or name(...)."""
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text):
        return None
    if text[pos] == "(":
        return _balanced_end(text, pos)
    m = re.compile(r"\$[A-Za-z_]\w*(?:\[[^\]]*\]|->\w+)*").match(text, pos)
    if m:
        return m.end()
    m = re.compile(r"[A-Za-z_]\w*\s*\(").match(text, pos)
    return _balanced_end(text, m.end() - 1) if m else None


def build_matchers(entries, cwes, path):
    """Approved entries whose CWE matches -> [(name, compiled regex, kind)]."""
    out = []
    for e in entries:
        if not (_cwes(e.get("cwe")) & cwes):
            continue
        f = e.get("function", "")
        cast = re.fullmatch(r"\((\w+)\) cast", f)
        if cast:
            types = {"int": "int|integer", "float": "float|double|real"}.get(cast.group(1))
            if types:
                out.append((f, re.compile(r"\(\s*(?:%s)\s*\)" % types, re.I), "cast"))
        elif f == "Blade {{ }}":
            if path.endswith(".blade.php"):
                out.append((f, re.compile(r"\{\{(?!!).*?\}\}"), "blade"))
        elif f in ("PDOStatement::bindParam", "PDOStatement::bindValue"):
            out.append((f, re.compile(r"->\s*%s\s*\(" % f.split("::")[1]), "call"))
        elif f == "PDOStatement::execute(params)":
            out.append((f, re.compile(r"->\s*execute\s*\((?=\s*(?:\[|array\s*\())"), "call"))
        elif f == "mysqli_prepare+bind_param":
            out.append((f, re.compile(r"(?<![\w$])(?:mysqli_stmt_)?bind_param\s*\(|->\s*bind_param\s*\("), "call"))
        elif re.fullmatch(r"[A-Za-z_]\w*", f):
            out.append((f, re.compile(r"(?<![\w$>:])%s\s*\(" % re.escape(f)), "call"))
        # anything else (for example PDO::prepare, which only works through its bind calls): no matcher
    return out


def _spans(text, matchers):
    """Outermost protected spans: [(start, end, name)]."""
    found = []
    for name, rx, kind in matchers:
        for m in rx.finditer(text):
            if kind == "blade":
                end = m.end()
            elif kind == "cast":
                end = _operand_end(text, m.end())
            else:
                end = _balanced_end(text, m.end() - 1)
            if end:
                found.append((m.start(), end, name))
    found.sort(key=lambda s: (s[0], -s[1]))
    outer, last_end = [], -1
    for s in found:
        if s[0] >= last_end:
            outer.append(s)
            last_end = s[1]
    return outer


def _tainted(text, status):
    return [v for v in VAR.findall(text) if v in SUPERGLOBALS or status.get(v) == "tainted"]


def _analyze(text, status, matchers):
    """-> (names of protections used on input, tainted tokens left outside them, protected variables used)."""
    text = _mask(text)
    spans = _spans(text, matchers)
    good, rest = [], list(text)
    for s, e, name in spans:
        if _tainted(text[s:e], status):
            good.append(name)
        for i in range(s, e):
            rest[i] = " "
    rest = "".join(rest)
    bad = _tainted(rest, status)
    kept = [(v, status[v][1]) for v in VAR.findall(rest) if isinstance(status.get(v), tuple)]
    return good, bad, kept


BINDING_NAMES = {"PDO::prepare", "PDOStatement::bindParam", "PDOStatement::bindValue",
                 "PDOStatement::execute(params)", "mysqli_prepare+bind_param"}
_PREPARE = re.compile(r"(?<![\w$])mysqli_prepare\s*\(|->\s*prepare\s*\(")


def _split_args(text):
    """Top-level comma split of the text inside a call's parentheses."""
    args, depth, cur = [], 0, ""
    for c in text:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append(cur)
            cur = ""
        else:
            cur += c
    args.append(cur)
    return [a.strip() for a in args]


def sql_string_is_constant(lines, func, sink_line):
    """Binding only protects when the SQL text has no variable: no interpolation ("... $x") and no
    concatenation ('...' . $x) in any prepare() / mysqli_prepare() call from the start of the function to
    the flagged line. A variable holding the SQL is followed to its assignments. -> (ok, reason)."""
    first = func if func is not None else 0
    scope = lines[first:sink_line]
    calls = 0
    for line in scope:
        if re.match(r"\s*(//|#|\*|/\*)", line):
            continue
        text = _mask(line)
        for m in _PREPARE.finditer(text):
            end = _balanced_end(text, m.end() - 1)
            if end is None:
                return False, "a prepare() call is not on one line, so its SQL text was not checked"
            args = _split_args(text[m.end():end - 1])
            sql = args[1] if m.group().startswith("mysqli_prepare") and len(args) > 1 else args[0]
            calls += 1
            if re.fullmatch(r"\$[A-Za-z_]\w*", sql):
                found = False
                for other in scope:
                    am = ASSIGN.match(_mask(other))
                    if am and am.group(1) == sql:
                        found = True
                        if VAR.search(am.group(3)):
                            return False, f"the SQL text in {sql} contains a variable ({other.strip()[:60]})"
                if not found:
                    return False, f"the SQL text in {sql} was not assigned in this function"
            elif VAR.search(sql):
                return False, f"the SQL text passed to prepare() contains a variable ({sql[:60]})"
    if not calls:
        return False, "no prepare() call found before the flagged line, so the SQL text was not checked"
    return True, ""


def check_protection(lines, sink_line, cwe_list, path, eligible, others):
    """Does the flagged line use only protected input? Pure text check.
    Returns {"applies", "lowered", "protection", "variables", "notes"}. Only PHP is checked."""
    res = {"applies": False, "lowered": False, "protection": "", "variables": [], "notes": []}
    if not path.lower().endswith(PHP_SUFFIXES):
        res["notes"].append("protection check: PHP files only, not done")
        return res
    if not 1 <= sink_line <= len(lines):
        res["notes"].append("protection check: line is outside the file, not done")
        return res
    cwes = _cwes(cwe_list)
    matchers = build_matchers(eligible, cwes, path)
    sink = lines[sink_line - 1]
    # scope = from the nearest "function" line above the sink (its parameters count as untrusted input)
    func = None
    for i in range(sink_line - 1, -1, -1):
        if re.search(r"\bfunction\b", lines[i]):
            func = i
            break
    start = func if func is not None else 0
    status = {}
    if func is not None:
        sig = lines[func]
        sig = sig[sig.find("(") + 1:] if "(" in sig else ""
        for v in VAR.findall(sig):
            status[v] = "tainted"
    for i in range(func + 1 if func is not None else 0, sink_line - 1):
        line = lines[i]
        if re.match(r"\s*(//|#|\*|/\*)", line):
            continue
        m = ASSIGN.match(_mask(line))
        if not m:
            continue
        var, op, rhs = m.groups()
        good, bad, kept = _analyze(rhs, status, matchers)
        old = status.get(var)
        if bad:
            status[var] = "tainted"
        elif op == ".=":
            if old != "tainted" and (good or kept) and old is None:
                status[var] = ("protected", (good or [k[1] for k in kept])[0])
        elif good:
            status[var] = ("protected", good[0])
        elif kept:
            status[var] = ("protected", kept[0][1])
        else:
            status[var] = "clean"
    good, bad, kept = _analyze(sink, status, matchers)
    names = sorted(set(good) | {k[1] for k in kept})
    masked = _mask(sink)
    inside = [v for s_, e_, _ in _spans(masked, matchers) for v in _tainted(masked[s_:e_], status)]
    res["variables"] = sorted(set(bad) | {k[0] for k in kept} | set(inside))
    if bad:
        res["notes"].append(f"protection check: input still used without protection on line {sink_line}: "
                            + ", ".join(sorted(set(bad))))
    elif not names:
        if matchers and not _tainted(_mask(sink), status):
            res["notes"].append("protection check: no input found on the flagged line, nothing to lower")
        else:
            res["notes"].append("protection check: no approved protection on the flagged variable "
                                "(assigned from it or passed through it) before the sink")
    else:
        binding = sorted(set(names) & (BINDING_NAMES | {e["function"] for e in eligible if e.get("kind") == "binding"}))
        ok, why = sql_string_is_constant(lines, func, sink_line) if binding else (True, "")
        if ok:
            res["applies"] = True
            res["lowered"] = True
            res["protection"] = ", ".join(names)
        else:
            res["notes"].append(f"protection check: {', '.join(binding)} not counted: {why}")
    # notes only: protections that appear in the scope but did not count
    scope = "\n".join(lines[start:sink_line])
    for e in list(eligible) + list(others):
        f = e.get("function", "")
        if not re.fullmatch(r"[A-Za-z_]\w*", f) or not re.search(r"(?<![\w$>:])%s\s*\(" % re.escape(f), scope):
            continue
        if f in names:
            continue
        if e in others:
            why = f"entry is {e.get('status', 'unknown')}/not used in checks"
        elif not (_cwes(e.get("cwe")) & cwes):
            why = "entry does not cover this CWE"
        else:
            why = "not on the flagged variable"
        res["notes"].append(f"protection check: {f}() appears before the sink, not counted ({why})")
    return res


# ---------------------------------------------------------------- the verdict

def _is_llm(it):
    return it.get("origin") == "discovery"


def _squeeze(text):
    return re.sub(r"[\s'\"`]", "", text)


def evidence_in_file(it, lines):
    """The LLM finding's evidence line must exist in the file (same test as discovery, whitespace
    and quotes ignored), or discovery already marked it as an approximate match."""
    ev = (it["review"].get("evidence") or "").strip().splitlines()
    if not ev:
        return False
    want = _squeeze(ev[0])
    if want and any(want in _squeeze(l) for l in lines):
        return True
    return "approximately" in (it["review"].get("note") or "")


def _short(text, n=110):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 3] + "..."


def classify_file(path, items, lines, eligible=(), others=(), v2=None):
    """-> dict for one file: verdict, source, line, evidence, notes, findings (ids and roles).
    v2: a protect_v2.Context (--protect-v2) or None. It is only asked about LLM-only findings."""
    scan, llm_items, notes = [], [], []
    for it in items:
        v = it["review"]["verdict"]
        if _is_llm(it):
            if v == "VULNERABLE" and evidence_in_file(it, lines):
                llm_items.append(it)
            elif v == "VULNERABLE":
                notes.append(f"LLM finding on line {it['line']} ignored: its evidence line is not in the file")
            else:
                notes.append(f"LLM finding on line {it['line']} is {v} (not counted)")
        elif v == "NON_APPLICATION":
            notes.append(f"scanner finding on line {it['line']} is in a non-application file (not counted)")
        else:
            scan.append(it)
    paired_llm, paired_scan = set(), set()
    for l in llm_items:
        for s in scan:
            if abs(l["line"] - s["line"]) <= LINE_DISTANCE:
                paired_llm.add(l["id"])
                paired_scan.add(s["id"])
    llm_only = [l for l in llm_items if l["id"] not in paired_llm]
    scan_only = [s for s in scan if s["id"] not in paired_scan]
    # protection check on every LLM finding (notes); it lowers LLM-only findings only
    checks = {}
    for l in llm_items:
        c = check_protection(lines, l["line"], l.get("cwe") or [], path, eligible, others)
        if v2 is not None and not c["lowered"] and l["id"] not in paired_llm:
            r2 = v2.recheck(l, path, lines)
            c["notes"] += [f"protect-v2: {x}" for x in r2["notes"]]
            if r2["lowered"]:
                c.update(applies=True, lowered=True, protection=r2["protection"], protect_v2=r2["fix"])
                c["notes"].append(f"protect-v2: lowered by fix '{r2['fix']}' ({r2['protection']})")
        l["protection_check"] = c
        checks[l["id"]] = c
        notes += [f"line {l['line']}: {n}" for n in c["notes"]]
    review_low = [l for l in llm_only if checks[l["id"]]["lowered"]]
    review = [l for l in llm_only if not checks[l["id"]]["lowered"]]

    def tools(its):
        return sorted({t for i in its for t in i["tools"] if t != "llm-discovery"})
    kind = None
    if paired_llm:
        kind, pick = "HIGH", [l for l in llm_items if l["id"] in paired_llm][0]
        src = " + ".join(tools([s for s in scan if s["id"] in paired_scan]) + ["LLM"])
    elif any(s["review"]["verdict"] == "REAL" for s in scan_only):
        kind = "SCANNER_REAL"
        pick = [s for s in scan_only if s["review"]["verdict"] == "REAL"][0]
        src = " + ".join(tools([pick]))
    elif review:
        kind, pick, src = "REVIEW", review[0], "LLM"
    elif review_low:
        kind, pick, src = "REVIEW_LOW", review_low[0], "LLM"
    elif any(s["review"]["verdict"] in ("UNCERTAIN", "NOT_REVIEWED") for s in scan_only):
        kind = "SCANNER_UNCERTAIN"
        pick = [s for s in scan_only if s["review"]["verdict"] in ("UNCERTAIN", "NOT_REVIEWED")][0]
        src = " + ".join(tools([pick]))
    elif scan_only:
        kind, pick = "SCANNER_DISMISSED", scan_only[0]
        src = " + ".join(tools([pick]))
    else:
        return {"verdict": "CLEAN", "source": "", "line": None, "evidence": "", "notes": notes, "findings": []}
    if _is_llm(pick):
        evidence = pick["review"].get("evidence") or ""
    else:
        evidence = pick["review"].get("evidence") or (pick["messages"][0] if pick.get("messages") else "")
    if kind == "REVIEW_LOW":
        c = checks[pick["id"]]
        notes.append(f"lowered to REVIEW_LOW: approved protection {c['protection']} on "
                     + ", ".join(c["variables"] or ["the flagged input"]))
    found = [{"id": i["id"], "line": i["line"], "from": "LLM" if _is_llm(i) else "scanner",
              "verdict": i["review"]["verdict"]} for i in llm_items + scan]
    return {"verdict": kind, "source": src, "line": pick["line"], "evidence": _short(evidence),
            "notes": notes, "findings": found}


def evaluate_views(files, labels):
    """File-level TP/FP/FN/TN for each view. labels: path -> True/False/None (None is ignored)."""
    out = {}
    for name, counted in VIEWS.items():
        tp = fp = fn = tn = 0
        for path, lab in labels.items():
            if lab is None:
                continue
            flagged = files.get(path, {}).get("verdict", "CLEAN") in counted
            if lab and flagged:
                tp += 1
            elif lab:
                fn += 1
            elif flagged:
                fp += 1
            else:
                tn += 1
        out[name] = {"counts_as_vulnerable": list(counted), "TP": tp, "FP": fp, "FN": fn, "TN": tn,
                     "precision": tp / (tp + fp) if tp + fp else None,
                     "recall": tp / (tp + fn) if tp + fn else None}
    return out


def run(items, target, universe, labels=None, protections_path=None, below_limit=None, protect_v2=False,
        feedback=None):
    """items: all findings of the run. universe: every file path to give a verdict (read by
    discovery, or with a finding, or labeled). Returns the dict stored in meta["combine"]."""
    target = Path(target)
    eligible, others, warning = [], [], ""
    if protections_path and Path(protections_path).exists():
        try:
            eligible, others = load_protections(protections_path)
        except (OSError, ValueError) as e:
            warning = f"protections file could not be read ({e}); the protection check only adds notes"
    else:
        warning = "no protections file found; the protection check is off"
    v2 = None
    if protect_v2:
        if eligible:
            import protect_v2 as _p2
            v2 = _p2.Context(target, eligible, others)
        else:
            warning = (warning + "; " if warning else "") + "--protect-v2 needs a protections file with approved entries; it is off"
    by_path = {}
    for it in items:
        by_path.setdefault(it["path"], []).append(it)
    # --use-feedback: findings that a human marked false (same key) are taken out of the verdict
    # calculation. They are never deleted: they stay in items, with it["feedback"] set.
    marked, fb_conflicts = {}, 0
    if feedback is not None:
        for path, its in list(by_path.items()):
            keep = []
            for it in its:
                m = feedback.match(target, it)
                if m and m[0] == "false":
                    it["feedback"] = {"answer": "false", "date": m[1].get("time", "")}
                    marked.setdefault(path, []).append(it)
                    continue
                if m and m[0] == "conflict":
                    it["feedback"] = {"answer": "conflict", "date": ""}
                    fb_conflicts += 1
                keep.append(it)
            by_path[path] = keep
    files = {}
    for path in sorted(set(universe) | set(by_path)):
        try:
            lines = (target / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        files[path] = classify_file(path, by_path.get(path, []), lines, eligible, others, v2)
        seen_notes = set()   # several findings (scanner + LLM) on one line give one note
        for it in marked.get(path, []):
            note = (f"line {it['line']}: marked false by a human on {it['feedback']['date']} "
                    "(feedback); not counted")
            if note not in seen_notes:
                seen_notes.add(note)
                files[path]["notes"].append(note)
        if marked.get(path) and files[path]["verdict"] == "CLEAN":
            first = marked[path][0]
            files[path] = {"verdict": "KNOWN_FALSE", "source": "human feedback", "line": first["line"],
                           "evidence": _short((first.get("review") or {}).get("evidence") or ""),
                           "notes": files[path]["notes"],
                           "findings": [{"id": i["id"], "line": i["line"], "from": "LLM" if _is_llm(i) else "scanner",
                                         "verdict": i["review"]["verdict"]} for i in marked[path]]}
        if files[path]["verdict"] == "CLEAN" and below_limit and path in below_limit:
            files[path]["notes"].append(f"yes/no score {below_limit[path]:.2f} was below the limit "
                                        "(a low score does not prove the file is safe)")
    counts = {v: 0 for v in VERDICTS}
    if feedback is not None:
        counts["KNOWN_FALSE"] = 0   # only present when --use-feedback is on, so other runs are unchanged
    for f in files.values():
        counts[f["verdict"]] += 1
    result = {"counts": counts, "files": files, "warning": warning,
              "protections": {"eligible": len(eligible), "not_used": len(others)}}
    if protect_v2:
        result["protect_v2"] = v2 is not None
    if feedback is not None:
        result["feedback"] = {"records": len(feedback), "lowered_findings": sum(len(v) for v in marked.values()),
                              "conflicts": fb_conflicts}
    result["evaluation"] = evaluate_views(files, labels) if labels else None
    return result


def verdict_line(counts):
    """Terminal "Final verdict:" text. KNOWN_FALSE is appended only when --use-feedback put it in counts."""
    vs = list(VERDICTS) + (["KNOWN_FALSE"] if "KNOWN_FALSE" in counts else [])
    return " | ".join(f"{v} {counts[v]}" for v in vs)


# ---------------------------------------------------------------- replay (--from-run)

def replay(run_dir, target, labels_path=None, protections_path=None, protect_v2=False, out_dir=None, feedback=None):
    """Recompute the verdicts of a stored run. Reads only <run_dir>/findings.json (no scanner, no LLM, no
    Ollama). The protection_check blocks of the old run are dropped and made again. If out_dir is given,
    writes combine_replay.json, findings_replay.json and report_replay.md there. -> the combine result."""
    import copy
    import evaluate
    data = json.loads((Path(run_dir) / "findings.json").read_text(encoding="utf-8"))
    items = copy.deepcopy(data["findings"])
    for it in items:
        it.pop("protection_check", None)
        it.pop("feedback", None)
    disc = (data.get("meta") or {}).get("discovery") or {}
    labels = None
    if labels_path and Path(labels_path).exists():
        labels = evaluate.load_labels(labels_path)
    universe = set(disc.get("read_files", [])) | {p for p, v in (labels or {}).items() if v is not None}
    res = run(items, target, universe, labels=labels, protections_path=protections_path,
              below_limit=disc.get("below_limit"), protect_v2=protect_v2, feedback=feedback)
    if out_dir:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "combine_replay.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        remote = (data.get("meta") or {}).get("remote")  # a stored remote run stays marked as one
        kept = {"meta": {"remote": remote}} if remote else {}
        (out / "findings_replay.json").write_text(json.dumps({**kept, "findings": items}, indent=2, ensure_ascii=False), encoding="utf-8")
        notice = remote_notice(remote) if remote else []
        (out / "report_replay.md").write_text("\n".join(notice + render_md(res)) + "\n", encoding="utf-8")
    return res


# ---------------------------------------------------------------- report

def remote_notice(remote):
    """The lines at the top of a report whose run used a remote model (meta["remote"])."""
    clean = lambda v: str(v).replace("`", "'").replace("\n", " ")
    lines = [f"> **REMOTE MODE:** source code was sent to an external model provider "
             f"(`{clean(remote.get('provider'))}`, `{clean(remote.get('host'))}`, "
             f"model `{clean(remote.get('model'))}`).",
             f"> {remote.get('masked_values', 0)} value(s) found by Gitleaks were masked. "
             f"{remote.get('requests', 0)} request(s), {remote.get('fallback_answers', 0)} answered by a "
             "fallback model. No yes/no score is used in remote mode.",
             "> Accuracy with this model is **not measured**: the published numbers are for the local model only.", ""]
    unread, open_findings = remote.get("files_not_read") or [], remote.get("findings_not_reviewed") or 0
    if remote.get("stopped") or unread or open_findings:
        lines += [f"> **INCOMPLETE:** {len(unread)} file(s) were not read by the model and {open_findings} "
                  "scanner finding(s) were not reviewed. **CLEAN means nothing for a file listed here.**"]
        if remote.get("stopped"):
            lines.append(f"> The scan stopped early: {clean(remote['stopped'])}")
        lines += [f"> - `{clean(p)}`" for p in unread]
        lines.append("")
    return lines

def render_md(res):
    md = ["## FINAL VERDICT", "",
          "One verdict per file, made by a script from the scanner findings, the LLM discovery findings and "
          "the v1 review (see RESULTS.md). Nothing was deleted: every finding is still listed below.", ""]
    if res.get("warning"):
        md += [f"> **Warning:** {res['warning']}", ""]
    md += ["| Verdict | Files |", "|---|---|"] + [f"| {v} | {n} |" for v, n in res["counts"].items()] + [""]
    rows = [(p, f) for p, f in res["files"].items() if f["verdict"] != "CLEAN"]
    order = {v: i for i, v in enumerate(VERDICTS + ("KNOWN_FALSE",))}
    rows.sort(key=lambda r: (order[r[1]["verdict"]], r[0]))
    if rows:
        md += ["| File | Verdict | Source | Line | Evidence |", "|---|---|---|---|---|"]
        for p, f in rows:
            ev = f["evidence"].replace("|", "\\|").replace("`", "'")
            md.append(f"| `{p}` | {f['verdict']} | {f['source']} | {f['line']} | `{ev}` |")
        md.append("")
    notes = [(p, n) for p, f in res["files"].items() for n in f["notes"]]
    if notes:
        md += ["Notes:", ""] + [f"- `{p}`: {n}" for p, n in notes] + [""]
    md.append("SCANNER_DISMISSED, SCANNER_UNCERTAIN, REVIEW_LOW and CLEAN files are not counted as vulnerable.")
    if "KNOWN_FALSE" in res["counts"]:
        md.append("KNOWN_FALSE: every finding in the file matches a pattern that a human marked false (--use-feedback). "
                  "Not counted, nothing deleted.")
    md.append("")
    ev = res.get("evaluation")
    if ev:
        md += ["File-level result against the labels (labeled files only; a labeled file that was not read "
               "counts as CLEAN):", "", "| View | TP | FP | FN | TN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
        for name, e in ev.items():
            fmt = lambda x: "n/a" if x is None else f"{x:.2f}"
            md.append(f"| {name} ({'+'.join(e['counts_as_vulnerable'])}) | {e['TP']} | {e['FP']} | {e['FN']} | "
                      f"{e['TN']} | {fmt(e['precision'])} | {fmt(e['recall'])} |")
        md.append("")
    return md
