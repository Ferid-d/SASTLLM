"""protect_v2.py: extra protection checks for --combine, switched on with --protect-v2 (default off).

Pure script, no LLM, no Ollama. It only runs on LLM-only findings that the normal protection check did
not lower, so it can only move a file from REVIEW to REVIEW_LOW. HIGH and scanner findings are never
touched, and no finding is deleted or changed (the result is stored in the finding's protection_check).

Four fixes (see RESULTS.md):
  1. The check judges the REAL line of the file, never the model's quote. A line counts as protected only
     if EVERY variable on it is inside an approved protection (not only superglobals).
  2. Wrapper resolution: a function in the scanned project whose body is only `return <approved
     protection>($param, constants...);` counts as that protection (for the same CWEs). Unclear -> a note,
     not counted.
  3. Query build: for sprintf and string concatenation, the finding is lowered only if EVERY argument is an
     approved protection, an int cast, a %d/%u placeholder, or a constant. One raw argument keeps the
     finding. Escape functions that are not approved (for example the old mysql escape function) stay
     not approved.
  4. Redirect: for an open-redirect claim (CWE-601), a Location value that starts with a constant path
     (/path or ../path, resolved from literals and class constants of the project) can be lowered; a value
     that starts with input cannot.
"""
import re
from pathlib import Path

import combine

SKIP_DIRS = {".git", "node_modules", "vendor"}
MAX_FILES = 5000
MAX_BYTES = 500_000
VAR = combine.VAR


# ---------------------------------------------------------------- text helpers

def _spaces(text):
    return re.sub(r"[^\n]", " ", text)


def php_only(text):
    """Same text, but everything outside PHP code (HTML between ?> and <?php) is blanked, so an apostrophe
    in HTML cannot start a fake string. Newlines and positions are kept."""
    out, i, n, php = [], 0, len(text), False
    open_tag = re.compile(r"<\?(?:php|=)?")
    while i < n:
        if not php:
            m = open_tag.search(text, i)
            if not m:
                out.append(_spaces(text[i:]))
                break
            out.append(_spaces(text[i:m.start()]) + " " * len(m.group(0)))
            i, php = m.end(), True
        else:
            j = i
            while j < n:
                c = text[j]
                if text.startswith("?>", j):
                    break
                if c in "'\"":
                    k = j + 1
                    while k < n and text[k] != c:
                        k += 2 if text[k] == "\\" else 1
                    j = k + 1
                elif c == "#" or text.startswith("//", j):
                    k = j
                    while k < n and text[k] != "\n" and not text.startswith("?>", k):
                        k += 1
                    j = k
                elif text.startswith("/*", j):
                    k = text.find("*/", j + 2)
                    j = n if k < 0 else k + 2
                else:
                    j += 1
            out.append(text[i:min(j, n)])
            if j < n:
                out.append("  ")
                i, php = j + 2, False
            else:
                i = n
    return "".join(out)


_LEX = re.compile(r"/\*.*?\*/|//[^\n]*|#[^\n]*|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", re.S)
_STR = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", re.S)


def code_mask(text):
    """Comments and string contents blanked (same length). Input should come from php_only()."""
    return _LEX.sub(lambda m: _spaces(m.group(0)), text)


def blank_strings(text):
    return _STR.sub(lambda m: m.group(0)[0] + _spaces(m.group(0)[1:-1]) + m.group(0)[0], text)


def _brace_end(masked, open_idx):
    depth = 0
    for i in range(open_idx, len(masked)):
        if masked[i] == "{":
            depth += 1
        elif masked[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def bal_end(text, open_idx):
    """End of the balanced (...) that opens at open_idx, ignoring brackets inside quoted strings."""
    return combine._balanced_end(blank_strings(text), open_idx)


def split_args(text):
    """Top-level comma split that ignores commas and brackets inside quoted strings."""
    blanked = blank_strings(text)
    args, depth, start = [], 0, 0
    for i, c in enumerate(blanked):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            args.append(text[start:i].strip())
            start = i + 1
    args.append(text[start:].strip())
    return args


def split_concat(expr):
    """Top-level split of an expression at the `.` concatenation operator."""
    parts, cur, i, depth = [], "", 0, 0
    while i < len(expr):
        c = expr[i]
        if c in "'\"":
            j = i + 1
            while j < len(expr) and expr[j] != c:
                j += 2 if expr[j] == "\\" else 1
            cur += expr[i:j + 1]
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "." and depth == 0 and not (i > 0 and expr[i - 1].isdigit() and i + 1 < len(expr) and expr[i + 1].isdigit()):
            parts.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    parts.append(cur.strip())
    return parts


def literal_value(op):
    """-> (text, complete) for a quoted string. A double-quoted string with a variable inside is
    (text before the variable, False). Not a string -> None."""
    op = op.strip()
    if len(op) >= 2 and op[0] == "'" and op[-1] == "'":
        return op[1:-1].replace("\\'", "'").replace("\\\\", "\\"), True
    if len(op) >= 2 and op[0] == '"' and op[-1] == '"':
        inner = op[1:-1]
        m = re.search(r"(?<!\\)\$[A-Za-z_]|\{\$", inner)
        if m:
            return inner[:m.start()], False
        return inner, True
    return None


# ---------------------------------------------------------------- the project index (wrappers, constants, redirects)

class Index:
    def __init__(self, target, protect_names):
        self.funcs = {}        # name -> [(file, params, body)]
        self.consts = {}       # "Class::$NAME" / "Class::NAME" -> string, or None if not sure
        self.redirect = {}     # function name -> index of the parameter that ends up in the Location header
        self.wrapper_entries = []
        self.not_wrapper = {}  # function name -> reason
        self.files = 0
        texts = []
        root = Path(target)
        if root.is_dir():
            for p in sorted(root.rglob("*")):
                if self.files >= MAX_FILES:
                    break
                if p.suffix.lower() not in combine.PHP_SUFFIXES or any(x in SKIP_DIRS for x in p.parts):
                    continue
                try:
                    if p.stat().st_size > MAX_BYTES:
                        continue
                    texts.append((p, p.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
                self.files += 1
        for p, text in texts:
            self._read_file(p, text)
        self._reassigned(texts)
        self._find_wrappers(protect_names)

    def _read_file(self, p, text):
        code = php_only(text)
        masked = code_mask(code)
        for m in re.finditer(r"\bfunction\s+&?\s*([A-Za-z_]\w*)\s*\(", masked):
            po = m.end() - 1
            pe = combine._balanced_end(masked, po)
            if pe is None:
                continue
            j = pe
            while j < len(masked) and masked[j] not in "{;":
                j += 1
            if j >= len(masked) or masked[j] == ";":
                continue
            be = _brace_end(masked, j)
            if be is None:
                continue
            self.funcs.setdefault(m.group(1), []).append(
                (str(p), VAR.findall(masked[po:pe]), code[j + 1:be - 1], masked[j + 1:be - 1]))
        nocomment = _LEX.sub(lambda m: m.group(0) if m.group(0)[0] in "'\"" else _spaces(m.group(0)), code)
        classes = [(m.start(), m.group(1)) for m in re.finditer(r"\bclass\s+([A-Za-z_]\w*)", masked)]
        lit = r"('(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\$])*\")"
        decls = [(m.start(), "$" + m.group(1), m.group(2)) for m in re.finditer(
            r"(?:\bstatic\s+(?:public\s+|protected\s+|private\s+)?|\b(?:public|protected|private)\s+static\s+)\$([A-Za-z_]\w*)\s*=\s*" + lit + r"\s*;", nocomment)]
        decls += [(m.start(), m.group(1), m.group(2)) for m in re.finditer(r"\bconst\s+([A-Za-z_]\w*)\s*=\s*" + lit + r"\s*;", nocomment)]
        for pos, name, raw in decls:
            owner = [c for s, c in classes if s <= pos]
            if not owner:
                continue
            key = f"{owner[-1]}::{name}"
            val = literal_value(raw)
            value = val[0] if val and val[1] else None
            self.consts[key] = None if key in self.consts and self.consts[key] != value else value

    def _reassigned(self, texts):
        for p, text in texts:
            masked = code_mask(php_only(text))
            for m in re.finditer(r"([A-Za-z_]\w*)::(\$[A-Za-z_]\w*)\s*(?:\.|\+|-)?=(?!=)", masked):
                key = f"{m.group(1)}::{m.group(2)}"
                if key in self.consts:
                    self.consts[key] = None

    def _find_wrappers(self, protect):
        for name, defs in self.funcs.items():
            if len(defs) > 1:
                self.not_wrapper[name] = "the function is defined more than once in the project"
                continue
            _file, params, body, bmask = defs[0]
            # redirect function: header("Location: ..." . or {$param}) with a parameter in it
            hm = re.search(r"(?<![\w$>:])header\s*\(", bmask)
            if hm:
                end = combine._balanced_end(bmask, hm.end() - 1)
                if end:
                    first = split_args(body[hm.end():end - 1])[0]
                    if re.match(r"""^["']\s*Location\s*:""", first, re.I):
                        for k, prm in enumerate(params):
                            if prm in first:
                                self.redirect[name] = k
                                break
            entry, why = self._wrapper(params, body, bmask, protect)
            if entry:
                self.wrapper_entries.append({"function": name, "cwe": entry["cwe"], "status": "approved",
                                             "use_in_checks": True, "kind": "transform", "wrapper_of": entry["function"]})
            else:
                self.not_wrapper[name] = why

    @staticmethod
    def _wrapper(params, body, bmask, protect):
        lead = len(bmask) - len(bmask.lstrip())
        b = bmask.strip()
        m = re.match(r"return\s+([A-Za-z_]\w*)\s*\(", b)
        if not m:
            return None, "the body is not a single `return call(...);`"
        op = m.end() - 1
        end = combine._balanced_end(b, op)
        if end is None or b[end:].strip() != ";":
            return None, "the body does more than one call"
        name = m.group(1)
        if name not in protect:
            return None, f"it calls {name}(), which is not an approved protection"
        orig = body[lead:lead + len(b)]
        args = split_args(orig[op + 1:end - 1])
        if not args or args[0] not in params:
            return None, "the first argument of the protection is not the function's own parameter"
        const = re.compile(r"""^(?:[A-Z_][A-Z0-9_]*(?:\s*\|\s*[A-Z_][A-Z0-9_]*)*|'[^'$]*'|"[^"$]*"|-?\d+)$""")
        if not all(const.match(a) for a in args[1:]):
            return None, "an extra argument of the protection is not a constant"
        return protect[name], ""

    def const_value(self, op):
        """Value of a constant operand: quoted string (text, complete), or Class::$NAME / Class::NAME."""
        lit = literal_value(op)
        if lit:
            return lit
        if re.fullmatch(r"-?\d+", op.strip()):
            return op.strip(), True
        m = re.fullmatch(r"([A-Za-z_]\w*)::(\$?[A-Za-z_]\w*)", op.strip())
        if m:
            v = self.consts.get(f"{m.group(1)}::{m.group(2)}")
            return (v, True) if v is not None else None
        return None


# ---------------------------------------------------------------- fix 1: the real line

def real_line_number(it, lines):
    n = it["line"]
    ev = (it["review"].get("evidence") or "").strip().splitlines()
    want = combine._squeeze(ev[0]) if ev else ""
    if not want or not 1 <= n <= len(lines):
        return n, ""
    if want in combine._squeeze(lines[n - 1]):
        return n, ""
    for d in (1, 2, 3):
        for m in (n - d, n + d):
            if 1 <= m <= len(lines) and want in combine._squeeze(lines[m - 1]):
                return m, f"the model's quote is on line {m}, not {n}; line {m} of the file is used"
    return n, f"the model's quote is not on line {n}; the real line {n} of the file is judged, not the quote"


def strict_line(line, matchers):
    """Every variable on the line must be inside an approved protection. -> (ok, names or reason)."""
    masked = combine._mask(line)
    masked = re.sub(r"[A-Za-z_]\w*::\$\w+", "X", masked)  # a static property is not input
    rest, used = list(masked), []
    for s, e, name in combine._spans(masked, matchers):
        if VAR.search(masked[s:e]):
            used.append(name)
            for i in range(s, e):
                rest[i] = " "
    left = sorted(set(VAR.findall("".join(rest))))
    if not used:
        return False, "no approved protection around a variable on the real line"
    if left:
        return False, "variable(s) still outside a protection on the real line: " + ", ".join(left)
    return True, sorted(set(used))


# ---------------------------------------------------------------- fix 3: query builds

PARTIAL = "escape function inside single quotes (partial)"
_ESCAPE_CALL = re.compile(r"(?:mysql|mysqli)_real_escape_string\s*\(")


def in_single_quotes(sql_text):
    """Is the end of this SQL text inside an open single-quoted string? A backslash-escaped quote and a
    doubled quote ('') do not open or close one."""
    inside, i = False, 0
    while i < len(sql_text):
        c = sql_text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            if sql_text[i + 1:i + 2] == "'":
                i += 2
                continue
            inside = not inside
        i += 1
    return inside


SQL_SINKS = {"mysql_query": 0, "mysqli_query": 1, "mysqli_real_query": 1, "mysqli_multi_query": 1,
             "pg_query": -1, "sqlite_query": -1, "mssql_query": 0}
_ASSIGN = re.compile(r"^\s*(\$[A-Za-z_]\w*)\s*(\.?=)(?!=)\s*(.*)$", re.S)
_SPEC = re.compile(r"%(?:(\d+)\$)?[-+ 0]*(?:'.)?\d*(?:\.\d+)?([a-zA-Z%])")


def _statement(plines, i):
    """Text of the statement that starts on line i (0-based), up to its `;`. -> (text, last line) or (None, i)."""
    acc = []
    for j in range(i, min(len(plines), i + 40)):
        acc.append(plines[j])
        text = "\n".join(acc)
        s = blank_strings(text)
        depth = 0
        for k, ch in enumerate(s):
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == ";" and depth <= 0:
                return text[:k + 1], j
    return None, i


def sprintf_safe(op, matchers, used):
    m = re.match(r"sprintf\s*\(", op)
    end = bal_end(op, m.end() - 1) if m else None
    if not m or end != len(op):
        return False, "not a plain sprintf call"
    args = split_args(op[m.end():end - 1])
    fmt = literal_value(args[0])
    if not fmt or not fmt[1]:
        return False, "the sprintf format is not a constant string"
    specs = [x for x in _SPEC.finditer(fmt[0]) if x.group(2) != "%"]
    if any(x.group(1) for x in specs):
        return False, "positional placeholders are not checked"
    if len(specs) != len(args) - 1:
        return False, f"{len(specs)} placeholder(s) but {len(args) - 1} argument(s)"
    for spec, arg in zip(specs, args[1:]):
        if spec.group(2) in ("d", "u"):
            used.add("%d placeholder")
            continue
        quoted = in_single_quotes(fmt[0][:spec.start()]) and "'" in fmt[0][spec.end():]
        ok, why = operand_safe(arg, matchers, used, 0, quoted)
        if not ok:
            return False, f"raw argument for %{spec.group(2)}: {why}"
    return True, ""


def operand_safe(op, matchers, used, depth=0, quoted=False):
    op = op.strip()
    if not op or depth > 6:
        return False, "operand not understood"
    if op[0] == "(" and bal_end(op, 0) == len(op):
        return expr_safe(op[1:-1], matchers, used, depth + 1)
    if re.fullmatch(r"-?\d+(?:\.\d+)?", op) or re.fullmatch(r"(?i:true|false|null)", op):
        return True, ""
    lit = literal_value(op)
    if lit:
        return (True, "") if lit[1] else (False, f"a variable inside the string {op[:40]}")
    if re.fullmatch(r"[A-Z_][A-Z0-9_]*|[A-Za-z_]\w*::[A-Z_][A-Z0-9_]*", op):
        return True, ""
    if re.match(r"sprintf\s*\(", op):
        return sprintf_safe(op, matchers, used)
    masked = combine._mask(op)
    for s, e, name in combine._spans(masked, matchers):
        if s == 0 and e == len(masked.rstrip()):
            used.add(name)
            return True, ""
    em = _ESCAPE_CALL.match(op)
    if em and bal_end(op, em.end() - 1) == len(op):
        if quoted:
            used.add(PARTIAL)
            return True, ""
        return False, f"`{op[:40]}` is not inside single quotes in the SQL text, so the escape function does not protect it"
    return False, f"`{op[:50]}` is not an approved protection, a cast, a constant or a %d placeholder"


def expr_safe(expr, matchers, used, depth=0):
    ops = split_concat(expr.strip().rstrip(";").strip())
    sofar = ""  # the SQL text built so far; a non-constant operand counts as one placeholder character
    for i, op in enumerate(ops):
        nxt = literal_value(ops[i + 1]) if i + 1 < len(ops) else None
        quoted = in_single_quotes(sofar) and bool(nxt and nxt[0].startswith("'"))
        ok, why = operand_safe(op, matchers, used, depth, quoted)
        if not ok:
            return False, why
        lit = literal_value(op)
        sofar += lit[0] if lit else "\0"
    return True, ""


def query_build_check(plines, n, matchers):
    """Fix 3. -> (lowered, names, note)."""
    line = plines[n - 1]
    blanked = blank_strings(line)
    used = set()
    am = _ASSIGN.match(line)
    if am and re.search(r"sprintf\s*\(|\.", blanked) and not re.search(r"\b(?:%s)\s*\(" % "|".join(SQL_SINKS), blanked):
        stmt, _ = _statement(plines, n - 1)
        if stmt is None:
            return False, [], "query build: the statement does not end within 40 lines"
        rhs = _ASSIGN.match(stmt).group(3)
        ok, why = expr_safe(rhs, matchers, used)
        return ok, sorted(used), "" if ok else f"query build kept: {why}"
    # a sink call: mysql_query($q), mysqli_query($c, $q), $db->query($q)
    sink = None
    for m in re.finditer(r"(?<![\w$])([a-z_0-9]+)\s*\(|->\s*(?:query|exec|prepare|real_query|multi_query)\s*\(", blanked):
        if m.group(1) in SQL_SINKS or m.group(1) is None:
            sink = m
            break
    if not sink:
        return False, [], ""
    end = combine._balanced_end(blanked, sink.end() - 1)
    if end is None:
        return False, [], "query build: the sink call is not complete on the flagged line"
    args = split_args(line[sink.end():end - 1])
    pos = SQL_SINKS.get(sink.group(1), 0) if sink.group(1) else 0
    if not args or not args[0]:
        return False, [], ""
    arg = args[pos if -len(args) <= pos < len(args) else 0].strip()
    if not re.fullmatch(r"\$[A-Za-z_]\w*", arg):
        ok, why = expr_safe(arg, matchers, used)
        return ok, sorted(used), "" if ok else f"query build kept: {why}"
    func = 0
    for i in range(n - 2, -1, -1):
        if re.search(r"\bfunction\b", plines[i]):
            func = i + 1
            break
    stmts = []
    for i in range(func, n - 1):
        if re.match(r"\s*%s\s*\.?=(?!=)" % re.escape(arg), plines[i]):
            stmt, _ = _statement(plines, i)
            if stmt is None:
                return False, [], f"query build: the assignment of {arg} on line {i + 1} is not understood"
            stmts.append((i + 1, _ASSIGN.match(stmt).group(3)))
    if not stmts:
        return False, [], f"query build: no assignment of {arg} found in this function (a parameter or an outer variable)"
    for lineno, rhs in stmts:
        ok, why = expr_safe(rhs, matchers, used)
        if not ok:
            return False, [], f"query build kept: {arg} on line {lineno}: {why}"
    return True, sorted(used), ""


# ---------------------------------------------------------------- fix 4: redirects

_PATH_OK = re.compile(r"(?:\.{1,2})?/(?![/\\])\S")


def redirect_check(line, idx):
    """Fix 4. -> (lowered, note). Only for a call that sets a Location header."""
    blanked = blank_strings(line)
    for m in re.finditer(r"(?<![\w$>:])([A-Za-z_]\w*)\s*\(", blanked):
        name = m.group(1)
        if name != "header" and name not in idx.redirect:
            continue
        end = combine._balanced_end(blanked, m.end() - 1)
        if end is None:
            return False, "redirect: the call is not complete on the flagged line"
        args = split_args(line[m.end():end - 1])
        k = 0 if name == "header" else idx.redirect[name]
        if k >= len(args):
            return False, ""
        ops = split_concat(args[k])
        prefix, complete = "", True
        for op in ops:
            v = idx.const_value(op)
            if v is None:
                complete = False
                break
            prefix += v[0]
            if not v[1]:
                complete = False
                break
        if name == "header":
            if not re.match(r"\s*Location\s*:", prefix, re.I):
                continue
            prefix = re.sub(r"^\s*Location\s*:\s*", "", prefix, flags=re.I)
        if _PATH_OK.match(prefix):
            return True, ""
        return False, ("redirect kept: the Location value does not start with a constant path"
                       + (" (it starts with input or an unknown value)" if not prefix else f" (it starts with {prefix[:30]!r})"))
    return False, ""


# ---------------------------------------------------------------- one run

class Context:
    def __init__(self, target, eligible, others):
        self.eligible, self.others = list(eligible), list(others)
        protect = {e["function"]: e for e in self.eligible if re.fullmatch(r"[A-Za-z_]\w*", e.get("function", ""))}
        self.idx = Index(target, protect)
        self._plines = {}

    def php_lines(self, path, lines):
        if path not in self._plines:
            self._plines[path] = php_only("\n".join(lines)).split("\n")
        return self._plines[path]

    def recheck(self, it, path, lines):
        """-> {"lowered", "fix", "protection", "notes"}. Called only for LLM-only findings that the normal
        check did not lower."""
        res = {"lowered": False, "fix": "", "protection": "", "notes": []}
        if not path.lower().endswith(combine.PHP_SUFFIXES):
            return res
        n, note = real_line_number(it, lines)
        if note:
            res["notes"].append(note)
        plines = self.php_lines(path, lines)
        if not 1 <= n <= len(plines):
            return res
        cwes = combine._cwes(it.get("cwe") or [])
        entries = self.eligible + self.idx.wrapper_entries
        matchers = combine.build_matchers(entries, cwes, path)
        wnames = {e["function"] for e in self.idx.wrapper_entries}
        line = plines[n - 1]

        def done(fix, names):
            res.update(lowered=True, fix=fix, protection=", ".join(names))
            return res

        # fix 2 (wrappers) inside the normal assignment-following check, on the real line
        c1 = combine.check_protection(lines, n, list(cwes), path, entries, self.others)
        if c1["lowered"]:
            names = [x.strip() for x in c1["protection"].split(",")]
            return done("wrapper" if wnames & set(names) else "real-line", names)
        # fix 1: every variable on the real line is inside an approved protection
        ok, info = strict_line(line, matchers)
        if ok:
            return done("wrapper" if wnames & set(info) else "real-line", info)
        res["notes"].append(info)
        for m in re.finditer(r"(?<![\w$>:])([A-Za-z_]\w*)\s*\(", combine._mask(line)):
            if m.group(1) in self.idx.not_wrapper:
                res["notes"].append(f"{m.group(1)}() is defined in the project but not counted as a protection: "
                                    f"{self.idx.not_wrapper[m.group(1)]}")
        # fix 4: redirect
        if "CWE-601" in cwes or "redirect" in " ".join(it.get("rules") or []).lower():
            ok, why = redirect_check(line, self.idx)
            if ok:
                return done("redirect", ["constant path before the Location value"])
            if why:
                res["notes"].append(why)
        # fix 3: query build
        if "CWE-89" in cwes:
            ok, names, why = query_build_check(plines, n, matchers)
            if ok:
                if PARTIAL in names:
                    res["notes"].append("the escape function is only a partial protection: it does not help if the "
                                        "connection uses a multibyte charset such as GBK (counted anyway, value is inside quotes)")
                return done("query-build", names or ["constants only"])
            if why:
                res["notes"].append(why)
        return res
