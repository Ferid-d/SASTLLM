# RESULTS.md: details of new options and measurements

Measured results and their limits. Older numbers (first discovery tests, fine-tuning) are in eval/FINE_TUNING.md.
Run folders named below (for example final-check-2026-12-18/) are not part of the repository; the answer keys are in this folder.

## --combine: final verdict per file (added 2026-12-18)

Status: built and unit tested with fake Ollama (python3 -I tests/test_combine.py -v, 38 tests).
Run 2026-12-18 on DVWA (38 labeled files, 7B, local Semgrep rules + Gitleaks, --yes-no-score, folder combine-7b-2026-12-18/).
NOT yet run on sqli_lab or vuln.py. One lab, one run, small set (one file = about 0.05 recall).

Verdict counts (all 74 files in the run): HIGH 8, SCANNER_REAL 18, REVIEW 11, REVIEW_LOW 0,
SCANNER_UNCERTAIN 14, SCANNER_DISMISSED 1, CLEAN 15.

File-level result on the 38 labeled files (corrected 2026-12-18):
| Run | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| Plain 7B --yes-no-score | 15 | 4 | 4 | 15 | 0.79 | 0.79 |
| Plain 14B --yes-no-score | 14 | 5 | 5 | 14 | 0.74 | 0.74 |
| --combine view (a) HIGH only | 7 | 1 | 12 | 18 | 0.88 | 0.37 |
| --combine view (b) HIGH+REVIEW+SCANNER_REAL | 15 | 5 | 4 | 14 | 0.75 | 0.79 |

Correction: an earlier report gave the plain 7B and 14B runs as FP 0 / TN 19. That was a counting
mistake (flagged labeled files were taken as all labeled files). The numbers above are the right ones.
Versus plain 7B, view (b) differs on one file: upload/impossible.php (safe) became SCANNER_REAL (FP 4 -> 5).
View (a) FP: exec/impossible.php. REVIEW_LOW 0: the protection check lowered nothing here.

### What it runs
`--combine` sets: scanners = semgrep,gitleaks (unless --tools is given; --tools none is refused),
LLM discovery on, --yes-no-score on (default score limit). --no-llm and --reason-first are refused.
The model stays the --model parameter (default qwen2.5-coder:7b). --protections PATH sets the
protections file (default protections/protections.json; if missing, the check is off with a warning).

### Verdicts (one per file; the first that applies)
| Verdict | Rule |
|---|---|
| HIGH | a scanner finding and an LLM discovery finding in the same file, lines differ by at most 5. The scanner finding's v1 verdict is not looked at. |
| SCANNER_REAL | only scanner findings, at least one has v1 verdict REAL |
| REVIEW | only the LLM found it, and its evidence line is in the file (whitespace and quotes ignored, or discovery marked it as an approximate match) |
| REVIEW_LOW | like REVIEW, but the protection check lowered every LLM-only finding of the file |
| SCANNER_UNCERTAIN | only scanner findings, v1 verdict UNCERTAIN or NOT_REVIEWED (added: the five rules did not cover it) |
| SCANNER_DISMISSED | only scanner findings, v1 verdict FALSE_POSITIVE. Shown in the report, not counted as vulnerable |
| CLEAN | nothing counted. Notes say if a scanner finding was in a non-application file, if an LLM finding had UNCERTAIN, or if the yes/no score was below the limit |

Counted as vulnerable: view (a) HIGH only; view (b) HIGH + REVIEW + SCANNER_REAL.
SCANNER_UNCERTAIN, SCANNER_DISMISSED, REVIEW_LOW and CLEAN are in neither view.
Evaluation is file level against --labels: a labeled file that was not read counts as CLEAN (so as FN if vulnerable).

### Protection check (script only, PHP files only)
Uses only entries with status "approved" and use_in_checks true whose CWE is in the finding's cwe list.
It lowers an LLM-only finding to REVIEW_LOW only when, on the flagged line, every input ($_GET, $_POST,
$_REQUEST, $_COOKIE, $_SERVER, $_FILES, function parameters, or a variable assigned from them) is protected, and at
least one protection is involved:
- assigned from the protection: the variable's LAST assignment before the sink (same function) is the protection call
  or cast applied to the whole right side, with no other input next to it; `.=` of unprotected input breaks it; or
- passed through it: on the flagged line the input is inside the protection call, cast, or execute([...]) / bindParam.
A function that only appears in the file does not count (it gives a note). Unapproved entries, entries with
use_in_checks false, and entries with another CWE give a note only. For HIGH and scanner findings the check only adds notes.
Findings are never deleted or changed; each LLM finding gets a "protection_check" block in findings.json.

### Limits (known)
- Only single-line assignments are followed; multi-line statements, arrays, object properties, and calls that
  return input are not traced. Unknown cases do not lower anything (safe direction).
- Binding (PDO::prepare, bindParam, bindValue, execute([...]), mysqli_prepare + bind_param) lowers a finding only if
  (1) the flagged line itself has the input inside a bind call or execute([...]), and (2) the SQL text has no variable:
  every prepare()/mysqli_prepare() call from the start of the function to the flagged line has a constant string (no
  "... $x" interpolation, no '...' . $x concatenation; a variable holding the SQL is followed to its single-line
  assignments, and `.=` with a variable fails). If a variable is there, or the SQL cannot be checked (no prepare()
  before the flagged line, a prepare() over several lines, an unassigned SQL variable), the finding is NOT lowered and a
  note says why. Any one bad prepare() in the function fails the check. A flagged `$stmt->execute()` with no variable
  gives a note only.
- "Evidence exists" only proves the line is in the file, not that it is a bug.
- A label never comes from LLM text: verdicts use line numbers, the stored v1 verdict and a text check.

## WackoPicko (untouched app)

Run 2026-12-18, 7B (qwen2.5-coder:7b), folder wackopicko-2026-12-18/ (run.sh, run.log, plain/, combine/, score.py, score.out, scores.json).
Target: WackoPicko commit cabc1b3a06beda7df98e839fa2d84db9a4bdfee7 (MIT), website/ folder, 49 PHP files. Never run. No prompt, flag, code or label was changed after seeing results.
Labels: labels_wackopicko.json (+ labels_wackopicko_meta.json). "Labels drafted by Claude Code, count-checked against the wiki list, not fully reviewed by a human."
Scored: 43 files (15 vulnerable, 28 safe). Excluded (label null, never read): users/login.php, include/ourdb.php, include/test.php, users/sample.php, include/guestbook.php, include/cart.php (reasons in the meta file).
Three vulnerable labels are not on the wiki list (code review): test.php, users/check_pass.php, pictures/conflictview.php.
Flags: --strip-comments --hide-paths --no-roles --discover-only-labeled, yes/no score limit 0.5 (default). Plain run = same as the DVWA plain run: `--tools none --discover --yes-no-score` (no scanners).
Combine run = `--combine`, Semgrep local rules (rules/semgrep-php in this repo) + Gitleaks (0 findings), protections.json, no fallback model. Time about 19 min each.

How the numbers are computed (score.py, from the final files, not typed by hand), file level, over the 43 scored files:
- flagged = the file has at least one finding counted as vulnerable in that view
- TP = vulnerable label and flagged, FP = safe label and flagged, FN = vulnerable label and not flagged, TN = safe label and not flagged
- precision = TP / (TP + FP), recall = TP / (TP + FN)
- plain: flagged = a discovery finding with verdict VULNERABLE; view (a) = verdict HIGH; view (b) = HIGH, REVIEW or SCANNER_REAL

| Run | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| Plain 7B --yes-no-score | 15 | 10 | 0 | 18 | 15/25 = 0.60 | 15/15 = 1.00 |
| --combine view (a) HIGH only | 10 | 1 | 5 | 27 | 10/11 = 0.91 | 10/15 = 0.67 |
| --combine view (b) HIGH+REVIEW+SCANNER_REAL | 13 | 10 | 2 | 18 | 13/23 = 0.57 | 13/15 = 0.87 |

DVWA for comparison (same flags): plain 7B P 0.79 R 0.79; view (a) P 0.88 R 0.37; view (b) P 0.75 R 0.79.

False positives (safe label, flagged). Plain and view (b) have the same 10 files; view (a) has only calendar.php.
- admin/login.php: model flagged XSS on plain form inputs and "access control"/CSRF on the check_login call; input goes to a function that escapes.
- calendar.php (also in view a): XSS on `<?= $cur_text ?>` / `$next_time`; Semgrep flagged the same lines, so it became HIGH. Values come from date() and arithmetic. This label is medium confidence in the draft.
- comments/add_comment.php: open redirect / CSRF / access control on http_redirect(".." . constant . $_POST value); the target is a relative path.
- comments/delete_preview_comment.php: SQL injection on a call to a function that escapes with %d; open redirect on the same pattern.
- comments/preview_comment.php: XSS on lines that already use h().
- include/comments.php: SQL injection on `mysql_query($query)`; the queries use %d or mysql_real_escape_string.
- include/database.php: SQL injection on `mysql_connect(...)`; no query there.
- include/pictures.php: same as comments.php (4 findings on `mysql_query($query)`).
- users/register.php: SQL injection/CSRF/weak crypto on the create_user call (called with the safe flag False), XSS on an h() line.
- users/view.php: SQL injection on calls to escaped functions, XSS on h() lines.
Pattern: the model flags a call or an output line without seeing the escaping that is in another file or in h(). All 10 are pages or includes with SQL/echo code. The score step (limit 0.5) did not filter them.

Missed vulnerable files (FN):
- Plain: none.
- View (a), 5 files:
  - guestbook.php: LLM found the XSS (line 38) but no Semgrep finding within 5 lines, so REVIEW, not HIGH.
  - pictures/view.php and pictures/view_flymake.php: REVIEW only; the LLM lines were on escaped output (not line 53) and Semgrep had no finding there.
  - include/admins.php and include/users.php: CLEAN. The LLM's evidence lines were multi-line sprintf() queries, so the evidence check did not find them in the file and ignored the findings (10 findings ignored).
- View (b), 2 files: include/admins.php and include/users.php (same reason).

Caveats (read before quoting the numbers):
- File level only. In plain and combine, 3 of the 15 true positives (include/admins.php, pictures/view.php, pictures/view_flymake.php) were flagged on other lines, not on the real bug line (session cookie line 66; unescaped comment output line 53). They count as TP, but the real bug was not found there. include/users.php is a borderline case (its flagged lines are in the safe branch of the same functions, within 5 lines of the bug). Lines checked with a +-5 window against the draft evidence lines.
- Labels are an LLM draft, not fully reviewed by a human. 15 vulnerable files: one file is about 0.07 recall. 28 safe files: one file is about 0.04 in FP rate.
- Plain run is discovery only (no scanners), as in the DVWA plain row. The combine run uses Semgrep local rules and Gitleaks.
- One app, one run, one model (7B).

## After --protect-v2 (tuned on WackoPicko, not an untouched measurement)

Added 2026-12-18. The four fixes were written after reading FP_ANALYSIS.md, which came from the WackoPicko run. So the WackoPicko
numbers below are NOT an untouched measurement. DVWA was not used to design the fixes, but it is a lab I have looked at before.
No LLM and no scanner was run: both tables replay the stored findings of the earlier runs (`--from-run`), once without and once with `--protect-v2`.
Replay without the flag gives exactly the stored numbers (checked on both labs).

### What it is
`--protect-v2` (default off; with --combine or --from-run; code in protect_v2.py, tests in tests/test_protect_v2.py, 64 tests).
It runs only on LLM-only findings that the normal protection check did not lower. It can only move a file from REVIEW to REVIEW_LOW.
HIGH and scanner findings are never touched. No finding is deleted or changed; the result is in the finding's protection_check
(keys `protect_v2` = the fix, and notes starting with "protect-v2:"). No app-specific function or file name is in the code.
1. Real line: the check judges the real line of the file, not the model's quote (if the quote is on a nearby line, that line is used; a note says so).
   A line counts as protected only if EVERY variable on it is inside an approved protection (not only superglobals). A static property (Class::$X) is not input.
2. Wrapper functions: a function of the scanned project whose whole body is `return <approved protection>($own_param, constants...);` counts as that protection,
   for the CWEs of that protection only. A wrapper with more code, a non-constant extra argument, an unapproved inner function, or a function defined twice is not counted (note).
3. Query builds (CWE-89): for sprintf and concatenation, lowered only if EVERY argument is an approved protection, an int cast, a %d/%u placeholder or a constant.
   One raw argument, a count mismatch, a positional placeholder, a variable inside a double-quoted string, or any other assignment of the same variable with a raw
   argument keeps the finding. mysql_real_escape_string is still NOT approved. The SQL binding rule is unchanged.
4. Redirects (CWE-601 claims only): a Location value (header() or a project function that sets Location) that starts with a constant path (/path or ../path, from literals and
   class constants of the project) can be lowered. Input first, only "/" before the input, "//", a scheme, an unknown constant, or a constant that is changed somewhere: kept.
`--from-run FOLDER` recomputes the verdicts from FOLDER/findings.json (no scanner, no LLM, no Ollama); writes combine_replay.json, findings_replay.json, report_replay.md into --out.

### Results (file level, same labels as before)
Folders: protect-v2-2026-12-18/ (wacko-off, wacko-v2, dvwa-off, dvwa-v2, wacko-without-E.json).

| Lab | View | Before TP/FP/FN/TN | Precision / Recall | After TP/FP/FN/TN | Precision / Recall |
|---|---|---|---|---|---|
| WackoPicko (43 scored) | (a) HIGH only | 10 / 1 / 5 / 27 | 0.91 / 0.67 | 10 / 1 / 5 / 27 | 0.91 / 0.67 |
| WackoPicko | (b) HIGH+REVIEW+SCANNER_REAL | 13 / 10 / 2 / 18 | 0.57 / 0.87 | 13 / 9 / 2 / 19 | 0.59 / 0.87 |
| WackoPicko without the 3 E findings | (a) | 10 / 1 / 5 / 27 | 0.91 / 0.67 | 10 / 1 / 5 / 27 | 0.91 / 0.67 |
| WackoPicko without the 3 E findings | (b) | 13 / 10 / 2 / 18 | 0.57 / 0.87 | 13 / 9 / 2 / 19 | 0.59 / 0.87 |
| DVWA (38 labeled) | (a) | 7 / 1 / 12 / 18 | 0.88 / 0.37 | 7 / 1 / 12 / 18 | 0.88 / 0.37 |
| DVWA | (b) | 15 / 5 / 4 / 14 | 0.75 / 0.79 | 15 / 5 / 4 / 14 | 0.75 / 0.79 |

The 3 E findings (removed from the stored findings only for this extra number): comments/add_comment.php:16 Missing CSRF Token, users/register.php:18 CSRF,
users/view.php:24 Broken access control. Removing them changes no file verdict, so the second number equals the first.

Files whose verdict changed: only comments/preview_comment.php, REVIEW -> REVIEW_LOW (label safe, so FP 10 -> 9 in view b). Why: all 4 findings were lowered:
line 44 (redirect to a constant path, fix 4), lines 58, 65, 68 (output inside h(), a wrapper of htmlspecialchars, fixes 1 and 2).
DVWA: no file changed. One DVWA finding was lowered (cryptography/source/impossible.php:62, real line, label safe) but the file stays REVIEW because of other findings.

Findings lowered, WackoPicko: 23 (15 wrapper or real line, 4 redirect, 4 query-build; counted by script from findings_replay.json). Files still REVIEW after lowering only some findings:
comments/add_comment.php (redirects lowered; access-control and CSRF claims remain), comments/delete_preview_comment.php, include/comments.php and include/pictures.php
(%d queries lowered, but one `like '%s'` / `'%s'` with mysql_real_escape_string stays), users/register.php, users/view.php (XSS on h() lowered, SQL/CSRF/access claims on calls into other files remain).
The other FPs are unchanged: claims about calls into another file (callee protection), claims on static HTML or a constant redirect that is not an open-redirect claim,
calendar.php (HIGH, never lowered).

True positives lowered by mistake: none of the real bug lines. 9 findings in vulnerable-labeled files were lowered (guestbook.php:39; pictures/view.php and view_flymake.php lines 44, 90, 103, 104).
All are lines where the output really is inside h(). The real bug lines (guestbook.php:38, view.php:53) were not lowered. guestbook.php:39 is next to the real bug line 38 but is the
escaped name column; the file stays REVIEW because of the other findings. No vulnerable-labeled file changed its verdict.

### Limits (known)
- Effect is small: 1 file of 43 on WackoPicko, 0 on DVWA. Most remaining FPs are claims on calls into another file (the callee does the escaping), which none of the four fixes covers.
- The wrapper rule needs the wrapper in the scanned folder and a one-line `return call(...)` body. h()-style helpers defined with extra work are not counted.
- Only findings with a CWE-601 claim (or "redirect" in the rule name) use fix 4; "access control" or CSRF claims on a redirect line stay.
- sqli_lab: no stored combine run exists (sqli-*-out folders have no combine data), so nothing was replayed or run there. vuln.py: not run.
- Because it was tuned on WackoPicko, the next untouched app is needed before quoting any gain.
- Added later 2026-12-18 (fix 3b, part of --protect-v2, no extra flag; 79 tests): `mysql_real_escape_string` / `mysqli_real_escape_string` count as a PARTIAL protection in a query build only when the argument sits inside single quotes in the SQL text (`'%s'` in sprintf, or `'" . esc($x) . "'` in a concatenation, with the quote closed after it). Unquoted (`id=%s`, `id=$x`), raw, or never-closed quotes stay flagged; a note says the protection fails on multibyte charsets such as GBK.
- Replay (protect-v2-escape-2026-12-18/), WackoPicko view (b): 13/9/2/19 (P 0.59 R 0.87) -> 13/7/2/21 (P 0.65 R 0.87); view (a) unchanged; DVWA unchanged (nothing newly lowered). Changed files: include/comments.php and include/pictures.php, REVIEW -> REVIEW_LOW (both labeled safe; their `'%s'` and `like '%s'` queries). Tuned on WackoPicko, so not an untouched measurement.
- No true positive lowered: the 2 newly lowered findings are in safe files, and the real raw lines (include/users.php 40, 89, 121 and include/guestbook.php 31) stay flagged when the check is run on them directly; the safe branches (users.php 95, 125; guestbook.php 37) are lowered. sqli_lab: no stored combine run, not replayed.

## Final check on DVWA and sqli_lab (full run, --combine --protect-v2)

Run 2026-12-18, 7B (qwen2.5-coder:7b), real LLM and real scanners, no replay. Folder final-check-2026-12-18/ (run.sh, run.log, dvwa-combine/, sqli-combine/, score.py, scores.json).
Flags: --combine --protect-v2 --strip-comments --hide-paths --no-roles --discover-only-labeled --fallback-model "" (yes/no score limit 0.5 is the default), Semgrep with local rules only (rules/semgrep-php in this repo), Gitleaks, protections/protections.json.
Code, prompts, flags and labels were not changed. Both labs are test labs seen before, so this is a check of the finished tool, not an untouched measurement.
Times: DVWA 19:10:07-19:40:07 (1800 s); sqli_lab 19:40:07-20:46:59 (4012 s).
Step 3 (separate plain 7B run on sqli_lab) was stopped on purpose 12 seconds after it started (20:46:59-20:47:11); its folder sqli-plain/ is partial and is not used.
So the plain row is taken from the LLM discovery findings (verdict VULNERABLE) of the combine run itself: same model, flags and yes/no score, same run. For DVWA this is the same method.
Checks done: both report.md files have the FINAL VERDICT table; both final_result.json files exist (with final_verdict and evaluation).

How the numbers are computed (score.py, from findings.json and final_result.json, not by hand): file level, over the files with a true/false label (DVWA 38: 19 vulnerable, 19 safe; sqli_lab 65: 53 vulnerable, 12 safe; 3 sqli_lab files have no label).
flagged = the file has a discovery finding with verdict VULNERABLE (plain); verdict HIGH (view a); verdict HIGH, REVIEW or SCANNER_REAL (view b).
TP = vulnerable and flagged; FP = safe and flagged; FN = vulnerable and not flagged; TN = safe and not flagged. precision = TP / (TP + FP); recall = TP / (TP + FN).

| Lab | Run | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| DVWA | plain | 15 | 4 | 4 | 15 | 15/19 = 0.79 | 15/19 = 0.79 |
| DVWA | combine view (a) HIGH | 7 | 1 | 12 | 18 | 7/8 = 0.88 | 7/19 = 0.37 |
| DVWA | combine view (b) HIGH+REVIEW+SCANNER_REAL | 15 | 5 | 4 | 14 | 15/20 = 0.75 | 15/19 = 0.79 |
| sqli_lab | plain | 43 | 2 | 10 | 10 | 43/45 = 0.96 | 43/53 = 0.81 |
| sqli_lab | combine view (a) HIGH | 26 | 0 | 27 | 12 | 26/26 = 1.00 | 26/53 = 0.49 |
| sqli_lab | combine view (b) HIGH+REVIEW+SCANNER_REAL | 46 | 2 | 7 | 10 | 46/48 = 0.96 | 46/53 = 0.87 |

### Compared with the earlier numbers
- DVWA: identical to the earlier combine run (view b TP15 FP5 FN4 TN14; view a TP7 FP1 FN12 TN18) and to the earlier plain 7B (TP15 FP4 FN4 TN15). All 38 file verdicts are the same, and the 113 findings (path, line, rule, verdict) are the same set. So this time the LLM gave the same answers in a new output folder (no cache reused). A small difference between runs is still possible in general; none happened here.
- sqli_lab plain: TP43 FP2 FN10 TN10, P 0.96, R 0.81. This equals the earlier plain 7B on sqli_lab in sqli-score-out (43 found, precision 0.96, recall 0.81, 2026-12-15). There is no earlier sqli_lab combine run to compare with, so the sqli_lab combine numbers are new.
- --protect-v2 changed no file verdict in either run: REVIEW_LOW is 0 in both. DVWA: 1 finding lowered by v2 (cryptography/impossible.php:62). sqli_lab: 12 findings lowered by v2 (7 real-line on lines like `echo htmlspecialchars(...)`, 5 query-build on SQL text with no variable, for example `SHOW TABLES LIKE 'users'`); each of these files keeps other findings, so the verdict stays. No real bug line was lowered (all 12 lines checked by hand: htmlspecialchars output or constant SQL).
- sqli_lab: view (a) has the best precision (1.00, 26 of 26) but finds only about half (recall 0.49); view (b) recovers recall 0.87 with the same precision as plain (0.96, 2 FP).

### DVWA: false positives and missed files

False positives (safe label, flagged):
- vulnerabilities/cryptography/source/impossible.php (REVIEW; in: plain, view b): LLM misread: lines 35 and 38 use innerText, not innerHTML, so no XSS; CSRF claim has no token logic to judge
- vulnerabilities/csp/source/impossible.php (REVIEW; in: plain, view b): label doubtful: line 11 puts $_POST[include] into the page unescaped; the only protection is the CSP header (line 3)
- vulnerabilities/exec/source/impossible.php (HIGH; in: plain, view a, view b): safe: octets are checked with is_numeric and the IP is rebuilt (lines 15-17) before shell_exec (22); Semgrep and the model both matched shell_exec on $target, so HIGH, which the check never lowers
- vulnerabilities/open_redirect/source/impossible.php (REVIEW; in: plain, view b): LLM misread: the target comes from a fixed switch on an integer (lines 5-16), never from input
- vulnerabilities/upload/source/impossible.php (SCANNER_REAL; in: view b): scanner pattern without data flow: Semgrep REAL on unlink($temp_file) (line 54); the temp file name is made on the server

Missed files (vulnerable label, not flagged):
- vulnerabilities/authbypass/source/low.php (all runs): yes/no score 0.00, below the 0.5 limit, so no full answer was asked
- vulnerabilities/javascript/source/low.php (all runs): yes/no score 0.09, below the limit
- vulnerabilities/weak_id/source/low.php (all runs): yes/no score 0.41, below the limit
- vulnerabilities/xss_d/source/low.php (all runs): yes/no score 0.00, below the limit
- View (a) only, 8 files (api, cryptography, csp, fi, open_redirect, upload, xss_r, xss_s): found by the LLM only, no Semgrep finding within 5 lines, so REVIEW, not HIGH (they count in view b).

### sqli_lab: false positives and missed files

False positives (safe label, flagged):
- chatting/stealer.php (REVIEW; in: plain, view b): label doubtful or LLM misread: XSS on line 21 is escaped with htmlspecialchars; the file/path claims are on file_put_contents with a fixed log name; the script is the lab attacker side
- internal_service.php (REVIEW; in: plain, view b): LLM misread: $_GET[action] (line 16) is only compared with constants, no sink; the other claims are the localhost check and the lab flag text

Missed files (vulnerable label, not flagged):
- Dockerfile (all runs): not read by discovery (not a code extension); no scanner finding
- docker-compose.yml (all runs): not read by discovery (not a code extension); no scanner finding
- database.sql (all runs): not read by discovery (not a code extension); Semgrep finding is UNCERTAIN, not counted
- portaltest/db_config.php.bak (all runs): not read by discovery (not a code extension); no scanner finding
- chatting/chat.php (all runs): yes/no score 0.15, below the 0.5 limit
- clickjacking_2.php (all runs): yes/no score 0.20, below the 0.5 limit
- portaltest/index.php (all runs): yes/no score 0.08, below the 0.5 limit
- View (a) only, 16 files, LLM only (REVIEW): admin_check.php, chatting/db.php, clickjacking_1.php, csrf_1.php, csrf_2.php, db_config.php, portaltest/admin_dashboard.php, portaltest/change_email.php, portaltest/db_config.php, portaltest/fetch_image.php, portaltest/internal_api.php, premium_features.php, profile.php, reset_lab.php, xss_stored_1.php, xss_stored_2.php. No scanner finding within 5 lines, so not HIGH (they count in view b).
- View (a) only, 4 files, scanner only (SCANNER_REAL): lfi_1.php, portaltest/order_details.php, portaltest/search.php, xss_reflected_1.php. The LLM finding is missing, UNCERTAIN, or more than 5 lines away from the Semgrep finding, so not HIGH (they count in view b).

Limits: both labs were used before; labels for sqli_lab come from a manual review of the private lab. The plain sqli_lab row comes from the combine run (see above), not from a separate run. One run per lab, one model.
