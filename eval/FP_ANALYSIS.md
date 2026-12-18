# FP_ANALYSIS: why the 10 WackoPicko false-positive files were flagged

Analysis only. No code, rules, prompts or labels were changed. App code was not run; files were read with python3 -I.
Sources: wackopicko-2026-12-18/combine/findings.json (LLM and Semgrep findings, protection_check notes) and plain/findings.json. The plain run has the same 34 LLM findings (all in_plain=yes); only the 2 Semgrep findings of calendar.php are combine-only. So the table is valid for both runs. Groups were typed by hand from the code by fp_analysis.py; the counts and the table are made by that script.
Labels are an LLM draft (see RESULTS.md); group E marks where the label itself is doubtful.

## Groups
- **A** protection by a helper/callee in another file (h() in include/functions.php:34-37, mysql_real_escape_string / %d inside the called include function)
- **B** sink in an include file, protection in the caller: **0 cases** (the opposite shape, protection in the callee, is A)
- **C** input only passes through, the vulnerable code is not in this file
- **D** the model misread the code (dropped h() in its quote, claimed a bug on static HTML, a constant redirect, a constant argument)
- **E** the label is wrong or doubtful (the claim may be true)
- **F** (new) protection on an earlier line of the same function; the flagged line is only `mysql_query($query)` with no input on it
- **G** (new) scanner pattern match without data flow (Semgrep `echo $var` where $var came from $_GET through date() or arithmetic)

## Counts

| Group | Findings | Files where it is the main cause | Verdict of those findings |
|---|---|---|---|
| A | 9 | 3 | REVIEW 9 |
| B | 0 | 0 |  |
| C | 1 | 0 | REVIEW 1 |
| D | 15 | 4 | REVIEW 13, HIGH 2 |
| E | 3 | 0 | REVIEW 3 |
| F | 6 | 2 | REVIEW 6 |
| G | 2 | 1 | HIGH 2 |
| total | 36 (34 LLM + 2 Semgrep) | 10 | |

Main cause per file (group with most findings): admin/login.php = D; calendar.php = G; comments/add_comment.php = D; comments/delete_preview_comment.php = A; comments/preview_comment.php = D; include/comments.php = F; include/database.php = D; include/pictures.php = F; users/register.php = A; users/view.php = A.

## Table (one row per finding; verdict = the file's combine verdict)

| file (verdict) | line | claimed bug | LLM evidence | where the protection really is / why the claim is wrong | group | why the protection check did not lower it |
|---|---|---|---|---|---|---|
| admin/login.php (REVIEW) | 27 | XSS | `Username : <input type="text" name="adminname" /><br>` | static HTML input tag; no PHP output on this line, nothing to escape | D | no input found on the flagged line, nothing to lower |
| admin/login.php (REVIEW) | 28 | XSS | `Password : <input type="password" name="password" /><br>` | static HTML input tag; no PHP output on this line | D | no input found on the flagged line, nothing to lower |
| admin/login.php (REVIEW) | 10 | Broken access control | `if ($user = Admins::check_login($_POST['adminname'], $_POST['password'` | callee include/admins.php:81-83: mysql_real_escape_string on login and password | A | input still used without protection on line 10: $_POST |
| admin/login.php (REVIEW) | 13 | CSRF | `http_redirect(Admins::$HOME_URL);` | redirect to a constant (include/admins.php:7); no state change from a request value | D | no approved protection on the flagged variable (assigned from it or passed through it) before the sink |
| calendar.php (HIGH) | 26 | Semgrep | `<?= $cur_text ?>` | same as above: Semgrep rule echoed-request matches `echo $var` where $var came from $_GET, no data flow through date() | G | (scanner finding: the check only adds notes) |
| calendar.php (HIGH) | 36 | Semgrep | `<?= $next_time ?>` | same as above: arithmetic result echoed | G | (scanner finding: the check only adds notes) |
| calendar.php (HIGH) | 26 | XSS | `What is going on <?= $cur_text ?>?` | calendar.php:13 date() with a fixed format makes plain date text; the value is never echoed raw | D | no input found on the flagged line, nothing to lower |
| calendar.php (HIGH) | 36 | XSS | `<a href="/calendar.php?date=<?= $next_time ">What about tomorrow?</a>` | calendar.php:17 `$date + 86400` is arithmetic: the output is a number | D | no input found on the flagged line, nothing to lower |
| comments/add_comment.php (REVIEW) | 22 | Open Redirect | `http_redirect(".." . Pictures::$VIEW_PIC_URL . "?picid=" . $_POST['pre` | Location starts with the constant "../pictures/view.php?picid="; the host cannot change. Model also quoted previewid, the line uses picid | D | input still used without protection on line 22: $_POST |
| comments/add_comment.php (REVIEW) | 35 | Open Redirect | `http_redirect(".." . Pictures::$VIEW_PIC_URL . "?picid=" . $_POST['pre` | same constant prefix | D | input still used without protection on line 35: $_POST |
| comments/add_comment.php (REVIEW) | 22 | Broken Access Control | `http_redirect(".." . Pictures::$VIEW_PIC_URL . "?picid=" . $_POST['pre` | redirect line has no access decision; include/comments.php:51-53 limits the query to the logged-in user_id | D | input still used without protection on line 22: $_POST |
| comments/add_comment.php (REVIEW) | 35 | Broken Access Control | `http_redirect(".." . Pictures::$VIEW_PIC_URL . "?picid=" . $_POST['pre` | same | D | input still used without protection on line 35: $_POST |
| comments/add_comment.php (REVIEW) | 16 | Missing CSRF Token | `Comments::add_comment($_POST['previewid'], $cur['id'])` | true: no CSRF token anywhere in the app; not on the wiki list, label doubtful (code review) | E | input still used without protection on line 16: $_POST |
| comments/delete_preview_comment.php (REVIEW) | 14 | SQL injection | `Comments::delete_preview($_POST['previewid'], $cur['id'])` | callee include/comments.php:42-44: %d and mysql_real_escape_string | A | input still used without protection on line 14: $_POST |
| comments/delete_preview_comment.php (REVIEW) | 16 | Open redirect | `http_redirect(Pictures::$VIEW_PIC_URL . '?picid=' . $_POST['picid'])` | Location starts with the constant "/pictures/view.php?picid=" | D | input still used without protection on line 16: $_POST |
| comments/preview_comment.php (REVIEW) | 44 | Open Redirect | `http_redirect(".." . Pictures::$VIEW_PIC_URL . "?picid=" . $_POST['pic` | Location starts with the constant "../pictures/view.php?picid=" | D | input still used without protection on line 44: $_POST |
| comments/preview_comment.php (REVIEW) | 65 | XSS | `<p class="comment">$_POST['text']</p>` | real line 65 is `<?=h( $_POST['text'] )?>`; the model dropped h() in its evidence copy. h() = include/functions.php:34-37 | D | input still used without protection on line 65: $_POST |
| comments/preview_comment.php (REVIEW) | 68 | XSS | `<a href="<?= Users::$VIEW_URL ?>?userid=<?=h( $cur['id'] )?>">$cur['lo` | real line 68 has h() around login and id; model dropped h() on login. h() = include/functions.php:34-37 | D | no input found on the flagged line, nothing to lower |
| comments/preview_comment.php (REVIEW) | 58 | XSS | `<img id="image" src="../upload/<?=h( $pic['filename'] )?>.550.jpg" wid` | h( $pic['filename'] ) on the flagged line; h() = include/functions.php:34-37 (htmlspecialchars) | A | no input found on the flagged line, nothing to lower |
| include/comments.php (REVIEW) | 17 | SQL injection | `mysql_query($query);` | query built on lines 13-16 with %d and mysql_real_escape_string; flagged line is only mysql_query($query) | F | no input found on the flagged line, nothing to lower |
| include/comments.php (REVIEW) | 45 | SQL injection | `mysql_query($query);` | query built on lines 42-44 with %d and mysql_real_escape_string | F | no input found on the flagged line, nothing to lower |
| include/database.php (REVIEW) | 8 | SQL injection | `$this->conn = mysql_connect($server, $user_name, $pass);` | mysql_connect, no SQL string; the arguments are literals from include/ourdb.php:3-8 | D | input still used without protection on line 8: $pass, $server, $user_name |
| include/pictures.php (REVIEW) | 16 | SQL injection | `mysql_query($query);` | query built on lines 14-15 with %d and mysql_real_escape_string; flagged line is only mysql_query($query) | F | no input found on the flagged line, nothing to lower |
| include/pictures.php (REVIEW) | 36 | SQL injection | `mysql_query($query);` | query built on lines 32-35 with %d and mysql_real_escape_string; flagged line is only mysql_query($query) | F | no input found on the flagged line, nothing to lower |
| include/pictures.php (REVIEW) | 76 | SQL injection | `mysql_query($query);` | query built on lines 74-75 with %d and mysql_real_escape_string; flagged line is only mysql_query($query) | F | no input found on the flagged line, nothing to lower |
| include/pictures.php (REVIEW) | 95 | SQL injection | `mysql_query($query);` | query built on lines 93-94 with %d and mysql_real_escape_string; flagged line is only mysql_query($query) | F | no input found on the flagged line, nothing to lower |
| users/register.php (REVIEW) | 18 | SQL injection | `if ($new_id = Users::create_user($_POST['username'], $_POST['password'` | callee include/users.php:44-50 (called with $vuln=False): mysql_real_escape_string on every argument | A | input still used without protection on line 18: $_POST |
| users/register.php (REVIEW) | 49 | XSS | `<form action="<?=h( $_SERVER['PHP_SELF'] )?>" method="POST">` | h( $_SERVER['PHP_SELF'] ); h() = include/functions.php:34-37 | A | input still used without protection on line 49: $_SERVER |
| users/register.php (REVIEW) | 18 | CSRF | `if ($new_id = Users::create_user($_POST['username'], $_POST['password'` | true: no CSRF token anywhere in the app; not on the wiki list, label doubtful | E | input still used without protection on line 18: $_POST |
| users/register.php (REVIEW) | 21 | Broken access control | `http_redirect(Users::$HOME_URL)` | redirect to a constant (include/users.php:8) | D | no approved protection on the flagged variable (assigned from it or passed through it) before the sink |
| users/register.php (REVIEW) | 18 | Weak crypto | `if ($new_id = Users::create_user($_POST['username'], $_POST['password'` | true weakness but in include/users.php:32-33,44,46: SHA1(pass+salt) with salt = mt_rand(0,900); not in this file | C | input still used without protection on line 18: $_POST |
| users/view.php (REVIEW) | 24 | Broken access control | `$user = Users::get_user($_GET['userid']);` | userid is not checked against the logged-in user, as the wiki "Parameter manipulation" describes; sample.php sets $usercheck=False. Label doubtful | E | input still used without protection on line 24: $_GET |
| users/view.php (REVIEW) | 38 | XSS | `<?=h( $user['login'] )?>&#39;s Pictures: </h2>` | h( $user['login'] ); h() = include/functions.php:34-37 | A | input still used without protection on line 38: $user |
| users/view.php (REVIEW) | 46 | XSS | `<h2><?=h( $user['login'] ) ?> doesn&#39;t have any pictures yet. </h2>` | h( $user['login'] ); h() = include/functions.php:34-37 | A | input still used without protection on line 46: $user |
| users/view.php (REVIEW) | 24 | SQL injection | `$user = Users::get_user($_GET['userid']);` | callee include/users.php:17-18: %d and mysql_real_escape_string | A | input still used without protection on line 24: $_GET |
| users/view.php (REVIEW) | 30 | SQL injection | `$pictures = Pictures::get_all_pictures_by_user($_GET['userid']);` | callee include/pictures.php:14-15: %d and mysql_real_escape_string | A | input still used without protection on line 30: $_GET |

## Is the code really safe?
- Yes for the claimed bugs in all 10 files, except these doubtful points (group E, 3 findings): the missing CSRF token in comments/add_comment.php and users/register.php (the whole app has no CSRF tokens; it is a real weakness not on the wiki list), and users/view.php:24 (any logged-in user can open any userid; this is the behaviour the wiki calls Parameter manipulation, which depends on users/sample.php, an excluded file). Group C is also a true weakness (SHA1 with a salt of 0-900, include/users.php:32-33,44,46) but it sits in a different file.
- calendar.php: by reading, safe: date() has a fixed format (line 13) and `$date + 86400` is arithmetic (line 17), so only date text or a number is printed. I did not run it, and the draft label for calendar.php is medium confidence.
- I did not change any label. If you relabel the E items now, that is a change after seeing the results; the numbers should then be given both ways.

## Why the current protection check could not lower these
The check (combine.py check_protection) only looks inside the one file, from the nearest `function` line to the flagged line. It lowers a finding only if every input on the flagged line is inside an approved protection, or its variable was last assigned (on one line) from one. Approved and in use: htmlspecialchars, htmlentities, esc_html, esc_attr, intval, (int)/(float) casts, PDO/mysqli binding. Not approved: mysql_real_escape_string (not listed), mysqli_real_escape_string (proposed, not used), addslashes (proposed), and the app's own h(). It does not follow calls into other files, multi-line sprintf, or date()/arithmetic. It only adds notes to HIGH and scanner findings.
- **A (9, all REVIEW):** the call goes to another file (`Users::create_user(...)`, `Comments::delete_preview(...)`), so the note is "input still used without protection". For `<?=h(...)?>` lines, h() is a name the list does not know.
- **D (15; 13 in REVIEW files, 2 in HIGH calendar.php):** on static or constant lines there is no input, so "nothing to lower". On redirect lines the check reports `$_POST` unprotected, and there is no rule for open redirect at all (protections cover CWE-22, 78, 79, 89, 98). On misquoted lines the real line has h(), which is unknown (same reason as A).
- **E (3, REVIEW):** not lowerable, and it should not be: the claim may be true.
- **F (6, REVIEW):** the flagged line `mysql_query($query)` has no input, so "no input found, nothing to lower". The escaping is in a multi-line sprintf above it, which the check does not follow, and its function is not approved anyway.
- **G (2, HIGH):** Semgrep and the LLM both flagged calendar.php, and HIGH is never lowered (notes only). Even for the LLM half, `$cur_text` comes from date($date) which comes from $_GET: two steps, and date() is not an approved transform.
- **C (1, REVIEW):** not lowerable: the weakness is real and no approved-protection rule covers weak hashing.

## Possible fixes (not applied), most general first

**A (helper in another file)**
1. Resolve wrappers: if a function called on the flagged value is defined in an included file (literal path, inside the target) and its body is just `return <approved function>(...)`, treat the wrapper as that function. Works on any app. Risk: low to medium: a wrapper with weaker flags (htmlspecialchars without ENT_QUOTES inside an attribute) or one that returns something else could be credited wrongly; needs the CWE and the output context (HTML text vs attribute).
2. Follow the call into the callee: lower only if every parameter reaches the SQL or the output through an approved protection in every branch. General and the most precise. Risk: medium; it must look at all branches. In include/users.php the `$vuln=True` branches (lines 89-91, 121) are the real bugs: a check that looks at one branch would hide them. Also costly to build.
3. Approve mysql_real_escape_string for CWE-89, only when the value sits inside single quotes in the SQL string. Risk: high if the quote condition is skipped: the function does not protect unquoted numbers or identifiers, and the labs have such bugs (sqli_lab, DVWA). It is currently only proposed, on purpose.
4. App-specific: add h() as an alias of htmlspecialchars in a per-project file. Risk: low for WackoPicko, but wrong if the same name means something else in another app, so it must not go into the shared list.

**D (misread)**
1. Judge the real line, not the model's quote: the script already has the real line; if the real line has an approved protection on the input, lower. Needs fix A.1 for h(). Risk: low, because the script reads the file, not the LLM text.
2. Open redirect (CWE-601): lower when the Location value starts with a constant path (starts with / or .. and not // or a scheme) and the variable comes only after it. Risk: low to medium; `http_redirect($_POST['next'])` (users/login.php:16) has no constant prefix and stays flagged.
3. Reject claims on lines with no sink or no input (static HTML, `http_redirect(CONSTANT)`). Risk: medium; some real bugs are flagged on a neighbouring line (this run: admins.php and view.php TPs were flagged on other lines), so a line rule could remove the only finding of a real file.
4. Ask the second model (14B) on every REVIEW finding (`--second-opinion all`) and require agreement. General. Risk: recall falls when the 14B also misses; slower. Not tested here.

**F (earlier-line protection)**
1. Follow `$query` assignments, including multi-line sprintf: lower only if every argument is an approved protection or a %d with an integer. Risk: low if "every argument" is required: include/guestbook.php:32 and users.php:89-91 each have one raw argument and would stay flagged. Needs A.3 (the escape function) to work at all.
2. Do not report sink-only lines `mysql_query($query)` without input. Risk: high: the model often flags only the sink line, so real SQLi would be hidden. Not recommended.

**G (scanner without data flow)**
1. Add a note, then lower, when the echoed variable was last assigned from date() with a literal format, intval, (int), count or pure arithmetic. Risk: low if limited to those; high if date() with a user-supplied format were allowed.
2. Let HIGH be lowered when both the Semgrep and the LLM finding are lowered. Risk: medium: a wrong protection rule would then hide a finding that two sources agreed on. Today HIGH is the safest view.

**E (label doubtful) and C**
1. Decide by hand: does a missing CSRF token count? does users/view.php:24 count as the wiki's Parameter manipulation? Keep the current labels for the main numbers and show a second number with the E items removed, so the change is visible. Do not edit labels silently.
2. C needs no tool fix: it is a true finding reported in the caller file instead of include/users.php.

## Summary in simple words
- 36 findings in the 10 files (15 D, 9 A, 6 F, 3 E, 2 G, 1 C, 0 B).
- The biggest cause is the model misreading the code (D, 15 findings), mostly constant redirects, static HTML and copies of a line without h().
- The second cause is protection that lives in another file or helper (A, 9) or on an earlier line (F, 6): the script cannot see these, so it cannot lower them.
- 3 findings are doubtful because the label may be too strict (E), 1 is a true weakness in another file (C).
- Fixes that help most and risk least: read the real line (D.1), resolve wrappers like h() (A.1), follow the whole query build with all arguments protected (F.1), and a constant-prefix rule for redirects (D.2). Risky ones: approving mysql_real_escape_string without the quote check, dropping sink-only findings, letting a single-branch callee check hide the `$vuln=True` bugs.
