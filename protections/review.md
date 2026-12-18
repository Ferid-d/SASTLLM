# protections review, grouped by kind

Approved (status=approved, use_in_checks=true): 13. Not approved: 23. Rule: strong + kind transform/binding; exceptions: basename.
basis=source: strength supported by a downloaded sentence. basis=knowledge: my knowledge; "related only" sentences give context, they do not state the strength.

## binding: prepared statement with bound parameters

| function | cwe | strength | approved | condition | basis | source sentence |
|---|---|---|---|---|---|---|
| PDO::prepare | CWE-89 | strong | yes | the value must be passed as a bound parameter (bindParam/bindValue) or in execute([...]), not concatenated into the SQL string; markers cover data values only, not table/column names or keywords (use a fixed allow-list for those) | source | "Use these parameters to bind any user-input, do not include the user-input directly in the query." (php-pdo-prepare/official.txt) |
| PDOStatement::bindParam | CWE-89 | strong | yes | the value must be bound to a marker of a PDO::prepare statement, not concatenated into the SQL string; data values only | knowledge | related only: "Binds a PHP variable to a corresponding named or question mark placeholder in the SQL statement that was used to prepare the statement." (php-pdostatement-bindparam/official.txt) |
| PDOStatement::bindValue | CWE-89 | strong | yes | the value must be bound to a marker of a PDO::prepare statement, not concatenated into the SQL string; data values only | knowledge | related only: "Binds a value to a corresponding named or question mark placeholder in the SQL statement that was used to prepare the statement." (php-pdostatement-bindvalue/official.txt) |
| PDOStatement::execute(params) | CWE-89 | strong | yes | the value must be passed in execute([...]) for a marker of a PDO::prepare statement, not concatenated into the SQL string; data values only | knowledge | related only: "or an array of input-only parameter values has to be passed" (php-pdostatement-execute/official.txt) |
| mysqli_prepare+bind_param | CWE-89 | strong | yes | the value must be passed as a bound parameter (mysqli_stmt::bind_param on a ? marker), not concatenated into the SQL string; markers are not allowed for identifiers such as table or column names | knowledge | related only: "Bind variables for the parameter markers in the SQL statement prepared by mysqli_prepare() or mysqli_stmt_prepare()." (php-mysqli-stmt-bind-param/official.txt) |

## transform: value passes through the function, the result is used

| function | cwe | strength | approved | condition | basis | source sentence |
|---|---|---|---|---|---|---|
| (float) cast | CWE-78, CWE-79, CWE-89 | strong | yes | the cast/converted result is what gets used, not the original string; output can contain . e E + - INF NAN, no quotes or separators | knowledge | (none) |
| (int) cast | CWE-22, CWE-78, CWE-79, CWE-89 | strong | yes | the cast/converted result is what gets used, not the original string; output is digits with optional minus only | knowledge | (none) |
| Blade {{ }} | CWE-79 | strong | yes | Laravel escaped echo; HTML text and quoted attributes only; {!! !!} is not escaped; not JavaScript, URLs, unquoted attributes, SQL | knowledge | related only: "When inserting data into a context that interprets syntax, use the appropriate context-specific output encoding." (owasp-Cross_Site_Scripting_Prevention/page.txt) |
| Html::escape | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| Xss::filter | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| addslashes | CWE-89 | partial | no | weak: not a database escaping function; manual says it is incorrectly used against SQL injection | source | "The addslashes() is sometimes incorrectly used to try to prevent SQL Injection." (php-addslashes/official.txt) |
| basename | CWE-22 | strong | no | path traversal only (removes directory parts); does not make a file upload safe (extension, content, overwrite untouched) and still lets the attacker choose any file in the directory; reject a result of "..", "." or empty | knowledge | related only: "basename() operates naively on the input string, and is not aware of the actual filesystem, or path components such as ".."." (php-basename/official.txt) |
| e | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| esc_attr | CWE-79 | strong | yes | WordPress; quoted HTML attributes; not JavaScript, URLs, unquoted attributes, SQL | knowledge | related only: "When inserting data into a context that interprets syntax, use the appropriate context-specific output encoding." (owasp-Cross_Site_Scripting_Prevention/page.txt) |
| esc_html | CWE-79 | strong | yes | WordPress; HTML text only; not JavaScript, URLs, SQL | knowledge | related only: "When inserting data into a context that interprets syntax, use the appropriate context-specific output encoding." (owasp-Cross_Site_Scripting_Prevention/page.txt) |
| escapeHtml | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| escapeHtmlAttr | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| escapeshellarg | CWE-78 | context | no | one shell argument only; the attacker still controls that argument (option/argument injection such as --flag) | source | "escapeshellarg(): Ensures the user can pass only one parameter to the command, cannot add extra parameters, and cannot execute a different command." (owasp-OS_Command_Injection_Defense/page.txt) |
| escapeshellcmd | CWE-78 | partial | no | intended command only; attacker can still pass unlimited parameters | source | "escapeshellcmd(): Ensures the user can execute only the intended command, can pass unlimited parameters, but cannot execute other commands." (owasp-OS_Command_Injection_Defense/page.txt) |
| html_escape | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| htmlentities | CWE-79 | strong | yes | encodes HTML text and quoted attributes only; not JavaScript, unquoted attributes, URLs or SQL; use ENT_QUOTES (default since PHP 8.1) and a matching charset | source | "This function is identical to htmlspecialchars() in all ways, except with htmlentities(), all characters which have HTML character entity equivalents are translated into these entities." (php-htmlentities/official.txt) |
| htmlspecialchars | CWE-79 | strong | yes | encodes HTML text and quoted attributes only; not JavaScript, unquoted attributes, URLs or SQL; use ENT_QUOTES (default since PHP 8.1) and a matching charset | source | "If the input string passed to this function and the final document share the same character set, this function is sufficient to prepare input for inclusion in most contexts of an HTML document." (php-htmlspecialchars/official.txt) |
| intval | CWE-22, CWE-78, CWE-79, CWE-89 | strong | yes | the cast/converted result is what gets used, not the original string; output is digits with optional minus only | knowledge | related only: "The integer value of value on success, or 0 on failure." (php-intval/official.txt) |
| linkinfo | CWE-98 | null | no | semgrep pattern: linkinfo($PATH, ...) | source | (none) |
| mysqli_real_escape_string | CWE-89 | partial | no | weak: manual escaping; OWASP strongly discourages it; can fail (dialect rules, NO_BACKSLASH_ESCAPES) | source | "Instead, database-specific escaping functions and/or prepared statements should be used." (php-addslashes/official.txt) |
| readlink | CWE-98 | null | no | semgrep pattern: readlink($PATH, ...) | source | (none) |
| realpath | CWE-98 | null | no | listed as sanitizer by Semgrep; alone it only canonicalizes and does not restrict the path | source | related only: "The resulting path will have no symbolic link, /./ or /../ components." (php-realpath/official.txt) |
| strip_tags | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| twig_escape_filter | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| wp_kses | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |
| xss_clean | CWE-79 | null | no | listed as sanitizer by Semgrep; Semgrep gives no condition | source | (none) |

## guard: check or allow-list; protects only if the code stops when it fails (note only)

| function | cwe | strength | approved | condition | basis | source sentence |
|---|---|---|---|---|---|---|
| ctype_digit | CWE-22, CWE-78, CWE-79, CWE-89 | strong | no | validation only protects if the code stops (rejects, returns, exits) when the check fails, and uses the checked value; pass a string (ints -128..255 are read as an ASCII code); empty string and negative/decimal numbers return false | knowledge | related only: "Returns true if every character in the string text is a decimal digit, false otherwise." (php-ctype-digit/official.txt) |
| filter_var | CWE-22, CWE-78, CWE-79, CWE-89 | partial | no | validation only protects if the code stops (rejects, returns, exits) when the check fails, and uses the checked value; only FILTER_VALIDATE_* (e.g. INT) protects, and the result must be compared with === false (0 is valid); FILTER_SANITIZE_* / FILTER_UNSAFE_RAW / FILTER_DEFAULT protect nothing | knowledge | related only: "Can be a validation filter by using one of the FILTER_VALIDATE_* constants" (php-filter-var/official.txt) |
| in_array(strict) allow-list | CWE-22, CWE-78, CWE-79, CWE-89 | strong | no | third argument true; haystack is a fixed list in code, not user data; code stops when not found and uses the matched value | knowledge | related only: "Unless the types of all values involved are known with certainty, always pass strict to force an identity comparison." (php-in-array/official.txt) |
| is_numeric | CWE-78, CWE-79, CWE-89 | partial | no | validation only protects if the code stops (rejects, returns, exits) when the check fails, and uses the checked value; accepts sign, dot, exponent (1e5) and surrounding whitespace, so cast the value afterwards; a trailing newline can matter in shell commands | knowledge | related only: "Numeric strings ending with whitespace ("42 ") will now return true." (php-is-numeric/official.txt) |
| realpath+prefix_check | CWE-22, CWE-98 | strong | no | realpath() result must not be false and must start with the allowed base directory plus a trailing separator (compare strictly); code stops otherwise; use the realpath result afterwards | knowledge | related only: "Returns the canonicalized absolute pathname on success." (php-realpath/official.txt) |
