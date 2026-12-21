"""The web UI's file viewer: one file of the uploaded project, read only.

The file is shown as escaped text with line numbers, never as HTML and never run.
Only regular files inside the job's extracted folder can be opened: no absolute
path, no '..', no symlink anywhere on the way. Jumping to a line is a plain '#L12'
link, so the page needs no script.
"""
import re
from pathlib import Path
from urllib.parse import quote

from webui_report import badge, esc

MAX_VIEW_BYTES = 1024 * 1024  # larger files are offered for download only
MAX_VIEW_LINES = 20000        # 1 MB of empty lines would still be a huge page
DELETED = "The uploaded code was deleted"


class ViewError(Exception):
    """A file that cannot be shown; the message is meant for the user."""


def resolve_file(code_dir, rel):
    """The regular file `rel` inside code_dir, or ViewError."""
    refused = ViewError("No such file in the uploaded project.")
    if not rel or "\0" in rel or rel.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", rel):
        raise refused
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise refused
    try:
        root = Path(code_dir).resolve(strict=True)
        path = root
        for part in parts:
            path = path / part
            if path.is_symlink():
                raise refused
        real = path.resolve(strict=True)
        if root not in real.parents or not real.is_file():
            raise refused
    except (OSError, ValueError, RuntimeError):
        raise refused from None
    return real


def read_lines(path, max_bytes=MAX_VIEW_BYTES, max_lines=MAX_VIEW_LINES):
    """The file's lines, numbered the same way as in the scan, or ViewError."""
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes + 1)
    except OSError:
        raise ViewError("This file could not be read.") from None
    if len(data) > max_bytes:
        raise ViewError(f"This file is larger than {max_bytes // 1024} KB, so it is not shown here. "
                        "You can download it.")
    if b"\0" in data:
        raise ViewError("This is a binary file, so it is not shown here. You can download it.")
    lines = data.decode("utf-8", errors="replace").splitlines()
    if len(lines) > max_lines:
        raise ViewError(f"This file has more than {max_lines} lines, so it is not shown here. "
                        "You can download it.")
    return lines


def file_url(job_id, path, line=None, kind="file"):
    url = f"/jobs/{job_id}/{kind}?path={quote(path, safe='')}"
    return f"{url}#L{int(line)}" if line else url


def _shell(title, actions, body):
    return "\n".join([
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>SASTLLM · {esc(title)}</title>",
        '<link rel="icon" href="/static/favicon.png" type="image/png">',
        '<link rel="stylesheet" href="/static/style.css">', "</head>", "<body>",
        '<div class="window wide-window">', '<div class="dots" aria-hidden="true"><i></i><i></i><i></i></div>',
        '<header><div><p class="eyebrow">SASTLLM · uploaded file, read only</p>',
        f'<h1>{esc(title)}</h1></div>', f'<div class="actions">{actions}</div></header>',
        '<div class="report">', body, "</div>", "</div>", "</body>", "</html>"])


def message_page(title, message, back_url="/"):
    back = f'<a class="button" href="{esc(back_url)}">&larr; Back</a>'
    return _shell(title, back, f'<p class="notice bad">{esc(message)}</p>')


def render_file(job_id, rel, lines, entries, back_url, message=""):
    """lines is None when the file is not shown (message says why). entries are the
    results page's findings for this file."""
    actions = (f'<a class="button" href="{esc(back_url)}">&larr; Back to results</a>'
               f'<a class="button primary" href="{esc(file_url(job_id, rel, kind="raw"))}" download>'
               "Download file</a>")
    flagged = {n for e in entries for n in e["lines"]}
    if lines is None:
        code = f'<p class="notice bad">{esc(message)}</p>'
    else:
        code = '<pre class="source card-source">' + "".join(
            f'<span id="L{n}" class="{"row flagged" if n in flagged else "row"}">'
            f'<span class="no">{n}</span>{esc(text)}\n</span>'
            for n, text in enumerate(lines, start=1)) + "</pre>"

    items = []
    for e in sorted(entries, key=lambda e: (e["line"], e["name"])):
        where = f'line {", ".join(str(n) for n in e["lines"])}'
        inner = f'<b>{esc(where)}</b> {esc(e["name"])} {badge(e["verdict"])}'
        items.append(f'<li><a href="#L{int(e["line"])}">{inner}</a></li>' if lines is not None
                     else f"<li><span>{inner}</span></li>")
    side = ('<aside class="card side"><h2>Findings in this file</h2>'
            + (f'<ul>{"".join(items)}</ul>' if items else '<p class="hint">No findings are listed for this file.</p>')
            + "</aside>")
    return _shell(rel, actions, f'<div class="viewer"><div class="code">{code}</div>{side}</div>')
