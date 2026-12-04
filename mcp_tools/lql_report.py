"""LQL text handling, saved queries, their HTML page and result tables."""
import html
import os
import re
from datetime import datetime, timedelta, timezone


_HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(_HERE, "lql_queries")


# ── YAML helpers ──────────────────────────────────────────────────────────────

def _clean_output(text: str) -> str:
    """Strip markdown fences and leading prose from agent-supplied YAML/LQL."""
    if "```" in text:
        lines, in_fence, fence_lines = text.splitlines(), False, []
        for line in lines:
            if line.strip().startswith("```"):
                if not in_fence:
                    in_fence = True
                else:
                    break
            elif in_fence:
                fence_lines.append(line)
        if fence_lines:
            text = "\n".join(fence_lines)

    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("#") or s == "---" or s.startswith("queryId:"):
            return "\n".join(lines[i:]).strip()
    return text.strip()


_QUERY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def _query_id(yaml_text: str) -> str | None:
    """Return the queryId if present and safe to use as a filename, else None."""
    for line in yaml_text.splitlines():
        s = line.strip()
        if s.startswith("queryId:"):
            qid = s.split(":", 1)[1].strip().strip("'\"")
            return qid if _QUERY_ID_RE.match(qid) else None
    return None


def _save_query(yaml_text: str) -> str | None:
    query_id = _query_id(yaml_text)
    if not query_id:
        return None
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, f"{query_id}.yaml")
    with open(path, "w") as f:
        f.write(yaml_text.strip() + "\n")
    return path


# ── HTML query-definition page (Fortinet docs design tokens) ────────────────────────────────

def _parse_lql(yaml_text: str) -> dict:
    """Extract title, queryId, sources, filter, return fields, and compliance
    reason from a generated LQL YAML. Best-effort; missing parts return empty."""
    lines = yaml_text.splitlines()

    title = ""
    query_id = ""
    for line in lines:
        s = line.strip()
        if not title and s.startswith("#"):
            title = s.lstrip("# ").strip()
        if not query_id and s.startswith("queryId:"):
            query_id = s.split(":", 1)[1].strip()

    # The LQL body lives inside the outermost { ... } of queryText.
    body = yaml_text
    brace = yaml_text.find("{")
    if brace != -1:
        body = yaml_text[brace:]

    def _block(name: str) -> str:
        """Return the contents of a `name { ... }` block (brace-balanced)."""
        m = re.search(rf"\b{name}\b\s*(?:distinct\s*)?\{{", body)
        if not m:
            return ""
        i = body.index("{", m.start())
        depth, start = 0, i
        for j in range(i, len(body)):
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    return body[start + 1:j].strip()
        return ""

    source_raw = _block("source")
    filter_raw = _block("filter")
    return_raw = _block("return")

    sources = [s.strip() for s in re.split(r",\s*", source_raw) if s.strip()] if source_raw else []
    ret_fields = [f.strip() for f in re.split(r",\s*", return_raw) if f.strip()] if return_raw else []

    reason = ""
    rm = re.search(r"'([^']*)'\s+as\s+COMPLIANCE_FAILURE_REASON", yaml_text)
    if rm:
        reason = rm.group(1)

    return {
        "title": title,
        "query_id": query_id,
        "sources": sources,
        "filter": filter_raw,
        "return_fields": ret_fields,
        "reason": reason,
    }


def _highlight_lql(code: str) -> str:
    """Return syntax-highlighted LQL as HTML (escaped, with <span> classes)."""
    keywords = {
        "source", "filter", "return", "distinct", "and", "or", "not", "in",
        "is", "null", "as", "like", "rlike", "with", "on",
    }
    functions = {"array_to_rows", "any_in_array", "ip_contains", "value_exists",
                 "array_contains", "contains", "starts_with", "ends_with",
                 "length", "lower", "upper"}

    out = []
    # Tokenise: strings, comments, identifiers/numbers, punctuation.
    token_re = re.compile(r"('[^']*'|#[^\n]*|[A-Za-z_][A-Za-z0-9_]*|\d+|\s+|.)")
    for tok in token_re.findall(code):
        esc = html.escape(tok)
        low = tok.lower()
        if tok.startswith("'"):
            out.append(f'<span class="s">{esc}</span>')
        elif tok.startswith("#"):
            out.append(f'<span class="c">{esc}</span>')
        elif low in keywords:
            out.append(f'<span class="k">{esc}</span>')
        elif low in functions:
            out.append(f'<span class="fn">{esc}</span>')
        elif tok.isupper() and tok.startswith("LW_"):
            out.append(f'<span class="ds">{esc}</span>')
        elif tok.isdigit():
            out.append(f'<span class="n">{esc}</span>')
        else:
            out.append(esc)
    return "".join(out)


def _render_html(yaml_text: str) -> str:
    """Build a standalone, modern HTML report for a generated LQL query."""
    p = _parse_lql(yaml_text)
    e = html.escape
    title = p["title"] or p["query_id"] or "FortiCNAPP LQL Query"

    chips = "".join(
        f'<span class="chip">{e(s)}</span>' for s in p["sources"]
    ) or '<span class="chip chip-muted">—</span>'

    ret_rows = "".join(
        f"<li><code>{e(f)}</code></li>" for f in p["return_fields"]
    ) or "<li><em>none</em></li>"

    filter_html = (
        f'<pre class="filter">{_highlight_lql(p["filter"])}</pre>'
        if p["filter"] else '<p class="muted">No filter — returns all rows.</p>'
    )

    reason_block = (
        f'<div class="reason"><span class="reason-label">Compliance failure reason</span>'
        f'<p>{e(p["reason"])}</p></div>'
        if p["reason"] else ""
    )

    code_html = _highlight_lql(yaml_text)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
  :root {{
    --navy:#1b1b1b; --red:#da291c; --ink:#1a1a1a; --muted:#4a4a4a;
    --line:#e5e7eb; --bg:#f7f8fa; --card:#ffffff; --code-bg:#1e293b;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    line-height:1.55; }}
  header {{ background:var(--navy); color:#fff; padding:28px 32px; }}
  header .kicker {{ text-transform:uppercase; letter-spacing:.08em; font-size:12px;
    color:#9fb3cd; margin:0 0 6px; }}
  header h1 {{ margin:0; font-size:24px; font-weight:650; }}
  header .qid {{ margin:10px 0 0; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    font-size:13px; color:#cdd9e8; }}
  .wrap {{ max-width:900px; margin:0 auto; padding:28px 32px 56px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:12px;
    padding:22px 24px; margin:0 0 20px; box-shadow:0 1px 2px rgba(16,24,40,.04); }}
  h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:.04em; color:var(--navy);
    border-left:3px solid var(--red); padding-left:10px; margin:0 0 14px; }}
  .chip {{ display:inline-block; background:#eef2f7; color:var(--navy); font-size:13px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; padding:5px 11px;
    border-radius:999px; margin:0 8px 8px 0; border:1px solid #dde4ee; }}
  .chip-muted {{ color:var(--muted); }}
  ul {{ margin:0; padding-left:18px; }} li {{ margin:3px 0; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; }}
  .muted {{ color:var(--muted); font-style:italic; }}
  pre {{ margin:0; overflow:auto; border-radius:10px; }}
  pre.code {{ background:var(--code-bg); color:#e2e8f0; padding:18px 20px; font-size:13px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; line-height:1.6; }}
  pre.filter {{ background:#f3f5f8; color:#1e293b; padding:14px 16px; font-size:13px;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; border:1px solid var(--line); }}
  .reason {{ background:#fff5f4; border:1px solid #f6cdc8; border-radius:10px;
    padding:14px 16px; }}
  .reason-label {{ text-transform:uppercase; letter-spacing:.04em; font-size:11px;
    color:var(--red); font-weight:650; }}
  .reason p {{ margin:4px 0 0; }}
  footer {{ color:var(--muted); font-size:12px; text-align:center; padding:0 0 32px; }}
  /* syntax */
  .k  {{ color:#93c5fd; font-weight:600; }}
  .fn {{ color:#c4b5fd; }}
  .ds {{ color:#6ee7b7; }}
  .s  {{ color:#fcd34d; }}
  .c  {{ color:#94a3b8; font-style:italic; }}
  .n  {{ color:#f9a8d4; }}
  pre.filter .k {{ color:#2563eb; }} pre.filter .fn {{ color:#7c3aed; }}
  pre.filter .ds {{ color:#059669; }} pre.filter .s {{ color:#b45309; }}
  pre.filter .c {{ color:#64748b; }} pre.filter .n {{ color:#be185d; }}
</style>
</head>
<body>
<header>
  <p class="kicker">FortiCNAPP · LQL Query</p>
  <h1>{e(title)}</h1>
  <p class="qid">{e(p["query_id"])}</p>
</header>
<div class="wrap">
  <div class="card">
    <h2>Data sources</h2>
    {chips}
  </div>
  <div class="card">
    <h2>Filter logic</h2>
    {filter_html}
  </div>
  <div class="card">
    <h2>Returned fields</h2>
    <ul>{ret_rows}</ul>
    {reason_block}
  </div>
  <div class="card">
    <h2>Full LQL</h2>
    <pre class="code">{code_html}</pre>
  </div>
  <footer>Generated {e(generated)} · ready for <code>lacework query create --file &lt;file&gt;</code></footer>
</div>
</body>
</html>
"""


def _save_html(yaml_text: str, query_id: str) -> str | None:
    if not query_id:
        return None
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, f"{query_id}.html")
    with open(path, "w") as f:
        f.write(_render_html(yaml_text))
    return path


def _extract_lql(yaml_or_lql: str) -> str:
    text = _clean_output(yaml_or_lql)
    if "queryText:" not in text:
        return text.strip()
    lines, in_block, block_indent, lql_lines = text.splitlines(), False, 0, []
    for line in lines:
        if not in_block and line.strip().startswith("queryText:"):
            in_block = True
            block_indent = 0  # detected from first content line
            continue
        if in_block:
            if not line.strip():
                lql_lines.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if block_indent == 0:
                block_indent = indent  # lock on to whatever indent the YAML uses (1 or 2 spaces)
            if indent >= block_indent:
                lql_lines.append(line[block_indent:])
            else:
                break
    return "\n".join(lql_lines).strip()


def _md_cell(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list]) -> str:
    """Render a Markdown table (pipes/newlines in cells are escaped)."""
    lines = [
        "| " + " | ".join(_md_cell(h) for h in headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(lines)


def _format_results(data: list[dict], max_rows: int = 200) -> str:
    if not data:
        return "Query returned no results."
    keys = list(data[0].keys())
    out = _md_table(keys, [[r.get(k, "") for k in keys] for r in data[:max_rows]])
    if len(data) > max_rows:
        out += f"\n\n… {len(data)-max_rows} more rows not shown (total: {len(data)})"
    return out
