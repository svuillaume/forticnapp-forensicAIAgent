"""Tools for writing, saving, running and reading LQL queries."""
import os
import urllib.error
from datetime import datetime, timedelta, timezone

import lql_sources
import lw_api
from lql_prompt import REPORT_WORKFLOW, SYSTEM_PROMPT
from lql_report import OUTPUT_DIR, _clean_output, _extract_lql, _format_results, _query_id, _save_html, _save_query


# ── Datasource grounding ──────────────────────────────────────────────────────

_catalog: list = []


def _datasources() -> list:
    if not _catalog:
        try:
            _catalog.extend(lw_api._lw_request("GET", "/api/v2/Datasources").get("data", []))
        except (RuntimeError, ValueError, urllib.error.URLError):
            pass
    return _catalog


def _config_keys(name: str) -> list:
    """Key names (never values) found in RESOURCE_CONFIG."""
    now = datetime.now(timezone.utc)
    resp = lw_api._lw_request("POST", "/api/v2/Queries/execute", {
        "query": {"queryText": "{ source { %s } return distinct { RESOURCE_CONFIG } }" % name},
        "arguments": [
            {"name": "StartTimeRange", "value": (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"name": "EndTimeRange", "value": now.strftime("%Y-%m-%dT%H:%M:%SZ")},
        ],
    })
    configs = [r.get("RESOURCE_CONFIG") for r in resp.get("data", [])[:20]]
    return list(dict.fromkeys(k for c in configs if isinstance(c, dict) for k in c))


def _grounding(requirement: str) -> str:
    return lql_sources.grounding(_datasources(), requirement, _config_keys)


def get_token() -> str:
    """Test FortiCNAPP API credentials. Run this first to verify your .env is correct."""
    lw_api._lw_token, lw_api._lw_token_expiry = None, 0.0
    try:
        token = lw_api._get_token()
        return (
            f"✅ Authentication successful.\n"
            f"Account : {lw_api._lw_base_url()}\n"
            f"Token   : {token[:20]}… (truncated)\n"
            f"Expires : ~60 min from now"
        )
    except Exception as e:
        return f"❌ Authentication failed:\n{e}"


def generate_lql(requirement: str) -> str:
    """Generate a FortiCNAPP LQL YAML query from a plain-English security requirement.

    No LLM call happens inside the server — this hands the grounding prompt and
    your requirement to the calling agent, which writes the LQL itself. Once you
    have the YAML, call save_lql(yaml_text) to persist it and render its HTML.

    Args:
        requirement: What to detect, e.g. "Find EC2 instances outside Canada"
    """
    return (
        SYSTEM_PROMPT
        + "\n\n" + _grounding(requirement)
        + f"\n\nRequirement: {requirement}\n\n"
        "Do this end to end, without stopping to ask:\n"
        "  1. Write the LQL YAML per the rules above and call save_lql with it.\n"
        "  2. Call run_lql with the query and read the results.\n"
        "  3. " + REPORT_WORKFLOW
    )


def save_lql(yaml_text: str) -> str:
    """Save a generated LQL YAML (from the generate_lql prompt) to lql_queries/<queryId>.yaml
    and render its HTML query-definition report.

    Args:
        yaml_text: The LQL YAML block to save, as produced from the generate_lql prompt
    """
    cleaned = _clean_output(yaml_text)
    query_id = _query_id(cleaned)
    if not query_id:
        return ("Error: YAML needs a `queryId:` line whose value uses only letters, digits, "
                "'_', '-' and '.' (e.g. Custom_AWS_EC2_MyQuery). Nothing was saved.")
    if "queryText:" not in cleaned or "source" not in cleaned or "{" not in cleaned:
        return "Error: YAML needs a `queryText:` block with a `{ source {...} ... }` LQL body. Nothing was saved."
    path = _save_query(cleaned)
    html_path = _save_html(cleaned, query_id)

    # Render the YAML inside a fenced code block so clients (Claude Desktop)
    # highlight it in a code box. The saved .yaml file stays fence-free for the CLI.
    out = f"```yaml\n{cleaned}\n```"
    if path:
        out += f"\n\nSaved: `{path}`"
    if html_path:
        out += f"\nHTML report: `{html_path}`"
    return out


def run_lql(query: str, start_time: str = "", end_time: str = "") -> str:
    try:
        query_text = _extract_lql(query)
        if not query_text:
            return "Error: could not extract LQL query text."

        now   = datetime.now(timezone.utc)
        start = start_time or (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        end   = end_time   or now.strftime("%Y-%m-%dT%H:%M:%SZ")

        resp  = lw_api._lw_request("POST", "/api/v2/Queries/execute", {
            "query": {"queryText": query_text},
            "arguments": [
                {"name": "StartTimeRange", "value": start},
                {"name": "EndTimeRange",   "value": end},
            ],
        })
        rows  = resp.get("data", [])
        total = (resp.get("paging") or {}).get("totalRows", len(rows))
        summary = f"Results: {len(rows)} rows"
        if total > len(rows):
            summary += f" (total: {total})"
        summary += f" | {start} → {end}\n\n"

        if not rows and (hint := lql_sources.rlike_hint(query_text)):
            summary += hint + "\n\n"

        return summary + _format_results(rows)

    except (ValueError, RuntimeError) as e:
        hint = lql_sources.error_hint(_datasources(), str(e))
        return f"Error: {e}\n{hint}".rstrip()
    except urllib.error.URLError as e:
        return f"Network error: {e}"


def list_queries() -> str:
    """List all previously generated LQL query YAML files in lql_queries/."""
    if not os.path.exists(OUTPUT_DIR):
        return "No queries yet. Use generate_lql to create one."
    files = sorted(f for f in os.listdir(OUTPUT_DIR) if f.endswith(".yaml"))
    if not files:
        return "No queries yet. Use generate_lql to create one."
    lines = [f"Saved queries in {OUTPUT_DIR}/:", ""]
    for f in files:
        lines.append(f"  {f}  ({os.path.getsize(os.path.join(OUTPUT_DIR, f))} bytes)")
    lines.append(f"\nTotal: {len(files)} file(s)")
    return "\n".join(lines)


def read_report(filename: str) -> str:
    """Read the full contents of a saved .yaml/.md/.html file from lql_queries/ by filename.

    Use this to pull a previously saved report's content back into context — e.g. to render
    an .html report as a Claude Artifact in a client (like Claude Desktop) that can't read
    files directly. Returns the raw file content as text.

    Args:
        filename: Filename only (no path), e.g. "Custom_AWS_S3_PublicInternetAccess_results.html"
    """
    base = os.path.basename(filename)
    if base != filename or not base.lower().endswith((".yaml", ".md", ".html")):
        return "Error: filename must be a bare .yaml/.md/.html filename, no path components."
    path = os.path.join(OUTPUT_DIR, base)
    if not os.path.isfile(path):
        return f"Error: {base} not found in {OUTPUT_DIR}/. Use list_queries to see what's saved."
    with open(path) as f:
        return f.read()


TOOLS = (get_token, save_lql, run_lql, list_queries, read_report,)
