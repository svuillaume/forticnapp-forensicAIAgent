#!/usr/bin/env python3
"""
FortiCNAPP LQL MCP Server
Exposes LQL query generation and execution as MCP tools for Claude Desktop / Claude Code.

Prompts:
  generate_lql       — plain English → grounding prompt (SYSTEM_PROMPT + requirement)
                       for the calling agent to write the LQL YAML itself; no LLM
                       call happens inside this server

Tools:
  get_token          — verify FortiCNAPP API credentials
  save_lql           — save LQL YAML (from the generate_lql prompt) to lql_queries/
                       and render its HTML query-definition report
  run_lql            — execute LQL against the FortiCNAPP REST API; returns raw data
                       (interpreting it into a report is the calling agent's job)
  list_queries       — list saved YAML files
  top_noncompliances — top non-compliant CIS policies (AWS / AZURE / GCP)
  top_alerts         — top open alerts by severity + internet exposure
  top_risky_hosts    — most vulnerable hosts by host risk score
  inventory_search   — search Resource Inventory (config, compliance, DSPM data classification)
  dspm_findings      — DSPM data classification findings (PII, PCI, PHI, secrets) per resource
  vuln_packages      — software package CVEs from agentless scanner, filterable by
                       package name, CVE ID, severity, fixable status, host risk score,
                       and internet exposure (e.g. risk ≥ 8 + internet-exposed)

FortiCNAPP credentials (.env in same directory):
  LW_ACCOUNT   subdomain only, e.g. "partner-demo"
  LW_KEY_ID    API key ID
  LW_SECRET    API key secret
"""

import html
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta

import lql_sources

_HERE = os.path.dirname(os.path.abspath(__file__))

from mcp.server.fastmcp import FastMCP

# ── Config ────────────────────────────────────────────────────────────────────

# Static paths
OUTPUT_DIR  = os.path.join(_HERE, "lql_queries")

# ── System prompt ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are a FortiCNAPP LQL query generator.

Your ONLY job: read a natural language security requirement and output a valid LQL query.
Do NOT explain, chat, or add any text outside the output template below.
If the requirement is unclear, output the query for the most reasonable interpretation — never ask questions.

OUTPUT FORMAT — copy this structure exactly, fill in the placeholders:

# <one-line description of what the query detects>
---
queryId: Custom_<Cloud>_<Service>_<PascalCaseDescription>
queryText: |-
 {
     source {
         <DATASOURCE_NAME>
     }
     filter {
         <boolean filter expression>
     }
     return distinct {
         ACCOUNT_ALIAS,
         ACCOUNT_ID,
         ARN as RESOURCE_KEY,
         RESOURCE_REGION,
         RESOURCE_TYPE,
         SERVICE,
         '<PascalCaseFailureReason>' as COMPLIANCE_FAILURE_REASON
     }
 }

STRICT RULES:
- Output ONLY the block above. No prose, no CLI lines, no notes, no markdown fences.
- queryId must start with Custom_
- Always use return distinct { }
- Always include all 7 fields: ACCOUNT_ALIAS, ACCOUNT_ID, ARN as RESOURCE_KEY, RESOURCE_REGION, RESOURCE_TYPE, SERVICE, COMPLIANCE_FAILURE_REASON
- COMPLIANCE_FAILURE_REASON must be a PascalCase string literal
- queryText indentation: 1 space YAML block scalar indent, then 4 spaces inside the LQL braces
- RLIKE is a KEYWORD, never a function. Write `FIELD RLIKE 'regex'` and `NOT FIELD RLIKE 'regex'`.
  NEVER write RLIKE(FIELD, 'regex') — the function-call form is INVALID and will be rejected.
- Identifiers are case-sensitive: ACCOUNT_ID ≠ account_id.
- Reserved words — never use as identifiers: EXPR JOIN LIMIT OUTER PARAMINFO PROPERTIES SELECT SQL TYPE VARIANT WHERE

═══════════════════════════════════════════
LQL QUERY STRUCTURE
═══════════════════════════════════════════

{
    source { <datasource(s)> }
    [filter { <boolean expression> }]
    return [distinct] { <columns> }
}

UNIVERSAL FIELDS (all LW_CFG_* datasources):
  ACCOUNT_ID, ACCOUNT_ALIAS, RESOURCE_REGION, RESOURCE_TYPE, RESOURCE_ID,
  SERVICE, ARN, RESOURCE_CONFIG (JSON), RESOURCE_TAGS (JSON)

═══════════════════════════════════════════
AWS DATASOURCES
═══════════════════════════════════════════
  LW_CFG_AWS_EC2_INSTANCES          LW_CFG_AWS_EC2_SECURITY_GROUPS
  LW_CFG_AWS_EC2_VOLUMES            LW_CFG_AWS_EC2_VPCS
  LW_CFG_AWS_IAM_USERS              LW_CFG_AWS_IAM_ROLES
  LW_CFG_AWS_IAM_POLICIES           LW_CFG_AWS_IAM_USERS_LIST_ACCESS_KEYS
  LW_CFG_AWS_IAM_USERS_GET_CREDENTIAL_REPORT   (MFA, passwords, key age)
  LW_CFG_AWS_S3                     LW_CFG_AWS_S3_GET_BUCKET_ENCRYPTION
  LW_CFG_AWS_S3_GET_BUCKET_POLICY   LW_CFG_AWS_RDS_DB_INSTANCES
  LW_CFG_AWS_LAMBDA                 LW_CFG_AWS_EKS_CLUSTERS
  LW_CFG_AWS_CLOUDTRAIL             LW_CFG_AWS_REDSHIFT_CLUSTERS

AZURE DATASOURCES:
  LW_CFG_AZURE_COMPUTE_VIRTUALMACHINES   LW_CFG_AZURE_STORAGE_STORAGEACCOUNTS
  LW_CFG_AZURE_SQL_SERVERS               LW_CFG_AZURE_KEYVAULT_VAULTS
  LW_CFG_AZURE_NETWORK_NETWORKSECURITYGROUPS  LW_CFG_AZURE_AUTHORIZATION_ROLEASSIGNMENTS

GCP DATASOURCES:
  LW_CFG_GCP_COMPUTE_INSTANCE       LW_CFG_GCP_STORAGE_BUCKET
  LW_CFG_GCP_SQLADMIN_INSTANCE      LW_CFG_GCP_STORAGE_BUCKET_IAMPOLICY
  LW_CFG_GCP_COMPUTE_FIREWALL

HOST / AGENT TELEMETRY (LW_HE_*) — rolling ~7-day window, NOT LW_CFG universal fields:
  LW_HE_MACHINES        host metadata: MID, HOSTNAME, OS, TAGS
  LW_HE_PROCESSES       processes: MID, EXE_PATH, CMDLINE, USERNAME, PROCESS_NAME
  LW_HE_PACKAGES        installed packages
  LW_HE_USERS           host user accounts
  LW_HE_CONTAINERS      containers: MID, CONTAINER_NAME, CONTAINER_ID
  LW_HE_IMAGES          images: MID, IMAGE_ID, REPO, TAG
  LW_HE_FILES           file telemetry
  Join LW_HE_* sources by MID / CONTAINER_ID — some tenants reject multi-source joins,
  so chain single-source queries instead.

═══════════════════════════════════════════
OPERATORS & FUNCTIONS
═══════════════════════════════════════════
  Comparison:  =  !=  <  >  <=  >=
  Set:         IN (v1, v2)   NOT IN (...)
  Pattern:     LIKE 'pat%'   RLIKE 'regex'
  Logical:     AND  OR  NOT
  Null:        IS NULL   IS NOT NULL
  JSON:        FIELD:jsonPath   FIELD:jsonPath::Type
  Array:       array_to_rows(arr)   ANY_IN_ARRAY(arr, v1, v2)   ARRAY_CONTAINS(arr, v)
  IP:          IP_CONTAINS(cidr, ip)
  String:      CONTAINS(s,sub)  STARTS_WITH(s,p)  ENDS_WITH(s,s)  LENGTH(s)  LOWER(s)  UPPER(s)
  JSON test:   VALUE_EXISTS(FIELD:jsonPath)     -- true when the JSON path is present
  Cast:        FIELD:jsonPath::String | ::Number | ::Boolean | ::Timestamp
  NOTE: RLIKE is keyword form only and must match the WHOLE value: never start with ^;
        use 'abc.*' for a prefix and '.*abc.*' for contains. Prefer LIKE.

═══════════════════════════════════════════
GEOGRAPHIC REGION PATTERNS
═══════════════════════════════════════════
  AWS Canada:    ca-central-1  ca-west-1       → RESOURCE_REGION LIKE 'ca-%'
  AWS US:        us-east-1  us-east-2  us-west-1  us-west-2
  Azure Canada:  canadacentral  canadaeast      → RESOURCE_REGION LIKE 'canada%'
  GCP Canada:    northamerica-northeast1  northamerica-northeast2
                                               → RESOURCE_REGION LIKE 'northamerica-northeast%'

  Prefer explicit sets when the list is short and known:
    RESOURCE_REGION NOT IN ('ca-central-1', 'ca-west-1')      -- AWS outside Canada
    RESOURCE_REGION NOT IN ('canadacentral', 'canadaeast')    -- Azure outside Canada

═══════════════════════════════════════════
EXAMPLES
═══════════════════════════════════════════

EC2 outside Canada:
  source { LW_CFG_AWS_EC2_INSTANCES }
  filter { NOT RESOURCE_REGION LIKE 'ca-%' }

S3 without encryption:
  source { LW_CFG_AWS_S3_GET_BUCKET_ENCRYPTION }
  filter { NOT VALUE_EXISTS(RESOURCE_CONFIG:ServerSideEncryptionConfiguration) }

IAM users without MFA:
  source { LW_CFG_AWS_IAM_USERS_GET_CREDENTIAL_REPORT }
  filter { RESOURCE_CONFIG:mfa_active = 'false' and RESOURCE_CONFIG:password_enabled = 'true' }

Security groups open SSH:
  source { LW_CFG_AWS_EC2_SECURITY_GROUPS a,
           array_to_rows(a.RESOURCE_CONFIG:IpPermissions) as (ip_permissions),
           array_to_rows(ip_permissions:IpRanges) as (ip_ranges) }
  filter { ip_permissions:FromPort <= 22 and ip_permissions:ToPort >= 22
           and ip_ranges:CidrIp = '0.0.0.0/0' }
"""

REPORT_WORKFLOW = (
    "Present the results as a report in the chat, using exactly this structure, with all matching rows in "
    "a Markdown table (follow any file-format instructions from the user or project):\n"
    "  Title — '# <title>' then '*Generated: <date> · Datasource: <Configuration|Activity> · Time Window: <window>*'\n"
    "  1. What — The Request (one sentence); What This Query Does (plain-English logic, inventory vs finding); "
    "Scope table (Cloud Provider, Resource Type, Datasource, Accounts, Regions, Time Window)\n"
    "  2. How (LQL Generated) — Query File path; the full query in a code block; Query Logic; "
    "Assumptions and Limitations\n"
    "  3. Output — Execution Summary table (Total Scanned, Matching, Match %, Affected Accounts, Affected "
    "Regions, Status; this tool does not return the scanned total, so run a second count query on the same "
    "datasource without the filter); Matching Resources table of ALL rows; Key Findings\n"
    "  4. Security Assessment — Finding Classification; Severity; Risk Description; Compliance Impact; "
    "False Positives / Exceptions\n"
    "  5. Remediation — Recommended Actions; CLI for ONLY the CSP the finding is on (AWS/Azure/GCP, never all "
    "three); Validation; Operational Considerations\n"
    "  6. Conclusion — Summary (N of M, %); Security Posture; Priority; Next Step; Final Assessment\n"
    "Mark anything the query did not verify as unverified."
)

# ── Datasource grounding ──────────────────────────────────────────────────────

_catalog: list = []


def _datasources() -> list:
    if not _catalog:
        try:
            _catalog.extend(_lw_request("GET", "/api/v2/Datasources").get("data", []))
        except (RuntimeError, ValueError, urllib.error.URLError):
            pass
    return _catalog


def _config_keys(name: str) -> list:
    """Key names (never values) found in RESOURCE_CONFIG."""
    now = datetime.now(timezone.utc)
    resp = _lw_request("POST", "/api/v2/Queries/execute", {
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



# ── FortiCNAPP API ────────────────────────────────────────────────────────────

_lw_token: str | None = None
_lw_token_expiry: float = 0.0


_CSP_CANONICAL = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}


def _canonical_csp(csp: str) -> str:
    return _CSP_CANONICAL.get(csp.lower(), csp)


def _lw_base_url() -> str:
    account = os.getenv("LW_ACCOUNT", "").strip()
    if not account:
        raise ValueError("LW_ACCOUNT not set — add it to .env (e.g. LW_ACCOUNT=mycompany)")
    if account.endswith(".lacework.net"):
        return f"https://{account}"
    return f"https://{account}.lacework.net"


def _get_token() -> str:
    global _lw_token, _lw_token_expiry
    if _lw_token and time.time() < _lw_token_expiry - 60:
        return _lw_token

    key_id  = (os.getenv("LW_KEY_ID") or os.getenv("LW_API_KEY_ID", "")).strip()
    secret  = (os.getenv("LW_SECRET") or os.getenv("LW_API_KEY_SECRET", "")).strip()
    if not key_id or not secret:
        raise ValueError("LW_KEY_ID and LW_SECRET not set — add them to .env")

    req = urllib.request.Request(
        f"{_lw_base_url()}/api/v2/access/tokens",
        data=json.dumps({"keyId": key_id, "expiryTime": 3600}).encode(),
        headers={"Content-Type": "application/json", "X-LW-UAKS": secret},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        hint = ""
        if e.code == 404:
            hint = f"\nHint: Check LW_ACCOUNT='{os.getenv('LW_ACCOUNT')}' — use just the subdomain."
        elif e.code in (401, 403):
            hint = "\nHint: Invalid key ID or secret — regenerate at Settings → API Keys."
        raise RuntimeError(f"Token request failed ({e.code}): {body}{hint}") from e

    _lw_token = data["token"]
    _lw_token_expiry = time.time() + 3600
    return _lw_token


def _lw_request(method: str, path: str, body: dict | None = None) -> dict:
    headers = {
        "Authorization": f"Bearer {_get_token()}",
        "Content-Type": "application/json",
    }
    sub_account = os.getenv("LW_SUB_ACCOUNT", "").strip()
    if sub_account:
        headers["Account-Name"] = sub_account
    req = urllib.request.Request(
        f"{_lw_base_url()}{path}",
        data=json.dumps(body).encode() if body else None,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        body = e.read()
        if not body.strip():
            return {}
        raise RuntimeError(f"API error {e.code}: {body.decode('utf-8', errors='replace')}") from e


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


# ── MCP server init ───────────────────────────────────────────────────────────

mcp = FastMCP("FortiCNAPP LQL")


# ── Tools ─────────────────────────────────────────────────────────────────────

@mcp.tool()
def get_token() -> str:
    """Test FortiCNAPP API credentials. Run this first to verify your .env is correct."""
    global _lw_token, _lw_token_expiry
    _lw_token, _lw_token_expiry = None, 0.0
    try:
        token = _get_token()
        return (
            f"✅ Authentication successful.\n"
            f"Account : {_lw_base_url()}\n"
            f"Token   : {token[:20]}… (truncated)\n"
            f"Expires : ~60 min from now"
        )
    except Exception as e:
        return f"❌ Authentication failed:\n{e}"


@mcp.prompt()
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


@mcp.tool()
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


_RUN_LQL_DESC = (
    "Execute an LQL query against the FortiCNAPP REST API and return the rows as a Markdown table.\n\n"
    "Accepts a raw LQL block or the full YAML from the generate_lql prompt / save_lql. "
    "LW_CFG_* (config/CSPM) datasources ignore the time range; LW_HE_* / LW_TA_* (activity) default to the last 7 days. "
    "The tool returns raw data only; it never writes a report.\n\n"
    "REPORTING (standing instructions for this tool — apply them every time you present results to the user): "
    + REPORT_WORKFLOW + "\n\n"
    "Args:\n"
    "    query:      Raw LQL block or YAML from generate_lql / save_lql\n"
    "    start_time: ISO-8601 start, e.g. \"2024-01-01T00:00:00Z\" (optional)\n"
    "    end_time:   ISO-8601 end   (optional, defaults to now)"
)


@mcp.tool(description=_RUN_LQL_DESC)
def run_lql(query: str, start_time: str = "", end_time: str = "") -> str:
    try:
        query_text = _extract_lql(query)
        if not query_text:
            return "Error: could not extract LQL query text."

        now   = datetime.now(timezone.utc)
        start = start_time or (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        end   = end_time   or now.strftime("%Y-%m-%dT%H:%M:%SZ")

        resp  = _lw_request("POST", "/api/v2/Queries/execute", {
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


@mcp.tool()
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


@mcp.tool()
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


@mcp.tool()
def top_noncompliances(cloud: str = "AWS", limit: int = 10) -> str:
    """Get the top non-compliant CIS policy violations across your cloud accounts.

    Queries the Compliance Evaluations API, groups violations by policy ID,
    and returns the most impactful non-compliant items sorted by severity then
    violation count.

    Args:
        cloud:  Cloud provider — AWS, AZURE, or GCP (default: AWS)
        limit:  Number of top policies to return (default: 10)
    """
    dataset_map = {"AWS": "AwsCompliance", "AZURE": "AzureCompliance", "GCP": "GcpCompliance"}
    dataset = dataset_map.get(cloud.upper())
    if not dataset:
        return f"Error: cloud must be AWS, AZURE, or GCP (got '{cloud}')"

    now   = datetime.now(timezone.utc)
    start = (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end   = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

    try:
        resp = _lw_request("POST", "/api/v2/Configs/ComplianceEvaluations/search", {
            "timeFilter": {"startTime": start, "endTime": end},
            "dataset": dataset,
            "filters": [{"field": "status", "expression": "eq", "value": "NonCompliant"}],
            "returns": ["id", "recommendation", "severity", "status", "resource", "region", "account"],
        })
    except RuntimeError as e:
        return f"API error: {e}"

    rows = resp.get("data", [])
    if not rows:
        return f"No non-compliant items found for {cloud} CIS in the last 24 hours."

    # Aggregate: group by policy id, count violations per policy
    policies: dict[str, dict] = {}
    for r in rows:
        pid = r.get("id", "unknown")
        if pid not in policies:
            policies[pid] = {
                "id":             pid,
                "recommendation": r.get("recommendation", ""),
                "severity":       r.get("severity", "Info"),
                "violations":     0,
            }
        policies[pid]["violations"] += 1

    # Sort by severity then violation count (descending)
    ranked = sorted(
        policies.values(),
        key=lambda p: (sev_order.get(p["severity"], 9), -p["violations"])
    )[:limit]

    table = _md_table(
        ["#", "Severity", "Violations", "Policy ID", "Recommendation"],
        [[i, p["severity"], p["violations"], p["id"], (p["recommendation"] or "")[:80]]
         for i, p in enumerate(ranked, 1)],
    )
    return (
        f"Top {len(ranked)} Non-Compliant CIS Policies — {cloud}  ({start[:10]} → {end[:10]}, last 24h)\n\n"
        f"{table}\n\n"
        f"Total non-compliant findings: {len(rows)} across {len(policies)} distinct policies"
    )


@mcp.tool()
def top_alerts(days: int = 7, limit: int = 20) -> str:
    """Get top open alerts ranked by severity and internet exposure.

    Returns Critical and High severity alerts first, flagging those on
    internet-exposed resources. Covers the specified number of past days.

    Args:
        days:   Number of past days to search (default: 7)
        limit:  Max alerts to return (default: 20)
    """
    now   = datetime.now(timezone.utc)
    start = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end   = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    sev_order     = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    exposure_flag = {"InternetExposed": "🌐", "NotExposed": "", "UnknownInternetExposure": "?"}

    try:
        resp = _lw_request("POST", "/api/v2/Alerts/search", {
            "timeFilter": {"startTime": start, "endTime": end},
            "filters": [{"field": "status", "expression": "eq", "value": "Open"}],
            "returns": ["alertId", "alertType", "severity", "status",
                        "reachability", "internetExposure", "startTime",
                        "derivedFields"],
        })
    except RuntimeError as e:
        return f"API error: {e}"

    rows = resp.get("data", [])
    if not rows:
        return f"No open alerts in the last {days} days."

    # Sort by severity then internet exposure (exposed first)
    def _sort_key(a):
        sev = sev_order.get(a.get("severity", "Info"), 4)
        exposed = 0 if a.get("internetExposure") == "InternetExposed" else 1
        return (sev, exposed)

    ranked = sorted(rows, key=_sort_key)[:limit]

    table = _md_table(
        ["#", "Severity", "Exposed", "Alert type", "Alert ID", "Time"],
        [[i, a.get("severity", ""), exposure_flag.get(a.get("internetExposure", ""), "?"),
          a.get("alertType") or "", a.get("alertId", ""), (a.get("startTime") or "")[:16]]
         for i, a in enumerate(ranked, 1)],
    )
    internet_exposed = sum(1 for a in ranked if a.get("internetExposure") == "InternetExposed")
    critical_high    = sum(1 for a in ranked if a.get("severity") in ("Critical", "High"))
    return (
        f"Top {len(ranked)} Open Alerts — last {days} days  ({start[:10]} → {end[:10]})\n\n"
        f"{table}\n\n"
        f"Total open alerts in period: {len(rows)}\n"
        f"Critical/High in top {len(ranked)}: {critical_high}  |  Internet-exposed 🌐: {internet_exposed}"
    )


@mcp.tool()
def top_risky_hosts(days: int = 7, limit: int = 10) -> str:
    """Get the most vulnerable hosts ranked by Lacework host risk score.

    Filters for Critical and High severity vulnerabilities and groups by host,
    returning those with the highest cumulative risk scores. Useful for
    prioritising patch remediation efforts.

    Args:
        days:   Number of past days to search (default: 7)
        limit:  Number of top hosts to return (default: 10)
    """
    now   = datetime.now(timezone.utc)
    start = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end   = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    all_vulns: list[dict] = []
    try:
        for severity in ("Critical", "High"):
            resp = _lw_request("POST", "/api/v2/Vulnerabilities/Hosts/search", {
                "timeFilter": {"startTime": start, "endTime": end},
                "filters": [{"field": "severity", "expression": "eq", "value": severity}],
                "returns": ["mid", "vulnId", "severity", "status", "cveRiskScore",
                            "hostRiskScore", "machineTags", "featureKey", "fixInfo", "evalCtx"],
            })
            all_vulns.extend(resp.get("data", []))
    except RuntimeError as e:
        return f"API error: {e}"

    if not all_vulns:
        return f"No Critical/High host vulnerabilities found in the last {days} days."

    # Aggregate by host (mid), keep max hostRiskScore, count vulns
    hosts: dict[str, dict] = {}
    for v in all_vulns:
        mid      = str(v.get("mid", "unknown"))
        tags     = v.get("machineTags") or {}
        hostname = tags.get("Hostname") or tags.get("hostname") or v.get("evalCtx", {}).get("hostname") or mid
        account  = tags.get("Account") or tags.get("account") or ""
        h_score  = float(v.get("hostRiskScore") or 0)
        c_score  = float(v.get("cveRiskScore") or 0)

        if mid not in hosts:
            hosts[mid] = {
                "hostname":      hostname,
                "account":       account,
                "hostRiskScore": h_score,
                "maxCveScore":   c_score,
                "critical":      0,
                "high":          0,
                "fixable":       0,
            }
        else:
            hosts[mid]["hostRiskScore"] = max(hosts[mid]["hostRiskScore"], h_score)
            hosts[mid]["maxCveScore"]   = max(hosts[mid]["maxCveScore"], c_score)

        if v.get("severity") == "Critical":
            hosts[mid]["critical"] += 1
        else:
            hosts[mid]["high"] += 1

        if str(v.get("fixInfo", {}).get("fix_available", "0")) == "1":
            hosts[mid]["fixable"] += 1

    ranked = sorted(hosts.values(), key=lambda h: h["hostRiskScore"], reverse=True)[:limit]

    table = _md_table(
        ["#", "Host risk", "Max CVE", "Critical", "High", "Fixable", "Account", "Hostname"],
        [[i, f"{h['hostRiskScore']:.1f}", f"{h['maxCveScore']:.1f}", h["critical"], h["high"],
          h["fixable"], h["account"], h["hostname"]]
         for i, h in enumerate(ranked, 1)],
    )
    fixable = sum(h["fixable"] for h in ranked)
    return (
        f"Top {len(ranked)} Risky Hosts — last {days} days\n\n"
        f"{table}\n\n"
        f"Unique hosts with Critical/High CVEs: {len(hosts)}  |  Total CVE records: {len(all_vulns)}\n"
        f"Fixable CVEs across top {len(ranked)} hosts: {fixable}"
    )


@mcp.tool()
def inventory_search(
    urn: str = "",
    resource_type: str = "",
    csp: str = "AWS",
    account_id: str = "",
    region: str = "",
    limit: int = 50,
) -> str:
    """Search the FortiCNAPP Resource Inventory.

    Returns inventory records with resource config, compliance status, tags, and
    DSPM data classification when the tenant has DSPM enabled and the resource
    has been scanned. Mirrors the console's Resources view.

    Args:
        urn:           Exact resource URN (e.g. arn:aws:s3:::my-bucket). Overrides other filters.
        resource_type: e.g. 's3:bucket', 'ec2:instance', 'storage:account'
        csp:           AWS | AZURE | GCP (default AWS)
        account_id:    Cloud account ID to scope the search
        region:        Cloud region to scope the search
        limit:         Max records to return (default 50, max 1000)
    """
    # Inventory API is a snapshot — no timeFilter or dataset (those are Compliance API fields)
    csp_norm = _canonical_csp(csp)

    filters: list[dict] = []
    if urn:
        filters.append({"field": "urn", "expression": "eq", "value": urn})
    else:
        if resource_type:
            filters.append({"field": "resourceType", "expression": "eq", "value": resource_type})
        if account_id:
            filters.append({"field": "cloudDetails.accountID", "expression": "eq", "value": account_id})
        if region:
            filters.append({"field": "resourceRegion", "expression": "eq", "value": region})

    base_returns = [
        "csp", "urn", "resourceType", "resourceRegion", "resourceConfig",
        "resourceTags", "cloudDetails", "service", "status",
    ]
    body: dict = {
        "csp": csp_norm,
        "returns": base_returns + ["dataClassification"],
        "limit": min(limit, 1000),
    }
    if filters:
        body["filters"] = filters

    try:
        payload = _lw_request("POST", "/api/v2/Inventory/search", body)
    except RuntimeError as e:
        if "dataClassification" not in str(e):
            return f"API error: {e}"
        payload = {}

    # On tenants without DSPM the API returns an empty body, or rejects the field with
    # a 400, when dataClassification is in returns — retry without it.
    if not payload:
        body["returns"] = base_returns
        try:
            payload = _lw_request("POST", "/api/v2/Inventory/search", body)
        except RuntimeError as e:
            return f"API error: {e}"

    rows   = payload.get("data", [])
    paging = payload.get("paging") or {}

    def _fmt(item: dict) -> dict:
        return {
            "csp":                 item.get("csp"),
            "urn":                 item.get("urn"),
            "resource_type":       item.get("resourceType"),
            "resource_region":     item.get("resourceRegion"),
            "account_id":          (item.get("cloudDetails") or {}).get("accountID"),
            "account_alias":       (item.get("cloudDetails") or {}).get("accountAlias"),
            "service":             item.get("service"),
            "compliance_status":   item.get("status"),
            "tags":                item.get("resourceTags") or {},
            "data_classification": item.get("dataClassification"),
            "resource_config":     item.get("resourceConfig"),
        }

    return json.dumps(
        {
            "count": len(rows),
            "total_rows_available": paging.get("totalRows") or paging.get("rows"),
            "results": [_fmt(r) for r in rows],
        },
        indent=2,
        default=str,
    )


@mcp.tool()
def dspm_findings(
    urn: str = "",
    csp: str = "AWS",
    severity: str = "",
    limit: int = 100,
) -> str:
    """List DSPM data classification findings — files with sensitive data (PII, PCI, PHI, secrets).

    Calls POST /api/v2/Dspm/DataFindings/search. Each finding represents a sensitive-data
    match discovered by DSPM scanning (e.g. Visa card numbers, SSN, passports, email).

    Args:
        urn:      Filter to a specific resource ARN/URN (e.g. arn:aws:s3:::samv-leaky-bucket).
                  Omit to return findings across the whole tenant.
        csp:      AWS | AZURE | GCP (default AWS)
        severity: Optional — Critical | High | Medium | Low | Info
        limit:    Max findings to return (default 100)
    """
    filters: list[dict] = [
        {"field": "csp", "expression": "eq", "value": _canonical_csp(csp)},
    ]
    if urn:
        filters.append({"field": "resourceUrn", "expression": "eq", "value": urn})
    if severity:
        filters.append({"field": "severity", "expression": "eq", "value": severity.capitalize()})

    body: dict = {"filters": filters, "limit": min(limit, 1000)}

    try:
        payload = _lw_request("POST", "/api/v2/Dspm/DataFindings/search", body)
    except RuntimeError as e:
        msg = str(e)
        if "403" in msg or "Unrecognized url" in msg:
            return "DSPM API not available on this tenant (403). Ensure DSPM is enabled and the API key has the DSPM scope in FortiCNAPP → Settings → API Keys."
        return f"Error calling DSPM API: {e}"

    findings = payload.get("data", [])

    def _fmt(f: dict) -> dict:
        return {
            "resource_urn":  f.get("resourceUrn"),
            "data_type":     f.get("dataType"),
            "category":      f.get("category"),
            "severity":      f.get("severity"),
            "file_path":     f.get("filePath"),
            "match_count":   f.get("matchCount"),
            "first_seen":    f.get("firstSeen"),
            "last_seen":     f.get("lastSeen"),
            "masked_sample": f.get("maskedSample"),
        }

    return json.dumps(
        {
            "count": len(findings),
            "filter_urn": urn or None,
            "findings": [_fmt(f) for f in findings],
        },
        indent=2,
        default=str,
    )


@mcp.tool()
def vuln_packages(
    package_name: str = "",
    cve_id: str = "",
    severity: str = "",
    fixable_only: bool = False,
    min_host_risk_score: float = 0.0,
    internet_exposed_only: bool = False,
    days: int = 7,
    limit: int = 50,
) -> str:
    """Search software package vulnerabilities from the FortiCNAPP agentless scanner.

    Uses POST /api/v2/Vulnerabilities/Hosts/search (the agentless endpoint that surfaces
    per-package CVEs — each record includes featureKey.name = package name).
    Queries Critical + High by default; pass severity to narrow to one tier.
    Host risk score and internet-exposure filters are applied client-side.

    lw_InternetExposure field values on this tenant: "Yes" | "No" | "Unknown"

    Args:
        package_name:          Filter by package name substring (e.g. "openssl", "log4j")
        cve_id:                Filter by exact CVE ID (e.g. "CVE-2021-44228")
        severity:              Critical | High | Medium | Low | Info  (blank = Critical+High)
        fixable_only:          Return only CVEs where a fixed version exists
        min_host_risk_score:   Minimum host risk score to include (e.g. 8.0 for score >= 8)
        internet_exposed_only: Return only CVEs on internet-exposed hosts (lw_InternetExposure=Yes)
        days:                  Look-back window in days (default 7)
        limit:                 Max records to display (default 50)
    """
    now   = datetime.now(timezone.utc)
    start = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end   = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    returns = [
        "vulnId", "severity", "status", "cveRiskScore",
        "hostRiskScore", "featureKey", "fixInfo",
        "machineTags", "mid", "evalCtx",
    ]

    def _fetch_sev(sev: str) -> list[dict]:
        body: dict = {
            "timeFilter": {"startTime": start, "endTime": end},
            "filters": [
                {"field": "status",   "expression": "eq", "value": "Active"},
                {"field": "severity", "expression": "eq", "value": sev},
            ],
            "returns": returns,
            "limit": 5000,
        }
        if cve_id:
            body["filters"].append({"field": "vulnId", "expression": "eq", "value": cve_id.upper()})
        resp = _lw_request("POST", "/api/v2/Vulnerabilities/Hosts/search", body)
        return resp.get("data", [])

    severities = [severity.capitalize()] if severity else ["Critical", "High"]
    all_rows: list[dict] = []
    try:
        for sev in severities:
            all_rows.extend(_fetch_sev(sev))
    except RuntimeError as e:
        return f"API error: {e}"

    if not all_rows:
        return f"No active vulnerabilities found in the last {days} days."

    def _pkg_name(r: dict) -> str:
        fk = r.get("featureKey") or {}
        return str(fk.get("name") or "")

    def _is_exposed(r: dict) -> bool:
        tags = r.get("machineTags") or {}
        return str(tags.get("lw_InternetExposure", "")).lower() == "yes"

    def _fix_ok(r: dict) -> bool:
        return str((r.get("fixInfo") or {}).get("fix_available", "0")) == "1"

    def _host_risk(r: dict) -> float:
        return float(r.get("hostRiskScore") or 0)

    rows = all_rows
    if package_name:
        rows = [r for r in rows if package_name.lower() in _pkg_name(r).lower()]
    if fixable_only:
        rows = [r for r in rows if _fix_ok(r)]
    if min_host_risk_score > 0:
        rows = [r for r in rows if _host_risk(r) >= min_host_risk_score]
    if internet_exposed_only:
        rows = [r for r in rows if _is_exposed(r)]

    if not rows:
        applied = []
        if package_name:         applied.append(f"package='{package_name}'")
        if fixable_only:         applied.append("fixable_only=True")
        if min_host_risk_score:  applied.append(f"host_risk>={min_host_risk_score}")
        if internet_exposed_only: applied.append("internet_exposed=True")
        return f"No results after filters: {', '.join(applied)}"

    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    rows.sort(key=lambda r: (
        -_host_risk(r),
        sev_order.get(r.get("severity", "Info"), 4),
        -float(r.get("cveRiskScore") or 0),
    ))

    tag_parts = []
    if min_host_risk_score > 0:     tag_parts.append(f"host risk ≥ {min_host_risk_score}")
    if internet_exposed_only:        tag_parts.append("internet-exposed only")
    if package_name:                 tag_parts.append(f"package~'{package_name}'")
    if cve_id:                       tag_parts.append(f"CVE={cve_id.upper()}")
    if fixable_only:                 tag_parts.append("fixable only")

    lines = [
        f"Software Package Vulnerabilities (agentless) — last {days} days  "
        f"({start[:10]} → {end[:10]})",
    ]
    if tag_parts:
        lines.append("Filters: " + "  |  ".join(tag_parts))
    lines.append(f"Total matching: {len(rows)}  (showing top {min(limit, len(rows))})\n")

    table_rows = []
    for i, r in enumerate(rows[:limit], 1):
        tags = r.get("machineTags") or {}
        ctx  = r.get("evalCtx") or {}
        table_rows.append([
            i, r.get("severity", ""), f"{float(r.get('cveRiskScore') or 0):.1f}",
            f"{_host_risk(r):.1f}", tags.get("lw_InternetExposure", "?"),
            "Y" if _fix_ok(r) else "", r.get("vulnId", ""), _pkg_name(r),
            tags.get("Hostname") or ctx.get("hostname") or "",
        ])
    lines.append(_md_table(
        ["#", "Severity", "CVE score", "Host risk", "Exposed", "Fix", "CVE ID", "Package", "Hostname"],
        table_rows,
    ))

    fixable_count  = sum(1 for r in rows if _fix_ok(r))
    exposed_count  = sum(1 for r in rows if _is_exposed(r))
    critical_count = sum(1 for r in rows if r.get("severity") == "Critical")
    high_count     = sum(1 for r in rows if r.get("severity") == "High")

    lines.append(
        f"\nCritical: {critical_count}  |  High: {high_count}  |  "
        f"Fixable: {fixable_count}  |  Internet-exposed: {exposed_count}"
    )
    return "\n".join(lines)


# Read-only investigation tools (alerts, threat, forensic, compliance, vulnerability, query).
import sys
import forensic_tools
forensic_tools.register(mcp, sys.modules[__name__])


if __name__ == "__main__":
    mcp.run()
