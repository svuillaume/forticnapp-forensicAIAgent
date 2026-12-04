"""Tools for non-compliance, alerts, risky hosts, inventory, data posture and vulnerabilities."""
import json
from datetime import datetime, timedelta, timezone

from lql_report import _md_table
import lw_api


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
        resp = lw_api._lw_request("POST", "/api/v2/Configs/ComplianceEvaluations/search", {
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
        resp = lw_api._lw_request("POST", "/api/v2/Alerts/search", {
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
            resp = lw_api._lw_request("POST", "/api/v2/Vulnerabilities/Hosts/search", {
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
    csp_norm = lw_api._canonical_csp(csp)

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
        payload = lw_api._lw_request("POST", "/api/v2/Inventory/search", body)
    except RuntimeError as e:
        if "dataClassification" not in str(e):
            return f"API error: {e}"
        payload = {}

    # On tenants without DSPM the API returns an empty body, or rejects the field with
    # a 400, when dataClassification is in returns — retry without it.
    if not payload:
        body["returns"] = base_returns
        try:
            payload = lw_api._lw_request("POST", "/api/v2/Inventory/search", body)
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
        {"field": "csp", "expression": "eq", "value": lw_api._canonical_csp(csp)},
    ]
    if urn:
        filters.append({"field": "resourceUrn", "expression": "eq", "value": urn})
    if severity:
        filters.append({"field": "severity", "expression": "eq", "value": severity.capitalize()})

    body: dict = {"filters": filters, "limit": min(limit, 1000)}

    try:
        payload = lw_api._lw_request("POST", "/api/v2/Dspm/DataFindings/search", body)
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
        resp = lw_api._lw_request("POST", "/api/v2/Vulnerabilities/Hosts/search", body)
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


TOOLS = (top_noncompliances, top_alerts, top_risky_hosts, inventory_search, dspm_findings, vuln_packages,)
