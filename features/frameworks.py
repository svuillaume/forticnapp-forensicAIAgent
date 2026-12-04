"""FortiCNAPP compliance frameworks (report definitions) and their current violations."""
import re
import sys
import urllib.error
from datetime import datetime, timezone, timedelta

from security import creds

DATASETS = {'AWS': 'AwsCompliance', 'AZURE': 'AzureCompliance', 'GCP': 'GcpCompliance', 'OCI': 'OciCompliance'}
SEVERITY = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
DAYS = 7  # the longest span the search API accepts
MAX_PAGES = 100  # 5000 rows a page
TOP = 200


def catalog(definitions):
    out = []
    for d in definitions:
        if d.get('reportType') != 'COMPLIANCE':
            continue
        sections = (d.get('reportDefinition') or {}).get('sections') or []
        policies = sorted({p for s in sections for p in s.get('policies') or []})
        out.append({'guid': d['reportDefinitionGuid'], 'name': d['reportName'],
                    'cloud': (d.get('subReportType') or '').upper(), 'policies': policies,
                    # Old definitions (AWS_CIS_1_1, LW_AWS_IAM_1) never match current evaluation results.
                    'legacy': bool(policies) and all(re.match(r'(LW|AWS|Azure|GCP|OCI)_', p, re.I) for p in policies)})
    return sorted(out, key=lambda f: (f['cloud'], f['name']))


def select(frameworks, names):
    """Pick by name (case ignored) or 'all:<CLOUD>'."""
    chosen = {}
    for name in names:
        key = name.strip().lower()
        hits = [f for f in frameworks if f['name'].lower() == key
                or (f'all:{f["cloud"].lower()}' == key and not f['legacy'])]
        if not hits:
            raise ValueError(f'Unknown framework "{name}". Use list_frameworks.')
        chosen.update({f['guid']: f for f in hits})
    return list(chosen.values())


def report(chosen, results):
    """results: cloud -> (violation rows, complete) or an error string."""
    summary, found, notes = [], {}, []
    for f in chosen:
        res = results[f['cloud']]
        if f['legacy']:
            res = f'"{f["name"]}" uses legacy policy IDs; pick its newer version'
        if isinstance(res, str):
            summary.append(f'| {f["name"]} | {f["cloud"]} | {len(f["policies"])} | not checked | not checked |')
            notes.append(f'{f["cloud"]} not checked: {res}')
            continue
        rows, complete = res
        wanted, hit = set(f['policies']), set()
        for r in rows:
            if r.get('id') in wanted:
                # Evaluations repeat every day; one resource failing one policy is one violation.
                key = (r['id'], str(r.get('resource')), str(r.get('region')), str(r.get('account')))
                hit.add(key)
                p = found.setdefault((f['cloud'], r['id']), {'row': r, 'rows': set()})
                p['rows'].add(key)
        summary.append(f'| {f["name"]} | {f["cloud"]} | {len(wanted)} | {len({k[0] for k in hit})} | {len(hit)} |')
        if not complete:
            notes.append(f'{f["cloud"]} results are PARTIAL: counts are a lower bound.')
    ranked = sorted(found.items(), key=lambda kv: (SEVERITY.get(kv[1]['row'].get('severity'), 9), -len(kv[1]['rows'])))
    detail = [f'| {p["row"].get("severity", "?")} | {len(p["rows"])} | {cloud} | {pid} | '
              f'{(p["row"].get("recommendation") or "").replace("|", "/")[:100]} |'
              for (cloud, pid), p in ranked[:TOP]]
    notes = list(dict.fromkeys(notes)) + [
        f'Violations are distinct resources found non-compliant at least once in the last {DAYS} days; '
        'some may be fixed since. A policy with no violation listed is not proof of a pass.']
    return '\n'.join(
        ['Compliance framework findings', '', '| Framework | Cloud | Policies | Policies violated | Violations |',
         '|---|---|---|---|---|', *summary, '', f'Violated policies (top {len(detail)} of {len(ranked)}):', '',
         '| Severity | Violations | Cloud | Policy ID | Recommendation |', '|---|---|---|---|---|', *detail, '', *notes])


# ── FortiCNAPP calls (reuse the lql server's authenticated client) ───────────

def _client(lql_dir):
    if not creds.uploaded():
        raise ValueError(creds.NEEDED)
    if lql_dir not in sys.path:
        sys.path.append(lql_dir)
    import mcp_server
    return mcp_server


def fetch_catalog(lql_dir):
    return catalog(_client(lql_dir)._lw_request('GET', '/api/v2/ReportDefinitions').get('data', []))


def fetch_violations(lql_dir, cloud):
    """Return (rows, complete)."""
    client = _client(lql_dir)
    now = datetime.now(timezone.utc)
    resp = client._lw_request('POST', '/api/v2/Configs/ComplianceEvaluations/search', {
        'timeFilter': {'startTime': (now - timedelta(days=DAYS)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                       'endTime': now.strftime('%Y-%m-%dT%H:%M:%SZ')},
        'dataset': DATASETS[cloud],
        'filters': [{'field': 'status', 'expression': 'eq', 'value': 'NonCompliant'}],
        'returns': ['id', 'recommendation', 'severity', 'status', 'resource', 'region', 'account'],
    })
    rows = list(resp.get('data', []))
    for _ in range(MAX_PAGES):
        url = ((resp.get('paging') or {}).get('urls') or {}).get('nextPage')
        if not url:
            return rows, True
        base = client._lw_base_url()
        if not url.startswith(base + '/'):
            break
        try:
            resp = client._lw_request('GET', url[len(base):])
        except (RuntimeError, urllib.error.URLError):
            break
        rows += resp.get('data', [])
    return rows, False


def findings(lql_dir, names):
    chosen = select(fetch_catalog(lql_dir), names)
    results = {}
    for cloud in {f['cloud'] for f in chosen}:
        try:
            results[cloud] = fetch_violations(lql_dir, cloud)
        except (KeyError, RuntimeError, ValueError, urllib.error.URLError) as e:
            results[cloud] = str(e)[:200]
    return report(chosen, results)
