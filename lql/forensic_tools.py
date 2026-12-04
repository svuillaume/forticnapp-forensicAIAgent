"""Read-only FortiCNAPP investigation tools, generated from api_catalog.json.

The catalog was built from the FortiCNAPP API v2 specification."""
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Literal

CATALOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'api_catalog.json')
SECRET = re.compile(r'secret|token|passw|private_?key|api_?key|credential(?!s?_?type)|connection_?string', re.I)
CELL = 600
MAX_ROWS = 500
FMT = '%Y-%m-%dT%H:%M:%SZ'


def load_catalog():
    with open(CATALOG) as f:
        return json.load(f)


def window(days=7, end_days_ago=0):
    """The search APIs reject spans over 7 days; use end_days_ago to look further back."""
    end = datetime.now(timezone.utc) - timedelta(days=max(0, int(end_days_ago)))
    start = end - timedelta(days=max(1, min(int(days), 7)))
    return {'startTime': start.strftime(FMT), 'endTime': end.strftime(FMT)}


def span_days(w):
    return (datetime.strptime(w['endTime'], FMT) - datetime.strptime(w['startTime'], FMT)).total_seconds() / 86400


def redact(v):
    if isinstance(v, dict):
        return {k: '[redacted]' if SECRET.search(k) and x else redact(x) for k, x in v.items()}
    if isinstance(v, list):
        return [redact(x) for x in v]
    return v


def _cell(v):
    s = '' if v is None else v if isinstance(v, str) else json.dumps(v, separators=(',', ':'), default=str)
    s = ' '.join(s.split()).replace('|', '\\|')
    return s if len(s) <= CELL else s[:CELL] + '…'


def _table(columns, rows):
    return '\n'.join(['| ' + ' | '.join(columns) + ' |', '|' + '---|' * len(columns),
                      *('| ' + ' | '.join(_cell(c) for c in r) + ' |' for r in rows)])


def _format(data, total, header):
    data = redact(data)
    if isinstance(data, dict):
        return f'{header}\n\n' + _table(['Field', 'Value'], data.items())
    if all(isinstance(r, dict) for r in data):
        columns = list(dict.fromkeys(k for r in data for k in r))
        rows = [[r.get(c) for c in columns] for r in data]
    else:
        columns, rows = ['Value'], [[r] for r in data]
    count = f'Results: {len(rows)} rows' + (f' (total: {total})' if total and total > len(rows) else '')
    return f'{count} | {header}\n\n' + _table(columns, rows)


def run(op, request, days=7, end_days_ago=0, filters=None, returns=None, limit=100, extra=None,
        id='', scope='Details', entity_type='', entity_value='', query_text=''):
    """Execute one catalog operation. request(method, path, body) -> dict."""
    path, body, header = op['path'], None, op['name']
    if op['param']:
        if not id.strip('. '):
            return f'Error: {op["param"]} is required.'
        path = path.replace('{%s}' % op['param'], urllib.parse.quote(id, safe=''))
    if op['kind'] == 'alert':
        path += '?' + urllib.parse.urlencode({'scope': scope})
    elif op['kind'] == 'entity':
        path += '?' + urllib.parse.urlencode({'contextEntityType': entity_type, 'entityValue': entity_value})
    elif op['kind'] == 'validate':
        body = {'queryText': query_text}
    elif op['kind'] == 'filter':
        body = {**(extra or {}), 'filters': filters or [], **({'returns': returns} if returns else {})}
    elif op['kind'] == 'search':
        when = window(days, end_days_ago)
        body = {**(extra or {}), 'timeFilter': when}
        if filters:
            body['filters'] = filters
        if returns:
            body['returns'] = returns
        header = f'{op["name"]} | {when["startTime"]} → {when["endTime"]}'
    limit = max(1, min(int(limit), MAX_ROWS))
    try:
        resp = request(op['method'], path, body)
        data = resp.get('data', resp)
        total = (resp.get('paging') or {}).get('totalRows')
        while isinstance(data, list) and len(data) < limit:
            url = ((resp.get('paging') or {}).get('urls') or {}).get('nextPage')
            if not url:
                break
            resp = request('GET', '/' + url.split('://', 1)[-1].split('/', 1)[1], None)
            data = data + resp.get('data', [])
    except (RuntimeError, ValueError, urllib.error.URLError) as e:
        return f'Error: {e}'
    if not data:
        return f'No results | {header}'
    if isinstance(data, list):
        total = total or (len(data) if len(data) > limit else None)
        data = data[:limit]
    return _format(data, total, header)


def register(mcp, client):
    """Add one MCP tool per catalog entry. client provides _get_token() and _lw_base_url()."""
    def request(method, path, body=None):
        headers = {'Authorization': f'Bearer {client._get_token()}', 'Content-Type': 'application/json'}
        if sub := os.getenv('LW_SUB_ACCOUNT', '').strip():
            headers['Account-Name'] = sub
        req = urllib.request.Request(client._lw_base_url() + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:  # never mistake a failure for "no results"
            raise RuntimeError(f'API error {e.code}: {e.read().decode(errors="replace")[:400]}') from e

    for op in load_catalog():
        _add(mcp, op, request)


def _add(mcp, op, request):
    fields = f' Result fields: {", ".join(op["fields"])}.' if op['fields'] else ''
    description = f'[{op["category"]}] {op["purpose"]}'
    if op['kind'] == 'search':
        description += (' Window max 7 days (end_days_ago looks further back). filters: '
                        '[{"field":..,"expression":"eq|ne|like|in","value":..}] (use "values" with in).' + fields)

        def tool(days: int = 7, end_days_ago: int = 0, filters: list[dict] | None = None,
                 returns: list[str] | None = None, limit: int = 25, extra: dict | None = None) -> str:
            return run(op, request, days=days, end_days_ago=end_days_ago, filters=filters,
                       returns=returns, limit=limit, extra=extra)
    elif op['kind'] == 'alert':
        def tool(alert_id: str, scope: Literal['Details', 'Investigation', 'Events', 'RelatedAlerts',
                                                'Integrations', 'Timeline', 'ObservationTimeline'] = 'Details') -> str:
            return run(op, request, id=alert_id, scope=scope)
    elif op['kind'] == 'alert_get':
        def tool(alert_id: str) -> str:
            return run(op, request, id=alert_id)
    elif op['kind'] == 'filter':
        def tool(filters: list[dict] | None = None, returns: list[str] | None = None, limit: int = 25) -> str:
            return run(op, request, filters=filters, returns=returns, limit=limit)
        description += ' filters: [{"field":..,"expression":"eq|like","value":..}].' + fields
    elif op['kind'] == 'entity':
        def tool(alert_id: str, entity_type: Literal['IpAddress', 'Machine'], entity_value: str) -> str:
            return run(op, request, id=alert_id, entity_type=entity_type, entity_value=entity_value)
    elif op['kind'] == 'validate':
        def tool(query_text: str) -> str:
            return run(op, request, query_text=query_text)
    elif op['kind'] == 'get':
        def tool(id: str) -> str:
            return run(op, request, id=id)
        description += f' id is the {op["param"]}.'
    else:
        def tool(limit: int = 100) -> str:
            return run(op, request, limit=limit)
    mcp.tool(name=op['name'], description=description)(tool)
