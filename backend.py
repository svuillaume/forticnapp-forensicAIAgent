"""Bifrost gateway client and the FortiCNAPP MCP connection."""
import asyncio
import json
import os
import urllib.error
import urllib.request
from contextlib import asynccontextmanager

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import creds
import frameworks
import providers
import tlscheck
import wiki

HERE = os.path.dirname(os.path.abspath(__file__))


MODEL    = 'qwen4-35b-a3b-local'
LQL_DIR  = os.path.expanduser(os.environ.get('LQL_MCP_DIR') or os.path.join(HERE, 'lql'))
# FortiCNAPP tools that only read local files, so they work without an API key.
OFFLINE_TOOLS = {'lql_guide', 'list_queries', 'read_report', 'save_lql'}


def model_urls(base):
    if base.endswith('/anthropic'):  # Bifrost's root route lists every provider, this one only its own
        return [base.removesuffix('/anthropic') + '/v1/models', base + '/v1/models']
    urls = [base + '/v1/models']
    if base.endswith('/proxy'):  # the old webaiagent serve.py lists models elsewhere
        urls.append(base.removesuffix('/proxy') + '/gateway/models')
    return urls


def parse_models(data):
    items = data.get('models') or [m.get('id') for m in data.get('data', [])]
    return sorted(m for m in items if m)


def dedupe(models):
    """Drop 'provider/name' when plain 'name' is listed too."""
    return sorted(m for m in models if '/' not in m or m.split('/', 1)[1] not in models)


def list_models(base, key=''):
    """Every model any of the routes reports, merged."""
    found, error = set(), None
    for url in model_urls(base):
        req = urllib.request.Request(url, headers={
            'x-api-key': key, 'x-bf-vk': key, 'anthropic-version': '2023-06-01'})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                found.update(parse_models(json.loads(resp.read())))
        except (urllib.error.URLError, ValueError) as e:
            error = e
    if not found:
        raise RuntimeError(f'Could not list models: {error}')
    return dedupe(found)


LQL_GUIDE_TOOL = {
    'name': 'lql_guide',
    'description': 'Rules, datasources and examples for writing new LQL. Call before writing a query.',
    'input_schema': {'type': 'object', 'properties': {'requirement': {'type': 'string'}}, 'required': ['requirement']},
}


FRAMEWORK_TOOLS = [
    {'name': 'list_frameworks', 'description': 'Compliance framework names, optionally for one cloud (AWS, AZURE, GCP, OCI).',
     'input_schema': {'type': 'object', 'properties': {'cloud': {'type': 'string'}}}},
    {'name': 'framework_findings',
     'description': 'Current violations for compliance frameworks, given exact names or "all:AWS", "all:AZURE", "all:GCP", "all:OCI".',
     'input_schema': {'type': 'object', 'properties': {'frameworks': {'type': 'array', 'items': {'type': 'string'}}},
                      'required': ['frameworks']}},
]


TLS_TOOL = {
    'name': 'tls_check',
    'description': 'TLS handshake tests of one endpoint the user named: RSA/ECDSA certificates, classical and '
                   'post-quantum (ML-KEM, hybrid) key exchange.',
    'input_schema': {'type': 'object', 'properties': {'target': {'type': 'string', 'description': 'URL or host:port'}},
                     'required': ['target']},
}


def _framework_tool(name, args):
    if name == 'framework_findings':
        names = args.get('frameworks') or []
        names = [names] if isinstance(names, str) else names
        if not names:
            return 'Error: give at least one framework name.'
        return frameworks.findings(LQL_DIR, names)
    cloud = (args.get('cloud') or '').upper()
    return '\n'.join(f'{f["cloud"]}: {f["name"]}' for f in frameworks.fetch_catalog(LQL_DIR)
                     if not cloud or f['cloud'] == cloud)


def _post(payload, base, key=''):
    req = urllib.request.Request(
        base + '/v1/messages', data=json.dumps(payload).encode(), method='POST',
        headers={'Content-Type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01'})
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(req, timeout=240) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors='replace')[:300]
            if attempt == 2 or not (e.code >= 500 or 'upstream connect error' in detail):
                raise RuntimeError(f'Bifrost {e.code}: {detail}') from e
        except urllib.error.URLError as e:
            if attempt == 2:
                raise RuntimeError(f'Cannot reach {base}: {e.reason}') from e


# Qwen4-35B: the model card's sampling settings for its two modes. The gateway ignores
# presence_penalty, min_p and repetition_penalty, so they are not sent. Output caps are kept far
# below the card's maximums so a runaway answer cannot outlast the request timeout.
QWEN4_MODES = {
    True:  {'temperature': 1.0, 'top_p': 0.95, 'top_k': 20, 'max_tokens': 32768,
            'thinking': {'type': 'enabled', 'budget_tokens': 24576}},
    False: {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'max_tokens': 8192, 'thinking': {'type': 'disabled'}},
}


def is_qwen4(model):
    return 'qwen4-35b' in model.lower()


def settings(model, thinking=True):
    return dict(QWEN4_MODES[bool(thinking)]) if is_qwen4(model) else {'temperature': 0.1, 'max_tokens': 6000}


def model_caller(model, thinking=True, provider='bifrost', key='', base=''):
    async def call(system, messages, tools):
        if provider != 'bifrost':
            direct = providers.claude if provider == 'anthropic' else providers.openai
            return await asyncio.to_thread(direct, key, model, system, messages, tools)
        payload = {'model': model, **settings(model, thinking), 'system': system, 'messages': messages}
        if tools:
            payload['tools'] = tools
        return await asyncio.to_thread(_post, payload, base, key)
    return call


@asynccontextmanager
async def mcp_session():
    """Yield (tools, call_tool) for the LQL MCP server. It uses the uploaded FortiCNAPP key if there is
    one; its own configuration files are not used."""
    import sys
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(LQL_DIR, 'mcp_server.py')], cwd=LQL_DIR,
                                   env=creds.mcp_env())
    with open(os.devnull, 'w') as quiet:
        async with stdio_client(params, errlog=quiet) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listed = (await session.list_tools()).tools
                tools = [{'name': t.name, 'description': (t.description or '').split('REPORTING (')[0][:1500],
                          'input_schema': t.inputSchema} for t in listed] + [LQL_GUIDE_TOOL, *FRAMEWORK_TOOLS, TLS_TOOL]
                if wiki.sources():
                    tools += wiki.tools()

                async def call_tool(name, args):
                    if name == 'lql_guide':
                        prompt = await session.get_prompt('generate_lql', {'requirement': args.get('requirement', '')})
                        # Drop the prompt's "save, run and write a report" instructions.
                        return prompt.messages[0].content.text.split('Do this end to end')[0]
                    if name == 'tls_check':
                        return (await asyncio.to_thread(tlscheck.scan, str(args.get('target', ''))))['report']
                    if name in ('wiki_search', 'wiki_read'):
                        return await asyncio.to_thread(wiki.call, name, args)
                    if name not in OFFLINE_TOOLS and not creds.uploaded():
                        return 'Error: ' + creds.NEEDED
                    if name in ('list_frameworks', 'framework_findings'):
                        return await asyncio.to_thread(_framework_tool, name, args)
                    result = await session.call_tool(name, args)
                    out = '\n'.join(c.text for c in result.content if c.type == 'text')
                    return f'Error: {out}' if result.isError else out

                yield tools, call_tool
