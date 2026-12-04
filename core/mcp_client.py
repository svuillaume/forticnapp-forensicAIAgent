"""The MCP connection and the tools the agent can call."""
import asyncio
import os
import sys
from contextlib import asynccontextmanager

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from security import creds
from features import frameworks
from features import tlscheck
from features import wiki

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MCP_DIR = os.path.expanduser(os.environ.get('LQL_MCP_DIR') or os.path.join(ROOT, 'mcp_tools'))
# FortiCNAPP tools that only read local files, so they work without an API key.
OFFLINE_TOOLS = {'lql_guide', 'list_queries', 'read_report', 'save_lql'}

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
        return frameworks.findings(MCP_DIR, names)
    cloud = (args.get('cloud') or '').upper()
    return '\n'.join(f'{f["cloud"]}: {f["name"]}' for f in frameworks.fetch_catalog(MCP_DIR)
                     if not cloud or f['cloud'] == cloud)


@asynccontextmanager
async def mcp_session():
    """Yield (tools, call_tool) for the LQL MCP server. It uses the uploaded FortiCNAPP key if there is
    one; its own configuration files are not used."""
    params = StdioServerParameters(command=sys.executable, args=[os.path.join(MCP_DIR, 'mcp_server.py')], cwd=MCP_DIR,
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
