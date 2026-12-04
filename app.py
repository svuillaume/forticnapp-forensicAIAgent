"""Local web app: one chat page, one /ask stream. Run: python app.py"""
import asyncio
import json
import os
import re

import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.routing import Route

from security import auth
from models import bifrost
from core import mcp_client
from features import codesec
from security import creds
from models import providers
from features import tlscheck
from features import wiki
from core.agent import load_skills, run_agent

PORT = int(os.environ.get('PORT', '8765'))


async def body(request):
    # Requiring JSON means other websites cannot post here without a (refused) CORS preflight.
    if not request.headers.get('content-type', '').startswith('application/json'):
        return None
    try:
        data = await request.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def page_file(name):
    # The page and its scripts change together; a cached old script would break a new page.
    return FileResponse(os.path.join(mcp_client.ROOT, 'web', name), headers={'Cache-Control': 'no-store'})


async def index(request):
    return page_file('index.html')


async def asset(request):
    return page_file(request.url.path.lstrip('/'))


async def config(request):
    return JSONResponse({'model': bifrost.MODEL})


def provider_choice(data):
    """(provider, key, gateway URL) of a request, or None if unusable."""
    provider, key = data.get('provider') or 'bifrost', data.get('api_key') or ''
    if provider not in providers.NAMES or not isinstance(key, str) or not (key == '' or key.isascii() and key.isprintable()):
        return None
    if provider != 'bifrost':
        return (provider, key, '') if key else None
    url = data.get('base_url')
    if not isinstance(url, str) or not re.fullmatch(r'https?://[^\s/@?#]+(/[^\s@?#]*)?', url.strip()):
        return None
    return provider, key, url.strip().rstrip('/')


NO_PROVIDER = 'Enter the Bifrost URL (and key), or choose another provider and enter its API key.'


async def provider_models(request):
    data = await body(request)
    choice = data is not None and provider_choice(data)
    if not choice:
        return JSONResponse({'error': NO_PROVIDER}, status_code=400)
    provider, key, url = choice
    try:
        if provider == 'bifrost':
            found = await asyncio.to_thread(bifrost.list_models, url, key)
        else:
            found = await asyncio.to_thread(providers.list_models, provider, key)
    except RuntimeError as e:
        return JSONResponse({'error': str(e)}, status_code=502)
    return JSONResponse({'models': found, 'default': providers.DEFAULT_MODEL.get(provider) or bifrost.MODEL})


async def admin_status(request):
    return JSONResponse(creds.status())


COOKIE = 'admin_session'
NOT_LOGGED_IN = 'Log in as admin first.'


def logged_in(request):
    return auth.valid(request.cookies.get(COOKIE))


async def admin_session(request):
    return JSONResponse({'logged_in': logged_in(request), 'configured': auth.configured()})


async def admin_login(request):
    data = await body(request) or {}
    user, password = data.get('user'), data.get('password')
    if not isinstance(user, str) or not isinstance(password, str) or not user or len(password) > 1000:
        return JSONResponse({'error': 'Enter the user name and password.'}, status_code=400)
    if auth.locked():
        return JSONResponse({'error': 'Too many wrong passwords. Wait a minute.'}, status_code=429)
    if not await asyncio.to_thread(auth.check, user, password):
        auth.failed()
        return JSONResponse({'error': 'Wrong user name or password.'}, status_code=401)
    response = JSONResponse({'logged_in': True})
    response.set_cookie(COOKIE, auth.open_session(), max_age=auth.LIFETIME, httponly=True, samesite='strict')
    return response


async def admin_logout(request):
    if await body(request) is None:
        return JSONResponse({'error': 'Expected JSON'}, status_code=400)
    auth.close_session(request.cookies.get(COOKIE))
    response = JSONResponse({'logged_in': False})
    response.delete_cookie(COOKIE)
    return response


async def admin_password(request):
    if not logged_in(request):
        return JSONResponse({'error': NOT_LOGGED_IN}, status_code=401)
    data = await body(request) or {}
    current, new = data.get('current'), data.get('new')
    if not isinstance(current, str) or not isinstance(new, str) or max(len(current), len(new)) > 1000:
        return JSONResponse({'error': 'Enter the current and the new password.'}, status_code=400)
    if auth.locked():
        return JSONResponse({'error': 'Too many wrong passwords. Wait a minute.'}, status_code=429)
    user = auth.user_name()
    if not await asyncio.to_thread(auth.check, user, current):
        auth.failed()
        return JSONResponse({'error': 'The current password is wrong.'}, status_code=403)
    try:
        await asyncio.to_thread(auth.set_password, user, new)
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    # Every session ends, including any other browser's; this one gets a fresh one.
    auth.reset()
    response = JSONResponse({'changed': True})
    response.set_cookie(COOKIE, auth.open_session(), max_age=auth.LIFETIME, httponly=True, samesite='strict')
    return response


async def admin_upload(request):
    if not logged_in(request):
        return JSONResponse({'error': NOT_LOGGED_IN}, status_code=401)
    data = await body(request) or {}
    text, account = data.get('file'), data.get('account') or ''
    if not isinstance(text, str) or not isinstance(account, str) or len(text) > 10_000:
        return JSONResponse({'error': 'Choose the API key .json file.'}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(creds.upload, text, account))
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except RuntimeError as e:
        return JSONResponse({'error': str(e)}, status_code=502)


async def admin_remove(request):
    if not logged_in(request):
        return JSONResponse({'error': NOT_LOGGED_IN}, status_code=401)
    if await body(request) is None:
        return JSONResponse({'error': 'Expected JSON'}, status_code=400)
    creds.clear()
    return JSONResponse(creds.status())


async def framework_list(request):
    try:
        found = await asyncio.to_thread(mcp_client.frameworks.fetch_catalog, mcp_client.MCP_DIR)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=502)
    return JSONResponse({'frameworks': [{'name': f['name'], 'cloud': f['cloud'], 'policies': len(f['policies']), 'legacy': f['legacy']}
                                        for f in found]})


async def compliance(request):
    data = await body(request)
    names = data and data.get('frameworks')
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        return JSONResponse({'error': 'Expected JSON {frameworks: [names]}'}, status_code=400)
    try:
        return JSONResponse({'report': await asyncio.to_thread(mcp_client.frameworks.findings, mcp_client.MCP_DIR, names)})
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=502)


async def codesec_scan(request):
    data = await body(request) or {}
    fields = [data.get(k) or '' for k in ('url', 'branch', 'username', 'token')]
    if not fields[0] or not all(isinstance(v, str) for v in fields):
        return JSONResponse({'error': 'Expected JSON {url}'}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(codesec.scan, *fields))
    except codesec.AuthRequired as e:
        return JSONResponse({'auth_required': True, 'error': str(e)}, status_code=401)
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=502)


async def crypto(request):
    data = await body(request) or {}
    target, ca_bundle = data.get('target') or '', data.get('ca_bundle') or ''
    if not target or not isinstance(target, str) or not isinstance(ca_bundle, str):
        return JSONResponse({'error': 'Expected JSON {target}'}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(tlscheck.scan, target, ca_bundle))
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=502)


async def wiki_list(request):
    return JSONResponse({'sources': await asyncio.to_thread(wiki.sources)})


async def wiki_add(request):
    data = await body(request) or {}
    fields = [data.get(k) or '' for k in ('source', 'branch', 'username', 'token')]
    if not fields[0] or not all(isinstance(v, str) for v in fields):
        return JSONResponse({'error': 'Expected JSON {source}'}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(wiki.add, *fields))
    except codesec.AuthRequired as e:
        return JSONResponse({'auth_required': True, 'error': str(e)}, status_code=401)
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=502)


async def wiki_browse(request):
    data = await body(request)
    if data is None:
        return JSONResponse({'error': 'Expected JSON {path}'}, status_code=400)
    try:
        return JSONResponse(await asyncio.to_thread(wiki.browse, str(data.get('path') or '')))
    except (ValueError, OSError) as e:
        return JSONResponse({'error': str(e)}, status_code=400)


async def wiki_remove(request):
    data = await body(request) or {}
    try:
        await asyncio.to_thread(wiki.remove, str(data.get('name') or ''))
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    return JSONResponse({'removed': True})


async def ask(request):
    data = await body(request)
    if not data or not data.get('messages'):
        return JSONResponse({'error': 'Expected JSON {messages}'}, status_code=400)
    choice = provider_choice(data)
    if not choice:
        return JSONResponse({'error': NO_PROVIDER}, status_code=400)
    provider, key, url = choice

    async def stream():
        queue = asyncio.Queue()

        # The MCP session must open and close inside a single task.
        async def work():
            try:
                async with mcp_client.mcp_session() as (tools, call_tool):
                    model, thinking = data.get('model') or bifrost.MODEL, data.get('thinking') is not False
                    call_model = bifrost.model_caller(model, thinking, provider, key, url)
                    async for event in run_agent(data['messages'], tools, call_model, call_tool,
                                                 skills=load_skills(), evidence=data.get('ledger'),
                                                 keep_thinking=provider == 'anthropic' or (
                                                     provider == 'bifrost' and thinking and bifrost.is_qwen4(model))):
                        await queue.put(event)
            except Exception as e:
                while getattr(e, 'exceptions', None):  # unwrap task-group errors
                    e = e.exceptions[0]
                await queue.put({'type': 'error', 'error': str(e)})
            finally:
                await queue.put(None)

        task = asyncio.create_task(work())
        try:
            while (event := await queue.get()) is not None:
                yield json.dumps(event) + '\n'
        finally:
            task.cancel()

    return StreamingResponse(stream(), media_type='application/x-ndjson')


async def save(request):
    data = await body(request)
    if not data or not data.get('yaml'):
        return JSONResponse({'error': 'Expected JSON {yaml}'}, status_code=400)
    async with mcp_client.mcp_session() as (_, call_tool):
        out = await call_tool('save_lql', {'yaml_text': data['yaml']})
    return JSONResponse({'message': out})


app = Starlette(
    routes=[Route('/', index), Route('/config', config), Route('/dashboard.js', asset), Route('/dashboard.css', asset), Route('/history.js', asset), Route('/fortinet-white.svg', asset), Route('/models', provider_models, methods=['POST']), Route('/frameworks', framework_list),
            Route('/compliance', compliance, methods=['POST']),
            Route('/codesec', codesec_scan, methods=['POST']),
            Route('/crypto', crypto, methods=['POST']),
            Route('/admin/session', admin_session), Route('/admin/login', admin_login, methods=['POST']),
            Route('/admin/logout', admin_logout, methods=['POST']),
            Route('/admin/password', admin_password, methods=['POST']), Route('/admin/credentials', admin_status), Route('/admin/credentials', admin_upload, methods=['POST']),
            Route('/admin/credentials/remove', admin_remove, methods=['POST']),
            Route('/wiki', wiki_list), Route('/wiki', wiki_add, methods=['POST']), Route('/wiki/remove', wiki_remove, methods=['POST']),
            Route('/wiki/browse', wiki_browse, methods=['POST']),
            Route('/ask', ask, methods=['POST']), Route('/save', save, methods=['POST'])],
    middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1'])],
)

if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=PORT)
