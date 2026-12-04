"""Bifrost gateway client, and the model call for every provider."""
import asyncio
import json
import urllib.error
import urllib.request

from models import providers

MODEL = 'qwen4-35b-a3b-local'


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
