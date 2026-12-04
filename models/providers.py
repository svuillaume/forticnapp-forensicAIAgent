"""Direct Claude and OpenAI access with a key typed into the page. Hosts are fixed here, so a key can
only reach its own provider. Replies use the Anthropic message shape the agent loop speaks."""
import json
import urllib.error
import urllib.request

ANTHROPIC = 'https://api.anthropic.com'
OPENAI = 'https://api.openai.com'
NAMES = ('bifrost', 'openai', 'anthropic')
DEFAULT_MODEL = {'anthropic': 'claude-opus-5-5'}
MAX_TOKENS = 16000
# Models that accept server-side refusal fallbacks.
FALLBACK_MODELS = ('claude-fable-5-2', 'claude-fable-5-1', 'claude-opus-5-5', 'claude-opus-5', 'claude-sonnet-5-5')
NOT_CHAT = ('audio', 'realtime', 'image', 'tts', 'transcribe', 'embedding', 'search', 'instruct', 'moderation')


class ApiError(RuntimeError):
    def __init__(self, status, detail):
        super().__init__(f'{status}: {detail}')
        self.status, self.detail = status, detail


def send(url, headers, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json', **headers})
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(req, timeout=240) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if attempt == 2 or e.code < 500:
                raise ApiError(e.code, e.read().decode(errors='replace')[:300]) from e
        except urllib.error.URLError as e:
            if attempt == 2:
                raise RuntimeError(f'Cannot reach {url}: {e.reason}') from e


def _headers(provider, key):
    if provider == 'openai':
        return {'Authorization': 'Bearer ' + key}
    return {'x-api-key': key, 'anthropic-version': '2023-06-01'}


def _safe(provider, key, error):
    """An error safe to show: some providers echo part of a bad key."""
    label = 'OpenAI' if provider == 'openai' else 'Claude API'
    if error.status in (401, 403):
        return RuntimeError(f'{label} {error.status}: the API key was refused.')
    return RuntimeError(f'{label} {error.status}: {error.detail.replace(key, "[key]")}')


def list_models(provider, key):
    base = OPENAI if provider == 'openai' else ANTHROPIC
    try:
        found = send(base + '/v1/models' + ('' if provider == 'openai' else '?limit=1000'), _headers(provider, key))
    except ApiError as e:
        raise _safe(provider, key, e) from None
    ids = [m['id'] for m in found.get('data', []) if m.get('id')]
    if provider == 'openai':
        ids = sorted(i for i in ids if (i.startswith(('gpt-', 'chatgpt-')) or (i[:1] == 'o' and i[1:2].isdigit()))
                     and not any(word in i for word in NOT_CHAT))
    return ids  # Anthropic lists newest first


def _without_thinking(messages):
    return [{**m, 'content': [b for b in m['content'] if b.get('type') not in ('thinking', 'redacted_thinking')]}
            if isinstance(m['content'], list) else m for m in messages]


def claude(key, model, system, messages, tools):
    # No sampling or thinking settings: current Claude models reject most of them and pick their own.
    payload = {'model': model, 'max_tokens': MAX_TOKENS, 'system': system, 'messages': messages}
    if tools:
        payload['tools'] = tools
    headers = _headers('anthropic', key)
    if model in FALLBACK_MODELS:  # a declined request is retried by the API on a fallback model
        payload['fallbacks'] = 'default'
        headers['anthropic-beta'] = 'server-side-fallback-2026-07-01'
    try:
        try:
            reply = send(ANTHROPIC + '/v1/messages', headers, payload)
        except ApiError as e:
            if e.status != 400 or 'thinking' not in e.detail:
                raise
            reply = send(ANTHROPIC + '/v1/messages', headers, {**payload, 'messages': _without_thinking(messages)})
    except ApiError as e:
        raise _safe('anthropic', key, e) from None
    if reply.get('stop_reason') == 'refusal':
        raise RuntimeError('Claude declined this request.')
    return reply


def _to_openai(system, messages):
    out = [{'role': 'system', 'content': system}]
    for m in messages:
        role, content = m['role'], m['content']
        if isinstance(content, str):
            out.append({'role': role, 'content': content})
            continue
        text = '\n'.join(b['text'] for b in content if b.get('type') == 'text')
        if role == 'assistant':
            calls = [{'id': b['id'], 'type': 'function',
                      'function': {'name': b['name'], 'arguments': json.dumps(b.get('input') or {})}}
                     for b in content if b.get('type') == 'tool_use']
            out.append({'role': role, 'content': text or None, **({'tool_calls': calls} if calls else {})})
        else:  # tool results must directly follow the calls, before any other text
            out += [{'role': 'tool', 'tool_call_id': b['tool_use_id'], 'content': b.get('content') or ''}
                    for b in content if b.get('type') == 'tool_result']
            if text:
                out.append({'role': role, 'content': text})
    return out


def _arguments(raw):
    try:
        parsed = json.loads(raw or '{}')
    except ValueError:
        return {}  # the tool then reports what is missing
    return parsed if isinstance(parsed, dict) else {}


def openai(key, model, system, messages, tools):
    payload = {'model': model, 'max_completion_tokens': MAX_TOKENS, 'messages': _to_openai(system, messages)}
    if tools:
        payload['tools'] = [{'type': 'function', 'function': {
            'name': t['name'], 'description': t['description'][:1024], 'parameters': t['input_schema']}} for t in tools]
    try:
        reply = send(OPENAI + '/v1/chat/completions', _headers('openai', key), payload)
    except ApiError as e:
        raise _safe('openai', key, e) from None
    message = reply['choices'][0]['message']
    content = [{'type': 'text', 'text': message['content']}] if message.get('content') else []
    content += [{'type': 'tool_use', 'id': c['id'], 'name': c['function']['name'],
                 'input': _arguments(c['function'].get('arguments'))} for c in message.get('tool_calls') or []]
    usage = reply.get('usage')
    return {'content': content, **({'usage': {'input_tokens': usage.get('prompt_tokens', 0),
                                              'output_tokens': usage.get('completion_tokens', 0)}} if usage else {})}
