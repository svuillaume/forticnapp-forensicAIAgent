import asyncio
import json
import unittest
from types import SimpleNamespace

import app
from models import bifrost
from core import mcp_client
from models import providers

KEY = 'test-key-123'
TOOLS = [{'name': 'top_alerts', 'description': 'd', 'input_schema': {'type': 'object'}}]


class Fake(unittest.TestCase):
    def setUp(self):
        self.sent, self.replies = [], []
        original = providers.send
        self.addCleanup(setattr, providers, 'send', original)

        def send(url, headers, payload=None):
            self.sent.append((url, headers, payload))
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        providers.send = send

    def call(self, provider, model, messages, tools=TOOLS):
        return asyncio.run(bifrost.model_caller(model, True, provider, KEY)('sys', messages, tools))


class Claude(Fake):
    def test_goes_to_anthropic_with_the_key_and_no_sampling_settings(self):
        self.replies = [{'content': [{'type': 'text', 'text': 'hi'}], 'stop_reason': 'end_turn'}]
        self.call('anthropic', 'claude-opus-5-5', [{'role': 'user', 'content': 'q'}])
        url, headers, payload = self.sent[0]
        self.assertEqual(url, 'https://api.anthropic.com/v1/messages')
        self.assertEqual(headers['x-api-key'], KEY)
        self.assertFalse({'temperature', 'top_p', 'top_k', 'thinking'} & set(payload))
        self.assertEqual(payload['fallbacks'], 'default')
        self.assertEqual(headers['anthropic-beta'], 'server-side-fallback-2026-07-01')

    def test_older_models_get_no_fallback_option(self):
        self.replies = [{'content': []}]
        self.call('anthropic', 'claude-haiku-4-5', [{'role': 'user', 'content': 'q'}])
        self.assertNotIn('fallbacks', self.sent[0][2])

    def test_a_refusal_is_an_error(self):
        self.replies = [{'content': [], 'stop_reason': 'refusal'}]
        with self.assertRaisesRegex(RuntimeError, 'declined'):
            self.call('anthropic', 'claude-opus-5-5', [{'role': 'user', 'content': 'q'}])

    def test_rejected_thinking_blocks_are_dropped_and_retried(self):
        self.replies = [providers.ApiError(400, 'invalid thinking block'), {'content': []}]
        self.call('anthropic', 'claude-opus-5-5', [{'role': 'assistant', 'content': [
            {'type': 'thinking', 'thinking': 'x'}, {'type': 'text', 'text': 'a'}]}])
        self.assertEqual(self.sent[1][2]['messages'][0]['content'], [{'type': 'text', 'text': 'a'}])


class OpenAI(Fake):
    HISTORY = [{'role': 'user', 'content': 'q'},
               {'role': 'assistant', 'content': [{'type': 'text', 'text': 'looking'},
                                                 {'type': 'tool_use', 'id': 't1', 'name': 'top_alerts', 'input': {'days': 7}}]},
               {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': 't1', 'content': 'rows'},
                                            {'type': 'text', 'text': 'note'}]}]

    def test_conversation_and_tools_are_translated(self):
        self.replies = [{'choices': [{'message': {'content': 'ok'}}]}]
        self.call('openai', 'gpt-x', self.HISTORY)
        url, headers, payload = self.sent[0]
        self.assertEqual(url, 'https://api.openai.com/v1/chat/completions')
        self.assertEqual(headers['Authorization'], 'Bearer ' + KEY)
        self.assertEqual([m['role'] for m in payload['messages']], ['system', 'user', 'assistant', 'tool', 'user'])
        self.assertEqual(payload['messages'][2]['tool_calls'][0]['function'], {'name': 'top_alerts', 'arguments': '{"days": 7}'})
        self.assertEqual(payload['messages'][3], {'role': 'tool', 'tool_call_id': 't1', 'content': 'rows'})
        self.assertEqual(payload['tools'][0]['function']['parameters'], {'type': 'object'})
        self.assertNotIn('temperature', payload)

    def test_replies_come_back_in_the_agent_format(self):
        self.replies = [{'choices': [{'message': {'content': None, 'tool_calls': [
            {'id': 'c1', 'type': 'function', 'function': {'name': 'top_alerts', 'arguments': '{"days": 1}'}}]}}],
            'usage': {'prompt_tokens': 10, 'completion_tokens': 3}}]
        out = self.call('openai', 'gpt-x', [{'role': 'user', 'content': 'q'}])
        self.assertEqual(out['content'], [{'type': 'tool_use', 'id': 'c1', 'name': 'top_alerts', 'input': {'days': 1}}])
        self.assertEqual(out['usage'], {'input_tokens': 10, 'output_tokens': 3})


class Keys(Fake):
    def test_error_messages_never_repeat_the_key(self):
        self.replies = [providers.ApiError(401, f'bad key {KEY}')]
        with self.assertRaises(RuntimeError) as caught:
            self.call('openai', 'gpt-x', [{'role': 'user', 'content': 'q'}])
        self.assertNotIn(KEY, str(caught.exception))
        self.assertIn('401', str(caught.exception))

    def test_model_lists(self):
        self.replies = [{'data': [{'id': 'gpt-x'}, {'id': 'o9'}, {'id': 'text-embedding-3'}, {'id': 'gpt-x-audio'}]},
                        {'data': [{'id': 'claude-b'}, {'id': 'claude-a'}]}]
        self.assertEqual(providers.list_models('openai', KEY), ['gpt-x', 'o9'])
        self.assertEqual(providers.list_models('anthropic', KEY), ['claude-b', 'claude-a'])

    def post(self, handler, payload):
        async def read():
            return payload
        request = SimpleNamespace(headers={'content-type': 'application/json'}, json=read)
        response = asyncio.run(handler(request))
        return response.status_code

    def test_requests_without_a_key_or_with_an_unknown_provider_are_refused(self):
        for bad in ({'provider': 'openai'}, {'provider': 'evil', 'api_key': KEY}, {'provider': 'openai', 'api_key': 'a\nb'}):
            self.assertEqual(self.post(app.provider_models, bad), 400, bad)
            self.assertEqual(self.post(app.ask, {**bad, 'messages': [{'role': 'user', 'content': 'q'}]}), 400, bad)


class Page(unittest.TestCase):
    def test_the_key_field_hides_input_and_is_not_stored(self):
        with open(mcp_client.ROOT + '/web/index.html') as f:
            page = f.read()
        self.assertIn('<input id="apikey" type="password"', page)
        self.assertNotRegex(page, r'localStorage[^;\n]*(apikey|keys)')


if __name__ == '__main__':
    unittest.main()
