import asyncio
import unittest

from core import agent
from models import bifrost

QWEN = 'qwen4-35b-a3b-local'


class Settings(unittest.TestCase):
    def test_thinking_mode(self):
        self.assertEqual(bifrost.settings(QWEN, True), {
            'temperature': 1.0, 'top_p': 0.95, 'top_k': 20, 'max_tokens': 32768,
            'thinking': {'type': 'enabled', 'budget_tokens': 24576}})

    def test_non_thinking_mode(self):
        self.assertEqual(bifrost.settings('vllm/' + QWEN, False), {
            'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'max_tokens': 8192, 'thinking': {'type': 'disabled'}})

    def test_other_models_are_unchanged(self):
        for thinking in (True, False):
            self.assertEqual(bifrost.settings('gemma-4-12b', thinking), {'temperature': 0.1, 'max_tokens': 6000})

    def test_payload_carries_the_mode(self):
        sent = []
        original, bifrost._post = bifrost._post, lambda p, *a: sent.append(p) or {}
        try:
            asyncio.run(bifrost.model_caller(QWEN, False)('s', [], []))
        finally:
            bifrost._post = original
        self.assertEqual((sent[0]['temperature'], sent[0]['thinking']), (0.7, {'type': 'disabled'}))


class PreserveThinking(unittest.TestCase):
    def run_agent(self, keep):
        seen = []
        replies = [[{'type': 'thinking', 'thinking': 'hmm'}, {'type': 'tool_use', 'id': '1', 'name': 'top_alerts', 'input': {}}],
                   [{'type': 'text', 'text': 'done'}]]

        async def model(system, messages, tools):
            seen.append([b['type'] for m in messages if isinstance(m['content'], list) for b in m['content']])
            return {'content': replies[len(seen) - 1]}

        async def tool(name, args):
            return 'ok'

        async def go():
            tools = [{'name': 'top_alerts', 'description': '', 'input_schema': {}}]
            return [e async for e in agent.run_agent([{'role': 'user', 'content': 'q'}], tools, model, tool, keep_thinking=keep)]

        return seen, asyncio.run(go())[-1]

    def test_kept_between_tool_steps_but_not_in_history(self):
        seen, final = self.run_agent(True)
        self.assertIn('thinking', seen[1])
        self.assertNotIn('thinking', str(final['messages']))

    def test_dropped_otherwise(self):
        self.assertNotIn('thinking', self.run_agent(False)[0][1])


if __name__ == '__main__':
    unittest.main()
