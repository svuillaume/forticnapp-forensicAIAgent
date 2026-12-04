import asyncio
import unittest

from core import agent


def events(replies):
    seen = []

    async def model(system, messages, tools):
        seen.append(1)
        return replies[len(seen) - 1]

    async def tool(name, args):
        return 'ok'

    async def go():
        tools = [{'name': 'top_alerts', 'description': '', 'input_schema': {}}]
        return [e async for e in agent.run_agent([{'role': 'user', 'content': 'q'}], tools, model, tool)]

    return asyncio.run(go())


class Tokens(unittest.TestCase):
    def test_every_model_call_is_added_up(self):
        out = events([
            {'content': [{'type': 'tool_use', 'id': '1', 'name': 'top_alerts', 'input': {}}],
             'usage': {'input_tokens': 1000, 'output_tokens': 50}},
            {'content': [{'type': 'text', 'text': 'done'}],
             'usage': {'input_tokens': 200, 'cache_read_input_tokens': 1800, 'output_tokens': 30}},
        ])
        self.assertEqual([e['usage'] for e in out if e['type'] == 'usage'], [
            {'input': 1000, 'output': 50, 'calls': 1, 'context': 1000},
            {'input': 3000, 'output': 80, 'calls': 2, 'context': 2000}])
        self.assertEqual(out[-1]['usage']['input'], 3000)

    def test_a_gateway_without_usage_shows_nothing(self):
        out = events([{'content': [{'type': 'text', 'text': 'done'}]}])
        self.assertEqual([e['type'] for e in out], ['final'])
        self.assertIsNone(out[-1]['usage'])


if __name__ == '__main__':
    unittest.main()
