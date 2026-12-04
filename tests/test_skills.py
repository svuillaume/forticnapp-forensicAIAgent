import asyncio
import unittest

from core import agent


class LqlFormat(unittest.TestCase):
    def test_forensic_skill_asks_for_formatted_lql(self):
        body = agent.load_skills()['cnapp-forensics']['body']
        self.assertIn('### LQL used', body)
        self.assertIn('```lql\n{\n    source {', body)

    def test_system_prompt_asks_for_formatted_lql(self):
        self.assertIn('```lql', agent.SYSTEM_PROMPT)


class WikiQuery(unittest.TestCase):
    def test_wiki_questions_have_their_own_skill(self):
        skill = agent.load_skills()['wiki-query']
        for text in ('wiki_search', 'wiki_read', 'index', 'not in the wiki', 'superseded', '[wiki: name/page'):
            self.assertIn(text, skill['body'])
        self.assertIn('wiki-query', agent.SYSTEM_PROMPT)


class WikiQueryApplies(unittest.TestCase):
    def test_first_wiki_result_carries_the_skill_even_if_the_model_does_not_load_it(self):
        seen = []

        def use(i):
            return {'content': [{'type': 'tool_use', 'id': str(i), 'name': 'wiki_search', 'input': {'query': 'x'}}]}
        replies = [use(1), use(2), {'content': [{'type': 'text', 'text': 'done'}]}]

        async def call_model(system, messages, tools):
            seen.append(str(messages[-1]['content']))
            return replies.pop(0)

        async def call_tool(name, args):
            return 'Wiki pages: none'

        async def go():
            tool = {'name': 'wiki_search', 'description': 'd', 'input_schema': {'type': 'object'}}
            return [e async for e in agent.run_agent([{'role': 'user', 'content': 'q'}], [tool], call_model,
                                                     call_tool, skills=agent.load_skills())]
        events = asyncio.run(go())
        self.assertIn('## LLM wiki: query', seen[1])
        self.assertNotIn('## LLM wiki: query', seen[2])
        shown = [e['output'] for e in events if e['type'] == 'tool_result']
        self.assertEqual(shown, ['Wiki pages: none'] * 2)


if __name__ == '__main__':
    unittest.main()
