import unittest

from core import agent as agent_module
from core.agent import ALLOWED_TOOLS, run_agent

TOOLS = [{'name': n, 'description': n, 'input_schema': {'type': 'object'}}
         for n in ('run_lql', 'top_alerts', 'save_lql', 'get_token')]


def reply(*blocks):
    return {'content': list(blocks)}


def use(name, args=None, id='t1'):
    return {'type': 'tool_use', 'id': id, 'name': name, 'input': args or {}}


def text(t):
    return {'type': 'text', 'text': t}


class AgentTest(unittest.IsolatedAsyncioTestCase):
    async def run_with(self, replies, tool=None, **kw):
        self.model_calls, self.tool_calls = [], []

        async def model(system, messages, tools):
            self.model_calls.append((list(messages), tools))
            return replies.pop(0)

        async def call_tool(name, args):
            self.tool_calls.append(name)
            if tool:
                return tool(name, args)
            return '| a |\n|---|\n| 1 |'

        return [e async for e in run_agent([{'role': 'user', 'content': 'q'}], TOOLS, model, call_tool, **kw)]

    async def test_tool_then_answer(self):
        ev = await self.run_with([reply(use('top_alerts')), reply(text('so what'))])
        self.assertEqual([e['type'] for e in ev], ['tool_call', 'tool_result', 'final'])
        self.assertIn('| 1 |', ev[1]['output'])
        self.assertEqual(ev[2]['text'], 'so what')
        self.assertEqual(ev[2]['messages'][-1]['role'], 'assistant')

    async def test_unsafe_tools_are_hidden_and_refused(self):
        ev = await self.run_with([reply(use('save_lql')), reply(text('ok'))])
        offered = {t['name'] for t in self.model_calls[0][1]}
        self.assertEqual(offered, {'run_lql', 'top_alerts'})
        self.assertEqual(self.tool_calls, [])
        self.assertTrue(ev[1]['is_error'])
        self.assertNotIn('save_lql', ALLOWED_TOOLS)
        self.assertNotIn('get_token', ALLOWED_TOOLS)

    async def test_step_budget_forces_answer_without_tools(self):
        ev = await self.run_with([reply(use('top_alerts')), reply(use('top_alerts', id='t2')), reply(text('done'))],
                                 max_steps=2)
        self.assertEqual(self.model_calls[-1][1], [])
        self.assertEqual(ev[-1]['text'], 'done')

    async def test_tool_exception_is_reported_to_model(self):
        def boom(name, args):
            raise RuntimeError('nope')
        ev = await self.run_with([reply(use('run_lql')), reply(text('failed'))], tool=boom)
        self.assertTrue(ev[1]['is_error'])
        self.assertIn('nope', ev[1]['output'])

    async def test_large_output_is_trimmed_for_model_only(self):
        ev = await self.run_with([reply(use('run_lql')), reply(text('x'))], tool=lambda n, a: 'y' * 50000)
        self.assertEqual(len(ev[1]['output']), 50000)
        sent = self.model_calls[1][0][-1]['content'][0]['content']
        self.assertLess(len(sent), 13000)
        self.assertIn('truncated', sent)

    async def test_empty_answer_is_nudged_once(self):
        ev = await self.run_with([reply(), reply(text('here'))])
        self.assertEqual(ev[-1]['text'], 'here')

    async def test_two_empty_answers_are_an_error(self):
        ev = await self.run_with([reply(), reply()])
        self.assertEqual(ev[-1]['type'], 'error')

    async def test_evidence_ids_reach_model_and_ledger(self):
        ev = await self.run_with([reply(use('run_lql')), reply(text('Confirmed: one [E1: "|---| | 1 |"]'))])
        self.assertEqual(ev[1]['evidence_id'], 'E1')
        self.assertTrue(self.model_calls[1][0][-1]['content'][0]['content'].startswith('[E1]'))
        self.assertEqual((ev[-1]['unverified'], ev[-1]['ledger'][0]['id']), (0, 'E1'))

    async def test_bad_claim_is_returned_once_then_downgraded(self):
        bad = text('Confirmed: invented [E5: "nothing"]')
        ev = await self.run_with([reply(bad), reply(bad)])
        self.assertEqual(len(self.model_calls), 2)
        self.assertEqual(ev[-1]['unverified'], 1)
        self.assertIn('Unverified', ev[-1]['text'])
        self.assertIn('Unverified', ev[-1]['messages'][-1]['content'])

    async def test_skill_loads_raises_budget_and_requires_labels(self):
        skills = {'hunt': {'description': 'd', 'body': 'METHOD', 'max_steps': 5, 'ledger': True}}
        ev = await self.run_with([reply(use('load_skill', {'name': 'hunt'})), reply(use('run_lql', id='t2')),
                                  reply(text('all fine')), reply(text('still fine'))],
                                 skills=skills, max_steps=1)
        self.assertEqual(ev[1]['output'], 'METHOD')
        self.assertIsNone(ev[1]['evidence_id'])
        self.assertEqual(self.tool_calls, ['run_lql'])
        self.assertIn('No claim in this report was verified', ev[-1]['text'])

    async def test_guidance_tools_are_not_evidence(self):
        self.assertNotIn('lql_guide', agent_module.EVIDENCE_TOOLS)

    async def test_api_tools_stay_hidden_until_enabled(self):
        api = [{'name': 'fc_dns_search', 'description': '[threat] DNS', 'input_schema': {}},
               {'name': 'fc_datasources', 'description': '[query] list', 'input_schema': {}}]
        replies = [reply(use('enable_tools', {'categories': ['threat']})), reply(use('fc_dns_search', id='t2')),
                   reply(text('ok'))]
        seen, called = [], []

        async def model(system, messages, tools):
            seen.append({t['name'] for t in tools})
            return replies.pop(0)

        async def call_tool(name, args):
            called.append(name)
            return '| a |'

        ev = [e async for e in run_agent([{'role': 'user', 'content': 'q'}], api, model, call_tool)]
        self.assertEqual(seen[0], {'enable_tools'})
        self.assertEqual(seen[1], {'enable_tools', 'fc_dns_search'})
        self.assertEqual(called, ['fc_dns_search'])
        self.assertEqual(ev[3]['evidence_id'], 'E1')

    async def test_skill_can_enable_categories(self):
        api = [{'name': 'fc_alert_details', 'description': '[alerts] one', 'input_schema': {}}]
        skills = {'s': {'description': 'd', 'body': 'b', 'max_steps': 6, 'ledger': False, 'tools': ['alerts']}}
        replies = [reply(use('load_skill', {'name': 's'})), reply(text('ok'))]
        seen = []

        async def model(system, messages, tools):
            seen.append({t['name'] for t in tools})
            return replies.pop(0)

        [e async for e in run_agent([{'role': 'user', 'content': 'q'}], api, model, None, skills=skills)]
        self.assertIn('fc_alert_details', seen[1])

    def test_bundled_skill_loads(self):
        skill = agent_module.load_skills()['cnapp-forensics']
        self.assertTrue(skill['ledger'] and skill['max_steps'] >= 15 and 'Method' in skill['body'])


if __name__ == '__main__':
    unittest.main()
