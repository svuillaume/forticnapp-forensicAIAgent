"""Run the same questions through several gateway models. Usage: python model_test.py MODEL [MODEL...]"""
import asyncio
import sys
import time

import backend
from agent import load_skills, run_agent

QUESTIONS = [
    'Which internet-exposed hosts have critical vulnerabilities?',
    'Show the top alerts in the last 7 days',
    'Which S3 buckets are in Canada?',
    'Which IAM users have admin privileges?',
    'List unencrypted RDS instances',
]


async def main(models):
    lines = []
    async with backend.mcp_session() as (tools, call_tool):
        for model in models:
            for q in QUESTIONS:
                start, steps, outcome = time.time(), [], ''
                try:
                    async for e in run_agent([{'role': 'user', 'content': q}], tools,
                                             backend.model_caller(model), call_tool, skills=load_skills()):
                        if e['type'] == 'tool_result':
                            steps.append(e['tool'] + (' ✗' if e['is_error'] else ''))
                        elif e['type'] in ('final', 'error'):
                            outcome = e.get('text') or 'ERROR ' + e['error']
                except Exception as ex:
                    outcome = f'ERROR {ex}'
                block = f'## {model} — {q}\n{time.time() - start:.0f}s | {", ".join(steps) or "no tools"}\n\n{outcome[:700]}\n'
                print(block, flush=True)
                lines.append(block)
                with open('model_test_results.md', 'w') as f:
                    f.write('\n'.join(lines))


if __name__ == '__main__':
    asyncio.run(main(sys.argv[1:] or [backend.MODEL]))
