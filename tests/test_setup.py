import asyncio
import os
import subprocess
import unittest

from core import mcp_client

ROOT = mcp_client.ROOT


class SelfContained(unittest.TestCase):
    def test_the_mcp_server_ships_with_the_repo(self):
        self.assertEqual(mcp_client.MCP_DIR, os.path.join(ROOT, 'mcp_tools'))
        for name in ('mcp_server.py', 'lw_api.py', 'lql_tools.py', 'posture_tools.py', 'lql_prompt.py', 'lql_report.py', 'lql_sources.py', 'forensic_tools.py', 'api_catalog.json'):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, 'mcp_tools', name)), name)

    def test_it_reads_no_env_file(self):
        with open(os.path.join(ROOT, 'mcp_tools', 'mcp_server.py')) as f:
            self.assertNotIn('_load_dotenv', f.read())

    def test_it_starts_and_lists_its_tools_without_a_key(self):
        async def listed():
            async with mcp_client.mcp_session() as (tools, _):
                return {t['name'] for t in tools}
        names = asyncio.run(listed())
        self.assertIn('run_lql', names)
        self.assertTrue(any(n.startswith('fc_') for n in names), names)

    def test_the_start_script_is_runnable(self):
        script = os.path.join(ROOT, 'start.sh')
        self.assertTrue(os.access(script, os.X_OK))
        self.assertEqual(subprocess.run(['sh', '-n', script]).returncode, 0)


if __name__ == '__main__':
    unittest.main()
