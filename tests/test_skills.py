import unittest

import agent


class LqlFormat(unittest.TestCase):
    def test_forensic_skill_asks_for_formatted_lql(self):
        body = agent.load_skills()['cnapp-forensics']['body']
        self.assertIn('### LQL used', body)
        self.assertIn('```lql\n{\n    source {', body)

    def test_system_prompt_asks_for_formatted_lql(self):
        self.assertIn('```lql', agent.SYSTEM_PROMPT)


if __name__ == '__main__':
    unittest.main()
