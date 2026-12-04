import unittest

from models.bifrost import dedupe, model_urls, parse_models


class ModelsTest(unittest.TestCase):
    def test_parse_both_shapes(self):
        self.assertEqual(parse_models({'data': [{'id': 'b'}, {'id': 'a'}, {}]}), ['a', 'b'])
        self.assertEqual(parse_models({'models': ['b', 'a']}), ['a', 'b'])

    def test_provider_prefixed_duplicates_are_dropped(self):
        self.assertEqual(dedupe({'a', 'vllm/a', 'azure/b'}), ['a', 'azure/b'])

    def test_urls_include_old_proxy_fallback(self):
        self.assertEqual(model_urls('https://gw/anthropic'), ['https://gw/v1/models', 'https://gw/anthropic/v1/models'])
        self.assertEqual(model_urls('https://gw'), ['https://gw/v1/models'])
        self.assertIn('http://localhost:45321/gateway/models', model_urls('http://localhost:45321/proxy'))


if __name__ == '__main__':
    unittest.main()
