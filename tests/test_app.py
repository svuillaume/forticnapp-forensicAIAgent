import asyncio
import json
import unittest
from types import SimpleNamespace

import app


class PageCaching(unittest.TestCase):
    def test_page_and_scripts_are_never_served_stale(self):
        request = SimpleNamespace(url=SimpleNamespace(path='/dashboard.js'))
        for handler in (app.index, app.asset):
            self.assertEqual(asyncio.run(handler(request)).headers.get('cache-control'), 'no-store')


class ComplianceReport(unittest.TestCase):
    def call(self, payload, content_type='application/json'):
        async def read():
            return payload
        request = SimpleNamespace(headers={'content-type': content_type}, json=read)
        response = asyncio.run(app.compliance(request))
        return response.status_code, json.loads(response.body)

    def setUp(self):
        self.original = app.mcp_client.frameworks.findings
        self.addCleanup(setattr, app.mcp_client.frameworks, 'findings', self.original)

    def test_selected_frameworks_are_fetched(self):
        app.mcp_client.frameworks.findings = lambda lql_dir, names: 'report for ' + ', '.join(names)
        self.assertEqual(self.call({'frameworks': ['AWS HIPAA']}), (200, {'report': 'report for AWS HIPAA'}))

    def test_failures_are_errors_not_empty_reports(self):
        def boom(lql_dir, names):
            raise ValueError('Unknown framework')
        app.mcp_client.frameworks.findings = boom
        self.assertEqual(self.call({'frameworks': ['x']}), (502, {'error': 'Unknown framework'}))

    def test_bad_requests_are_refused(self):
        self.assertEqual(self.call({'frameworks': []})[0], 400)
        self.assertEqual(self.call({'frameworks': ['a']}, 'text/plain')[0], 400)


class CodeSec(unittest.TestCase):
    def call(self, payload):
        async def read():
            return payload
        response = asyncio.run(app.codesec_scan(SimpleNamespace(headers={'content-type': 'application/json'}, json=read)))
        return response.status_code, json.loads(response.body)

    def fake(self, result):
        def scan(url, branch, username, token):
            if isinstance(result, Exception):
                raise result
            return {**result, 'got': [url, branch, username, token]}
        original, app.codesec.scan = app.codesec.scan, scan
        self.addCleanup(setattr, app.codesec, 'scan', original)

    def test_scan_result_is_returned(self):
        self.fake({'report': 'ok'})
        status, body = self.call({'url': 'u', 'username': 'n', 'token': 't'})
        self.assertEqual((status, body['got']), (200, ['u', '', 'n', 't']))

    def test_private_repo_asks_the_page_for_credentials(self):
        self.fake(app.codesec.AuthRequired('private'))
        self.assertEqual(self.call({'url': 'u'}), (401, {'auth_required': True, 'error': 'private'}))

    def test_bad_link_and_failed_scan(self):
        self.fake(ValueError('bad link'))
        self.assertEqual(self.call({'url': 'u'}), (400, {'error': 'bad link'}))
        self.fake(RuntimeError('scan broke'))
        self.assertEqual(self.call({'url': 'u'}), (502, {'error': 'scan broke'}))
        self.assertEqual(self.call({'url': 5})[0], 400)


if __name__ == '__main__':
    unittest.main()
