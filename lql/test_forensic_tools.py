import json
import unittest

import forensic_tools as ft


def op(name):
    return next(o for o in ft.load_catalog() if o['name'] == name)


class Fake:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class ForensicToolsTest(unittest.TestCase):
    def test_catalog_is_read_only(self):
        for o in ft.load_catalog():
            if o['method'] == 'POST':
                self.assertTrue(o['path'].endswith(('/search', '/validate')), o['path'])
            self.assertNotRegex(o['path'], r'(?i)token|webhook|channel|close|comment|scan')

    def test_search_builds_time_window_and_table(self):
        fake = Fake({'data': [{'username': 'root', 'info': {'ip': '1.2.3.4'}}], 'paging': {'totalRows': 1}})
        out = ft.run(op('fc_user_logins_search'), fake, days=3, filters=[{'field': 'username', 'expression': 'eq', 'value': 'root'}])
        method, path, body = fake.calls[0]
        self.assertEqual((method, path), ('POST', '/api/v2/Activities/UserLogins/search'))
        self.assertEqual(body['filters'][0]['value'], 'root')
        self.assertLess(body['timeFilter']['startTime'], body['timeFilter']['endTime'])
        self.assertIn('| username | info |', out)
        self.assertIn('{"ip":"1.2.3.4"}', out)

    def test_window_is_capped_at_seven_days_and_can_be_shifted(self):
        a, b = ft.window(30, 0), ft.window(7, 7)
        self.assertAlmostEqual(ft.span_days(a), 7, places=2)
        self.assertEqual(b['endTime'][:10], ft.window(7, 0)['startTime'][:10])

    def test_pagination_stops_at_limit_and_reports_total(self):
        page = {'data': [{'a': 1}, {'a': 2}], 'paging': {'totalRows': 9, 'urls': {'nextPage': 'https://t/api/v2/next'}}}
        fake = Fake(page, page)
        out = ft.run(op('fc_processes_search'), fake, limit=3)
        self.assertIn('Results: 3 rows (total: 9)', out)
        self.assertEqual(len(fake.calls), 2)

    def test_errors_are_not_empty_results(self):
        out = ft.run(op('fc_dns_search'), Fake(RuntimeError('403: denied')))
        self.assertTrue(out.startswith('Error:'), out)
        self.assertTrue(ft.run(op('fc_dns_search'), Fake({})).startswith('No results'))

    def test_detail_calls_quote_the_identifier(self):
        fake = Fake({'data': {'policyId': 'p', 'severity': 'high'}})
        out = ft.run(op('fc_policy_details'), fake, id='lw global/1')
        self.assertEqual(fake.calls[0][1], '/api/v2/Policies/lw%20global%2F1')
        self.assertIn('| severity | high |', out)
        self.assertTrue(ft.run(op('fc_policy_details'), Fake(), id='..').startswith('Error:'))

    def test_alert_scope_and_entity(self):
        fake = Fake({'data': {'x': 1}}, {'data': {'y': 2}})
        ft.run(op('fc_alert_details'), fake, id='42', scope='Timeline')
        ft.run(op('fc_alert_entity_details'), fake, id='42', entity_type='IpAddress', entity_value='1.2.3.4')
        self.assertEqual(fake.calls[0][1], '/api/v2/Alerts/42?scope=Timeline')
        self.assertEqual(fake.calls[1][1], '/api/v2/Alerts/EntityDetails/42?contextEntityType=IpAddress&entityValue=1.2.3.4')

    def test_secrets_are_redacted(self):
        out = ft.run(op('fc_cloud_accounts'), Fake({'data': [{'name': 'a', 'data': {'clientSecret': 's3cr3t', 'api_key': 'k9'}}]}))
        self.assertNotIn('s3cr3t', out)
        self.assertNotIn('k9', out)

    def test_policy_search_has_no_time_window(self):
        fake = Fake({'data': [{'policyId': 'p'}]})
        ft.run(op('fc_policies_search'), fake)
        self.assertEqual(fake.calls[0][2], {'filters': []})

    def test_alert_tools_share_the_alert_id_argument(self):
        self.assertEqual(op('fc_alert_entities')['kind'], 'alert_get')

    def test_validate_lql(self):
        fake = Fake({'data': {'ok': True}})
        ft.run(op('fc_validate_lql'), fake, query_text='{ source { X } return distinct { A } }')
        self.assertEqual(fake.calls[0][2]['queryText'][:1], '{')


if __name__ == '__main__':
    unittest.main()
