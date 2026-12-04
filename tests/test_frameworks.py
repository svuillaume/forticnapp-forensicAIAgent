import unittest
from datetime import datetime

from features import frameworks as fw

DEFS = [
    {'reportDefinitionGuid': 'g1', 'reportName': 'CIS AWS', 'subReportType': 'AWS', 'reportType': 'COMPLIANCE',
     'reportDefinition': {'sections': [{'policies': ['lacework-global-p1', 'lacework-global-p2']}, {'policies': ['lacework-global-p2', 'lacework-global-p3']}]}},
    {'reportDefinitionGuid': 'g2', 'reportName': 'CIS Azure', 'subReportType': 'Azure', 'reportType': 'COMPLIANCE',
     'reportDefinition': {'sections': [{'policies': ['lacework-global-z1']}]}},
]
P1 = {'id': 'lacework-global-p1', 'severity': 'High', 'recommendation': 'fix p1', 'region': 'r'}
ROWS = [{**P1, 'resource': 'a'}, {**P1, 'resource': 'b'},
        {'id': 'lacework-global-p3', 'severity': 'Critical', 'recommendation': 'fix p3', 'resource': 'a'},
        {'id': 'other', 'severity': 'High'}]


class FrameworksTest(unittest.TestCase):
    def test_catalog(self):
        cat = fw.catalog(DEFS)
        self.assertEqual([(f['name'], f['cloud'], len(f['policies'])) for f in cat],
                         [('CIS AWS', 'AWS', 3), ('CIS Azure', 'AZURE', 1)])

    def test_select_by_name_and_whole_cloud(self):
        cat = fw.catalog(DEFS)
        self.assertEqual([f['name'] for f in fw.select(cat, ['cis aws'])], ['CIS AWS'])
        self.assertEqual([f['name'] for f in fw.select(cat, ['all:azure'])], ['CIS Azure'])
        with self.assertRaises(ValueError):
            fw.select(cat, ['nope'])

    def test_findings_only_count_framework_policies(self):
        out = fw.report(fw.select(fw.catalog(DEFS), ['CIS AWS']), {'AWS': (ROWS, True)})
        self.assertIn('| CIS AWS | AWS | 3 | 2 | 3 |', out)
        self.assertLess(out.index('fix p3'), out.index('fix p1'))
        self.assertNotIn('other', out)
        self.assertIn('not proof of a pass', out)

    def test_failed_cloud_is_not_reported_as_zero(self):
        out = fw.report(fw.select(fw.catalog(DEFS), ['CIS Azure']), {'AZURE': 'API error 400'})
        self.assertIn('| CIS Azure | AZURE | 1 | not checked | not checked |', out)
        self.assertIn('API error 400', out)

    def test_legacy_ids_are_not_reported_as_zero(self):
        old = [{'reportDefinitionGuid': 'g3', 'reportName': 'Old AWS', 'subReportType': 'AWS', 'reportType': 'COMPLIANCE',
                'reportDefinition': {'sections': [{'policies': ['AWS_CIS_1_1']}]}}]
        cat = fw.catalog(old + DEFS)
        self.assertEqual({f['name']: f['legacy'] for f in cat}, {'CIS AWS': False, 'CIS Azure': False, 'Old AWS': True})
        out = fw.report(fw.select(cat, ['Old AWS']), {'AWS': (ROWS, True)})
        self.assertIn('| Old AWS | AWS | 1 | not checked | not checked |', out)
        self.assertIn('legacy policy IDs', out)

    def test_older_lw_ids_are_legacy_too(self):
        old = [{'reportDefinitionGuid': 'g4', 'reportName': 'PCI Report', 'subReportType': 'AWS', 'reportType': 'COMPLIANCE',
                'reportDefinition': {'sections': [{'policies': ['AWS_CIS_1_1', 'LW_AWS_IAM_1', 'LW_S3_1']}]}}]
        self.assertTrue(fw.catalog(old)[0]['legacy'])

    def test_daily_repeats_count_once(self):
        out = fw.report(fw.select(fw.catalog(DEFS), ['CIS AWS']), {'AWS': (ROWS * 7, True)})
        self.assertIn('| CIS AWS | AWS | 3 | 2 | 3 |', out)
        self.assertIn('| High | 2 | AWS | lacework-global-p1 |', out)

    def test_window_is_seven_days(self):
        sent = []

        class Client:
            def _lw_request(self, method, path, body=None):
                sent.append(body)
                return {'data': []}

        original, fw._client = fw._client, lambda _: Client()
        try:
            fw.fetch_violations('x', 'AWS')
        finally:
            fw._client = original
        when = sent[0]['timeFilter']
        span = datetime.fromisoformat(when['endTime']) - datetime.fromisoformat(when['startTime'])
        self.assertEqual(span.days, 7)
        self.assertIn('last 7 days', fw.report([], {}))

    def test_partial_results_are_flagged(self):
        out = fw.report(fw.select(fw.catalog(DEFS), ['CIS AWS']), {'AWS': (ROWS, False)})
        self.assertIn('PARTIAL', out)


if __name__ == '__main__':
    unittest.main()
