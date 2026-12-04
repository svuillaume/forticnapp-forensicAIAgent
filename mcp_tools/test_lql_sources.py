import unittest

import lql_sources as s


def ds(name, description='', fields=()):
    return {'name': name, 'description': description,
            'resultSchema': [{'name': f, 'dataType': 'String'} for f in fields]}


CATALOG = [
    ds('LW_CFG_AWS_S3', "Results from Amazon Simple Storage Service 'list-buckets'"),
    ds('LW_CFG_AWS_S3_GET_BUCKET_ENCRYPTION', 'S3 get-bucket-encryption'),
    ds('LW_CFG_AWS_RDS_DB_INSTANCES', 'RDS describe-db-instances'),
    ds('LW_CFG_AWS_IAM_USERS', 'IAM list-users'),
    ds('LW_CFG_AWS_IAM_USERS_GET_CREDENTIAL_REPORT', 'IAM get-credential-report'),
    ds('LW_CFG_GCP_STORAGE_BUCKET', 'storage bucket'),
    ds('LW_HE_PROCESSES', 'Host processes', ['MID', 'CMDLINE']),
]


def names(requirement):
    return [d['name'] for d in s.match(CATALOG, requirement)]


class Match(unittest.TestCase):
    def test_s3_buckets(self):
        self.assertEqual(names('Which AWS S3 buckets are in Canada?')[0], 'LW_CFG_AWS_S3')

    def test_mfa_points_to_credential_report(self):
        self.assertIn('LW_CFG_AWS_IAM_USERS_GET_CREDENTIAL_REPORT', names('IAM users without MFA'))

    def test_database_means_rds(self):
        self.assertIn('LW_CFG_AWS_RDS_DB_INSTANCES', names('unencrypted AWS databases'))

    def test_named_cloud_excludes_others(self):
        self.assertEqual(names('public GCP storage buckets'), ['LW_CFG_GCP_STORAGE_BUCKET'])


class Grounding(unittest.TestCase):
    def test_lists_real_names_with_config_keys(self):
        out = s.grounding(CATALOG, 'S3 buckets', lambda name: ['BucketRegion', 'Name'])
        self.assertIn('LW_CFG_AWS_S3', out)
        self.assertIn('RESOURCE_CONFIG keys: BucketRegion, Name', out)

    def test_telemetry_uses_schema_fields(self):
        out = s.grounding(CATALOG, 'host processes', lambda name: self.fail('sampled'))
        self.assertIn('fields: MID, CMDLINE', out)

    def test_sample_failure_is_not_fatal(self):
        def boom(name):
            raise RuntimeError('x')
        self.assertIn('LW_CFG_AWS_S3', s.grounding(CATALOG, 'S3 buckets', boom))


class Hints(unittest.TestCase):
    def test_unknown_source_suggests_real_names(self):
        out = s.error_hint(CATALOG, "Source named 'LW_CFG_AWS_S3_BUCKETS' is not found on line 3")
        self.assertIn('LW_CFG_AWS_S3', out)

    def test_other_error_has_no_hint(self):
        self.assertEqual(s.error_hint(CATALOG, 'syntax error'), '')

    def test_anchored_rlike_warns(self):
        self.assertIn('whole value', s.rlike_hint("filter { R RLIKE '^ca-' }"))
        self.assertEqual(s.rlike_hint("filter { R LIKE 'ca-%' }"), '')
        self.assertEqual(s.rlike_hint("filter { R RLIKE 'ca-.*' }"), '')


class Prompt(unittest.TestCase):
    def test_prompt_has_no_anchored_region_examples(self):
        text = ''
        for name in ('lql_prompt.py', 'lql_tools.py', 'lql_report.py'):
            with open(name) as f:
                text += f.read()
        self.assertNotIn("RLIKE '^", text)
        for wrong in ('LW_CFG_AWS_S3_BUCKETS', 'LW_CFG_AWS_RDS_INSTANCES', 'LW_CFG_GCP_COMPUTE_INSTANCES',
                      'LW_CFG_AZURE_COMPUTE_VMS', 'LW_HE_PROCESSES_OPEN_PORTS', 'RESOURCE_CONFIG:MfaActive'):
            self.assertNotIn(wrong, text)


if __name__ == '__main__':
    unittest.main()
