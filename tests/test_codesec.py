import json
import os
import subprocess
import tempfile
import unittest

from features import codesec as cs


class RepoUrl(unittest.TestCase):
    def test_the_three_providers(self):
        self.assertEqual(cs.parse_repo_url('https://github.com/org/repo'), ('https://github.com/org/repo.git', ''))
        self.assertEqual(cs.parse_repo_url(' https://gitlab.com/g/sub/repo.git/ '), ('https://gitlab.com/g/sub/repo.git', ''))
        self.assertEqual(cs.parse_repo_url('https://bitbucket.org/team/repo'), ('https://bitbucket.org/team/repo.git', ''))

    def test_browser_links_give_the_branch(self):
        self.assertEqual(cs.parse_repo_url('https://github.com/o/r/tree/dev'), ('https://github.com/o/r.git', 'dev'))
        self.assertEqual(cs.parse_repo_url('https://gitlab.com/g/s/r/-/tree/v2'), ('https://gitlab.com/g/s/r.git', 'v2'))
        self.assertEqual(cs.parse_repo_url('https://bitbucket.org/t/r/src/main'), ('https://bitbucket.org/t/r.git', 'main'))

    def test_anything_else_is_refused(self):
        for bad in ('http://github.com/o/r', 'git@github.com:o/r.git', 'file:///etc', 'https://evil.com/o/r',
                    'https://user:pw@github.com/o/r', 'https://github.com:8443/o/r', 'https://github.com/o',
                    'https://github.com/o/../r', 'https://github.com/o/r?x=1', '--upload-pack=x'):
            with self.assertRaises(ValueError, msg=bad):
                cs.parse_repo_url(bad)

    def test_branch_cannot_be_an_option(self):
        for bad in ('-x', 'a b', 'a..b'):
            with self.assertRaises(ValueError):
                cs.check_branch(bad)


class Clone(unittest.TestCase):
    def run_clone(self, stderr, token=''):
        seen = {}

        def fake(cmd, **kw):
            seen.update(cmd=cmd, env=kw['env'])
            return subprocess.CompletedProcess(cmd, 128 if stderr else 0, '', stderr)

        original, cs.subprocess.run = cs.subprocess.run, fake
        try:
            cs.clone('https://github.com/o/r.git', '', '/tmp/x', '', token)
        finally:
            cs.subprocess.run = original
        return seen

    def test_private_repo_asks_for_auth(self):
        for msg in ("fatal: could not read Username for 'https://github.com': terminal prompts disabled",
                    'remote: Invalid username or password.\nfatal: Authentication failed for x'):
            with self.assertRaises(cs.AuthRequired):
                self.run_clone(msg)

    def test_other_failures_are_errors_without_the_token(self):
        with self.assertRaises(RuntimeError) as caught:
            self.run_clone('fatal: unable to access: sekret123', 'sekret123')
        self.assertNotIn('sekret123', str(caught.exception))

    def test_token_travels_only_in_the_environment(self):
        seen = self.run_clone('', 'sekret123')
        self.assertNotIn('sekret123', ' '.join(seen['cmd']))
        self.assertEqual(seen['env']['CODESEC_TOKEN'], 'sekret123')
        self.assertEqual(seen['env']['CODESEC_USER'], 'x-access-token')
        self.assertIn('credential.helper=', seen['cmd'])
        self.assertIn('core.symlinks=false', seen['cmd'])

    def test_without_a_token_nothing_is_offered(self):
        env = self.run_clone('')['env']
        self.assertNotIn('GIT_ASKPASS', env)
        self.assertNotIn('BIFROST_VIRTUAL_KEY', env)
        self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')

    def test_askpass_answers_both_questions(self):
        with tempfile.TemporaryDirectory() as d:
            script = cs.askpass(d)
            env = {'CODESEC_USER': 'u', 'CODESEC_TOKEN': 't$(x)'}
            for question, answer in (("Username for 'h':", 'u'), ("Password for 'h':", 't$(x)')):
                out = subprocess.run([script, question], env=env, capture_output=True, text=True).stdout
                self.assertEqual(out.strip(), answer)


class Config(unittest.TestCase):
    def test_repo_supplied_scanner_config_is_removed(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, 'sub', '.lacework'))
            for name in ('.checkov.yaml', 'sub/.checkov.yml', 'sub/.lacework/codesec.yaml', 'keep.tf'):
                open(os.path.join(d, name), 'w').close()
            removed = cs.strip_scanner_config(d)
            self.assertEqual(sorted(removed), ['.checkov.yaml', 'sub/.checkov.yml', 'sub/.lacework'])
            self.assertTrue(os.path.exists(os.path.join(d, 'keep.tf')))


SCA = {'Artifacts': [{'Id': '2', 'Name': 'minimist', 'Version': {'Version': '0.0.8'}}],
       'Vulnerabilities': [
           {'AffectedArtifactIds': ['2'], 'Info': {'ExternalId': 'CVE-1', 'Severity': 'high', 'FixVersion': {'Version': '1.2.6'}}},
           {'AffectedArtifactIds': ['2'], 'Info': {'ExternalId': 'CVE-2', 'Severity': 'critical'}}],
       'Weaknesses': [
           {'Info': {'ExternalId': 'CWE-78', 'Name': 'Command injection', 'Category': 'SAST'},
            'Instances': [{'Severity': 'medium', 'LocationDetails': [{'LineLocation': {'RelativePath': 'a.py', 'Start': 2}}]}]},
           {'Info': {'ExternalId': 'S-1', 'Name': 'AWS key', 'Category': 'Secret'},
            'Instances': [{'Severity': 'high', 'LocationDetails': [{'LineLocation': {'RelativePath': 'k.env', 'Start': 1}}],
                           'Snippet': 'AKIAVERYSECRET'}]}]}
IAC = {'findings': [{'pass': False, 'policyId': 'ckv-docker-8', 'severity': 'Medium', 'title': 'root | user', 'filePath': 'Dockerfile', 'line': 2},
                    {'pass': True, 'policyId': 'ok'}]}


class Report(unittest.TestCase):
    def test_tables_per_scan_type_worst_first(self):
        out = cs.report('o/r', SCA, IAC, 3, [])
        self.assertIn('| SCA (dependencies) | 2 | 1 | 1 | 0 | 0 |', out)
        self.assertIn('| SAST (code) | 1 | 0 | 0 | 1 | 0 |', out)
        self.assertIn('| Secrets | 1 | 0 | 1 | 0 | 0 |', out)
        self.assertIn('| IaC | 1 | 0 | 0 | 1 | 0 |', out)
        self.assertLess(out.index('CVE-2'), out.index('CVE-1'))
        self.assertIn('| Critical | CVE-2 | minimist | 0.0.8 |', out)
        self.assertIn('root \\| user', out)
        self.assertNotIn('AKIAVERYSECRET', out)
        self.assertIn('Packages in SBOM: 3', out)

    def test_a_scan_that_did_not_run_is_not_zero(self):
        out = cs.report('o/r', SCA, None, 0, ['IaC not checked: checkov not installed'])
        self.assertIn('| IaC | not checked |', out)
        self.assertIn('checkov not installed', out)


if __name__ == '__main__':
    unittest.main()
