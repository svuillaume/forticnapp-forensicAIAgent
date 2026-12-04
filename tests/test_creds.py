import asyncio
import json
import os
import sys
import unittest
from types import SimpleNamespace

import app
from core import mcp_client
from security import auth
from features import codesec
from security import creds

SECRET = '_test_secret_value'
FILE = json.dumps({'keyId': 'TEST_ABCD1234', 'secret': SECRET, 'subAccount': '', 'account': 'demo.lacework.net'})


class Base(unittest.TestCase):
    def setUp(self):
        self.env = dict(os.environ)
        self.original = creds.send
        self.sent = []
        creds.send = lambda url, headers, payload=None: self.sent.append((url, headers, payload)) or {'token': 't'}

        def restore():
            creds.clear()
            creds.send = self.original
            os.environ.clear()
            os.environ.update(self.env)
        self.addCleanup(restore)


class Parse(Base):
    def test_the_console_download_is_read(self):
        self.assertEqual(creds.parse(FILE), {'account': 'demo.lacework.net', 'key_id': 'TEST_ABCD1234',
                                             'secret': SECRET, 'sub_account': ''})

    def test_account_can_be_typed_when_the_file_has_none(self):
        text = json.dumps({'keyId': 'k', 'secret': 's'})
        self.assertEqual(creds.parse(text, 'demo')['account'], 'demo.lacework.net')

    def test_the_secret_can_only_go_to_lacework(self):
        for account in ('evil.com', 'demo.lacework.net.evil.com', 'evil.com/x', 'a@evil.com', 'evil.com#.lacework.net', ''):
            with self.assertRaises(ValueError, msg=account):
                creds.parse(json.dumps({'keyId': 'k', 'secret': 's', 'account': account}))

    def test_other_files_are_refused(self):
        for text in ('not json', '[]', '{}', json.dumps({'keyId': 'k', 'account': 'demo'}),
                     json.dumps({'keyId': 'k', 'secret': 'a\nb', 'account': 'demo'})):
            with self.assertRaises(ValueError, msg=text):
                creds.parse(text)


class Use(Base):
    def test_upload_checks_the_key_then_applies_it_in_memory(self):
        os.environ['LW_SECRET'] = 'from-dotenv'
        status = creds.upload(FILE)
        url, headers, _ = self.sent[0]
        self.assertEqual(url, 'https://demo.lacework.net/api/v2/access/tokens')
        self.assertEqual(headers['X-LW-UAKS'], SECRET)
        self.assertEqual(status, {'uploaded': True, 'account': 'demo.lacework.net', 'sub_account': ''})
        self.assertEqual((os.environ['LW_SECRET'], os.environ['LW_SUB_ACCOUNT']), (SECRET, ''))
        self.assertEqual(creds.mcp_env()['LW_KEY_ID'], 'TEST_ABCD1234')
        self.assertEqual(creds.scanner_env()['LW_API_SECRET'], SECRET)
        creds.clear()
        self.assertEqual(os.environ['LW_SECRET'], '')
        self.assertEqual(creds.mcp_env()['LW_SECRET'], '')
        self.assertEqual(creds.scanner_env(), {})

    def test_a_refused_key_changes_nothing_and_is_not_repeated(self):
        def refuse(url, headers, payload=None):
            raise creds.ApiError(401, 'bad ' + SECRET)
        creds.send = refuse
        with self.assertRaises(RuntimeError) as caught:
            creds.upload(FILE)
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertFalse(creds.status()['uploaded'])

    def test_a_cached_token_of_the_old_key_is_dropped(self):
        fake = SimpleNamespace(_lw_token='old', _lw_token_expiry=9e9)
        original = sys.modules.get('mcp_server')
        sys.modules['mcp_server'] = fake
        self.addCleanup(lambda: sys.modules.__setitem__('mcp_server', original) if original else sys.modules.pop('mcp_server'))
        creds.upload(FILE)
        self.assertIsNone(fake._lw_token)

    def test_git_never_sees_the_secret(self):
        creds.upload(FILE)
        self.assertNotIn(SECRET, codesec.clean_env().values())


class NoLocalFiles(Base):
    def test_blank_values_stop_the_lql_server_reading_its_env_file(self):
        # It fills in only variables that are absent, so each one must be present and empty.
        env = creds.mcp_env()
        self.assertEqual({env[name] for name in creds.VARS}, {''})
        self.assertEqual({os.environ[name] for name in creds.VARS}, {''})
        self.assertFalse(set(creds.VARS) & set(codesec.clean_env()))

    def test_compliance_without_a_key_says_what_to_do(self):
        with self.assertRaisesRegex(ValueError, 'Admin'):
            app.mcp_client.frameworks.fetch_catalog(app.mcp_client.MCP_DIR)

    def test_the_app_reads_no_env_file(self):
        for name in ('core/mcp_client.py', 'models/bifrost.py', 'app.py'):
            with open(os.path.join(app.mcp_client.ROOT, name)) as f:
                self.assertNotIn("'.env'", f.read())


class Gateway(Base):
    def test_bifrost_needs_a_url_from_the_page(self):
        self.assertIsNone(app.provider_choice({'provider': 'bifrost'}))
        for bad in ('ftp://x', 'https://user@x', 'https://x y', 'x', 5):
            self.assertIsNone(app.provider_choice({'provider': 'bifrost', 'base_url': bad}), bad)
        self.assertEqual(app.provider_choice({'base_url': 'https://gw.test/anthropic/'}),
                         ('bifrost', '', 'https://gw.test/anthropic'))

    def test_requests_use_that_url_and_key(self):
        sent = []
        original, app.bifrost._post = app.bifrost._post, lambda *a: sent.append(a) or {}
        self.addCleanup(setattr, app.bifrost, '_post', original)
        asyncio.run(app.bifrost.model_caller('m', True, 'bifrost', 'k', 'https://gw.test')('s', [], []))
        self.assertEqual(sent[0][1:], ('https://gw.test', 'k'))


class Page(Base):
    def test_neither_the_key_nor_the_file_name_is_shown(self):
        with open(os.path.join(mcp_client.ROOT, 'web', 'index.html')) as f:
            page = f.read()
        self.assertRegex(page, r'<input id="adminfile" type="file"[^>]*hidden>')
        self.assertNotIn('key_id', page)


class Window(Base):
    def test_clear_button_and_admin_closing_itself_are_wired(self):
        with open(os.path.join(mcp_client.ROOT, 'web', 'index.html')) as f:
            page = f.read()
        self.assertIn('<button id="clear" type="button"', page)
        self.assertEqual(page.count('closeAdminWhenReady()'), 3)  # definition, model key, FortiCNAPP key


class Layout(Base):
    def test_the_guide_can_be_minimised_and_the_right_column_is_gone(self):
        with open(os.path.join(mcp_client.ROOT, 'web', 'index.html')) as f:
            page = f.read()
        self.assertIn('<button id="guidebtn" type="button"', page)
        self.assertIn('nav.min>:not(.guidehead){display:none!important}', page)
        self.assertNotIn('On this page', page)


class Endpoint(Base):
    def call(self, handler, payload, content_type='application/json'):
        async def read():
            return payload
        request = SimpleNamespace(headers={'content-type': content_type}, json=read,
                                  cookies={app.COOKIE: auth.open_session()})
        response = asyncio.run(handler(request))
        return response.status_code, response.body.decode()

    def test_upload_status_and_remove_never_return_the_secret(self):
        code, body = self.call(app.admin_upload, {'file': FILE})
        self.assertEqual(code, 200)
        shown = body + self.call(app.admin_status, None)[1]
        for part in (SECRET, 'TEST_ABCD', '1234'):
            self.assertNotIn(part, shown)
        self.assertIn('"uploaded":false', self.call(app.admin_remove, {})[1])

    def test_bad_requests(self):
        self.assertEqual(self.call(app.admin_upload, {'file': 'x'})[0], 400)
        self.assertEqual(self.call(app.admin_upload, {'file': FILE}, 'text/plain')[0], 400)
        self.assertEqual(self.call(app.admin_remove, {}, 'text/plain')[0], 400)


if __name__ == '__main__':
    unittest.main()
