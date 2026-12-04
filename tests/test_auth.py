import json
import os
import shutil
import stat
import tempfile
import unittest

from starlette.testclient import TestClient

import app
from core import mcp_client
from security import auth

PASSWORD = 'test-only-Pa55{word}'
FILE = json.dumps({'keyId': 'k', 'secret': 's', 'account': 'demo.lacework.net'})


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        original, auth.PATH = auth.PATH, os.path.join(folder, 'admin_auth.json')
        self.addCleanup(setattr, auth, 'PATH', original)
        auth.reset()
        self.addCleanup(auth.reset)
        self.client = TestClient(app.app, base_url='http://localhost')

    def login(self, user='admin', password=PASSWORD):
        return self.client.post('/admin/login', json={'user': user, 'password': password})


class Passwords(Base):
    def test_only_a_salted_hash_is_stored(self):
        auth.set_password('admin', PASSWORD)
        with open(auth.PATH) as f:
            text = f.read()
        self.assertNotIn(PASSWORD, text)
        self.assertEqual(stat.S_IMODE(os.stat(auth.PATH).st_mode), 0o600)
        self.assertTrue(auth.check('admin', PASSWORD))
        self.assertFalse(auth.check('admin', PASSWORD + 'x'))
        self.assertFalse(auth.check('root', PASSWORD))

    def test_weak_passwords_are_refused(self):
        with self.assertRaises(ValueError):
            auth.set_password('admin', 'short')


class Access(Base):
    def test_admin_actions_need_a_login(self):
        auth.set_password('admin', PASSWORD)
        for path in ('/admin/credentials', '/admin/credentials/remove'):
            self.assertEqual(self.client.post(path, json={'file': FILE}).status_code, 401, path)
        self.assertFalse(self.client.get('/admin/session').json()['logged_in'])
        reply = self.login()
        self.assertEqual(reply.status_code, 200)
        cookie = reply.headers['set-cookie'].lower()
        self.assertIn('httponly', cookie)
        self.assertIn('samesite=strict', cookie)
        self.assertTrue(self.client.get('/admin/session').json()['logged_in'])
        self.assertEqual(self.client.post('/admin/credentials/remove', json={}).status_code, 200)
        self.client.post('/admin/logout', json={})
        self.assertEqual(self.client.post('/admin/credentials/remove', json={}).status_code, 401)

    def test_a_stolen_old_cookie_stops_working_after_logout(self):
        auth.set_password('admin', PASSWORD)
        self.login()
        token = self.client.cookies['admin_session']
        self.client.post('/admin/logout', json={})
        self.assertFalse(auth.valid(token))

    def test_sessions_expire(self):
        token = auth.open_session(now=0)
        self.assertTrue(auth.valid(token, now=auth.LIFETIME - 1))
        self.assertFalse(auth.valid(token, now=auth.LIFETIME + 1))

    def test_guessing_is_slowed_down(self):
        auth.set_password('admin', PASSWORD)
        for _ in range(auth.TRIES):
            self.assertEqual(self.login(password='wrong-password!').status_code, 401)
        self.assertEqual(self.login().status_code, 429)

    def test_without_a_password_set_admin_stays_closed(self):
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.client.get('/admin/session').json(), {'logged_in': False, 'configured': False})

    def test_login_needs_json(self):
        self.assertEqual(self.client.post('/admin/login', content='user=admin').status_code, 400)


class Reset(Base):
    NEW = 'another-Test-Pa55word'

    def change(self, current=PASSWORD, new=NEW):
        return self.client.post('/admin/password', json={'current': current, 'new': new})

    def setUp(self):
        super().setUp()
        auth.set_password('admin', PASSWORD)

    def test_a_logged_in_admin_changes_the_password(self):
        self.login()
        other = auth.open_session()
        reply = self.change()
        self.assertEqual(reply.status_code, 200)
        self.assertNotIn(self.NEW, reply.text)
        self.assertTrue(auth.check('admin', self.NEW))
        self.assertFalse(auth.check('admin', PASSWORD))
        self.assertFalse(auth.valid(other))  # other sessions end
        self.assertTrue(self.client.get('/admin/session').json()['logged_in'])  # this one continues

    def test_it_needs_a_login(self):
        self.assertEqual(self.change().status_code, 401)
        self.assertTrue(auth.check('admin', PASSWORD))

    def test_it_needs_the_current_password(self):
        self.login()
        self.assertEqual(self.change(current='wrong-password!').status_code, 403)
        self.assertTrue(auth.check('admin', PASSWORD))

    def test_guessing_the_current_password_is_slowed_down(self):
        self.login()
        for _ in range(auth.TRIES):
            self.change(current='wrong-password!')
        self.assertEqual(self.change().status_code, 429)

    def test_a_weak_new_password_is_refused(self):
        self.login()
        self.assertEqual(self.change(new='short').status_code, 400)
        self.assertTrue(auth.check('admin', PASSWORD))


class Page(Base):
    def test_the_admin_panel_asks_for_a_login(self):
        with open(os.path.join(mcp_client.ROOT, 'web', 'index.html')) as f:
            page = f.read()
        self.assertIn('<input id="loginpass" type="password"', page)
        self.assertIn('<div id="adminbody" hidden>', page)
        for field in ('pwcurrent', 'pwnew', 'pwrepeat'):
            self.assertIn(f'<input id="{field}" type="password"', page)


if __name__ == '__main__':
    unittest.main()
