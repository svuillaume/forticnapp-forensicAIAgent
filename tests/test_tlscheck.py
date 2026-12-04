import asyncio
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from starlette.testclient import TestClient

from core import agent
import app
from features import tlscheck

FAILED = 'x:error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure:r.c:1:SSL alert number 40\nNew, (NONE), Cipher is (NONE)\nVerify return code: 0 (ok)\n'
OK = 'Negotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nServer public key is 2048 bit\nVerify return code: 0 (ok)\n'


class Target(unittest.TestCase):
    def test_urls_and_host_port(self):
        self.assertEqual(tlscheck.parse_target('https://app.example.com/a?b'), ('app.example.com', 443))
        self.assertEqual(tlscheck.parse_target(' app.example.com:8443 '), ('app.example.com', 8443))
        self.assertEqual(tlscheck.parse_target('[::1]:9'), ('::1', 9))

    def test_junk_is_refused(self):
        for bad in ('', '-proxy:1', 'a b', 'host:99999', 'host:abc', 'https://', 'a;rm', 'x\ny'):
            with self.assertRaises(ValueError, msg=bad):
                tlscheck.parse_target(bad)


class Classify(unittest.TestCase):
    def test_a_failed_handshake_is_not_accepted(self):
        status, detail = tlscheck.classify(FAILED)
        self.assertEqual(status, 'Not accepted')
        self.assertIn('handshake failure', detail)

    def test_accepted_shows_protocol_cipher_and_group(self):
        self.assertEqual(tlscheck.classify(OK), ('Accepted', 'TLSv1.3, TLS_AES_256_GCM_SHA384, group X25519MLKEM768'))

    def test_an_elliptic_curve_key_names_the_curve(self):
        out = 'Peer Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.3, Cipher is X\n'
        self.assertEqual(tlscheck.classify(out)[1], 'TLSv1.3, X, group ECDH prime256v1')

    def test_an_option_openssl_lacks_is_not_tested(self):
        self.assertEqual(tlscheck.classify('Call to SSL_CONF_cmd(-groups, MLKEM512) failed')[0], 'Not tested')


class Scan(unittest.TestCase):
    def test_every_family_is_probed_with_the_protocol_that_honours_it(self):
        calls = []

        def run(args):
            calls.append(args)
            return FAILED if '-sigalgs' in args else OK
        result = tlscheck.scan('example.com', run=run)
        self.assertIn(['-tls1_2', '-cipher', 'aECDSA'], calls)
        self.assertTrue(any(a[:2] == ['-tls1_3', '-sigalgs'] for a in calls))
        self.assertIn(['-tls1_3', '-groups', 'SecP384r1MLKEM1024'], calls)
        self.assertIn('| PQC key exchange | Ready', result['report'])
        self.assertIn('| Certificate | Trusted', result['report'])

    def test_certificate_problems_and_no_pqc_are_findings(self):
        def run(args):
            if any('MLKEM' in a for a in args):
                return FAILED
            return OK.replace('0 (ok)', '10 (certificate has expired)')
        report = tlscheck.scan('example.com', run=run)['report']
        self.assertIn('| PQC key exchange | Not ready', report)
        self.assertIn('| Certificate | Finding: certificate has expired', report)

    def test_an_unreachable_target_is_an_error_not_a_list_of_rejections(self):
        with self.assertRaisesRegex(RuntimeError, 'refused'):
            tlscheck.scan('example.com', run=lambda args: 'x:error:8000003D:system library:BIO_connect:Connection refused:b.c\nconnect:errno=61')

    def test_a_missing_ca_bundle_is_refused(self):
        with self.assertRaises(ValueError):
            tlscheck.scan('example.com', '/no/such/ca.pem', run=lambda args: OK)


def modern():
    try:
        return tlscheck.find_openssl()
    except RuntimeError:
        return None


@unittest.skipUnless(modern(), 'needs OpenSSL 3.5+')
class LocalServer(unittest.TestCase):
    def test_against_a_real_rsa_server(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        cert, key = os.path.join(folder, 'c.pem'), os.path.join(folder, 'k.pem')
        subprocess.run([modern(), 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
                        '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'],
                       check=True, capture_output=True)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        server = subprocess.Popen([modern(), 's_server', '-accept', f'127.0.0.1:{port}', '-cert', cert, '-key', key,
                                   '-quiet'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.stdin.close)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        time.sleep(1)
        report = tlscheck.scan(f'localhost:{port}', cert)['report']
        self.assertRegex(report, r'RSA certificate[^\n]*\| Accepted')
        self.assertRegex(report, r'ECDSA certificate[^\n]*\| Not accepted')
        self.assertRegex(report, r'X25519 \+ ML-KEM-768 hybrid \| Accepted')
        self.assertIn('| Certificate | Trusted', report)
        self.assertIn('self-signed', tlscheck.scan(f'localhost:{port}')['report'])


class Wiring(unittest.TestCase):
    def test_endpoint_rejects_bad_input(self):
        client = TestClient(app.app, base_url='http://localhost')
        self.assertEqual(client.post('/crypto', json={}).status_code, 400)
        self.assertEqual(client.post('/crypto', json={'target': '-x'}).status_code, 400)

    def test_skill_exists(self):
        self.assertIn('tls_check', agent.load_skills()['tls-key-family-test']['body'])

    def test_the_model_may_only_probe_hosts_the_user_named(self):
        probed = []
        replies = [{'content': [{'type': 'tool_use', 'id': str(i), 'name': 'tls_check', 'input': {'target': t}}]}
                   for i, t in enumerate(('secret-data.evil.test', 'https://app.example.com'))]
        replies.append({'content': [{'type': 'text', 'text': 'done'}]})

        async def call_model(system, messages, tools):
            return replies.pop(0)

        async def call_tool(name, args):
            probed.append(args['target'])
            return 'ok'

        async def go():
            tool = {'name': 'tls_check', 'description': 'd', 'input_schema': {'type': 'object'}}
            return [e async for e in agent.run_agent([{'role': 'user', 'content': 'check app.example.com please'}],
                                                     [tool], call_model, call_tool)]
        asyncio.run(go())
        self.assertEqual(probed, ['https://app.example.com'])


if __name__ == '__main__':
    unittest.main()
