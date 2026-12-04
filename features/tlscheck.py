"""TLS key family test: which certificate and key-exchange families an endpoint accepts, using
`openssl s_client`. Read-only handshakes; nothing is sent after them."""
import ipaddress
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

TIMEOUT = 10
CANDIDATES = ('/opt/homebrew/opt/openssl@3/bin/openssl', '/usr/local/opt/openssl@3/bin/openssl')
RSA_SIGS = 'rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512'
EC_SIGS = 'ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512'


def _signature(cipher, sigalgs):
    # -cipher only applies up to TLS 1.2; TLS 1.3 selects the certificate by signature algorithm.
    return [['-tls1_3', '-sigalgs', sigalgs], ['-tls1_2', '-cipher', cipher]]


def _classical(group):
    return [['-tls1_3', '-groups', group], ['-tls1_2', '-cipher', 'ECDHE', '-groups', group]]


def _pqc(group):
    return [['-tls1_3', '-groups', group]]


# (family, test, handshakes of which any one succeeding means accepted)
PROBES = [
    ('Certificate signature', 'RSA certificate (aRSA)', _signature('aRSA', RSA_SIGS)),
    ('Certificate signature', 'ECDSA certificate (aECDSA)', _signature('aECDSA', EC_SIGS)),
    ('Classical ECDHE', 'X25519', _classical('X25519')),
    ('Classical ECDHE', 'P-256', _classical('P-256')),
    ('Classical ECDHE', 'P-384', _classical('P-384')),
    ('Post-quantum', 'ML-KEM-512', _pqc('MLKEM512')),
    ('Post-quantum', 'ML-KEM-768', _pqc('MLKEM768')),
    ('Post-quantum', 'ML-KEM-1024', _pqc('MLKEM1024')),
    ('Hybrid post-quantum', 'X25519 + ML-KEM-768 hybrid', _pqc('X25519MLKEM768')),
    ('Hybrid post-quantum', 'P-256 + ML-KEM-768 hybrid', _pqc('SecP256r1MLKEM768')),
    ('Hybrid post-quantum', 'P-384 + ML-KEM-1024 hybrid', _pqc('SecP384r1MLKEM1024')),
    ('Preference', 'Offering X25519MLKEM768, then X25519', _pqc('X25519MLKEM768:X25519')),
]


def parse_target(text):
    """(host, port) from a URL or host[:port]."""
    text = (text or '').strip()
    try:
        url = urlsplit(text if '://' in text else '//' + text)
        host, port = url.hostname or '', 443 if url.port is None else url.port
    except ValueError:
        raise ValueError('Give a URL or host:port, for example app.example.com:8443.') from None
    ok = re.fullmatch(r'[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?\.?', host)
    if ':' in host:
        try:
            ok = ipaddress.ip_address(host)
        except ValueError:
            ok = None
    if not ok or not 0 < port < 65536 or re.search(r'\s', text):
        raise ValueError('Give a URL or host:port, for example app.example.com:8443.')
    return host, port


def find_openssl():
    """An OpenSSL new enough (3.5+) for ML-KEM. macOS ships LibreSSL, which is not."""
    for path in (os.environ.get('OPENSSL'), shutil.which('openssl'), *CANDIDATES):
        if path and os.path.exists(path):
            version = subprocess.run([path, 'version'], capture_output=True, text=True, timeout=TIMEOUT).stdout
            found = re.match(r'OpenSSL (\d+)\.(\d+)', version)
            if found and (int(found[1]), int(found[2])) >= (3, 5):
                return path
    raise RuntimeError('OpenSSL 3.5 or newer is needed. Install it, or set OPENSSL to its path.')


def _runner(openssl, host, port, ca_bundle):
    try:
        ipaddress.ip_address(host)
        names = ['-noservername', '-verify_ip', host]
    except ValueError:
        names = ['-servername', host, '-verify_hostname', host]
    base = [openssl, 's_client', '-connect', f'[{host}]:{port}' if ':' in host else f'{host}:{port}', *names]
    if ca_bundle:
        base += ['-CAfile', ca_bundle]

    def run(args):
        try:
            done = subprocess.run(base + args, input=b'\n', capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return f'error: no answer within {TIMEOUT} seconds'
        return (done.stdout + done.stderr).decode(errors='replace')
    return run


def _reason(out):
    line = next((l for l in out.splitlines() if re.search(r'alert|error|errno', l, re.I)
                 and not l.startswith(('verify', 'Verif'))), '')
    parts = line.split(':')
    if len(parts) > 5:  # OpenSSL error lines: id:error:code:library:function:reason:file:line
        line = parts[5]
    return line.strip().replace('|', '/')[:160]


def classify(out):
    """(status, detail) of one handshake."""
    if 'SSL_CONF_cmd' in out:
        return 'Not tested', 'this OpenSSL does not support the option'
    done = re.search(r'^New, (\S+), Cipher is (\S+)', out, re.M)
    if not done or done[2] == '(NONE)':
        return 'Not accepted', _reason(out)
    group = re.search(r'^(?:Negotiated TLS1\.3 group|(?:Peer|Server) Temp Key): (.+?)(?:, \d+ bits)?$', out, re.M)
    return 'Accepted', f'{done[1].rstrip(",")}, {done[2]}' + (f', group {group[1].strip().replace(",", "")}' if group else '')


def _probe(run, handshakes):
    results = [('Not tested', '')]
    for args in handshakes:
        results.append(classify(run(args)))
        if results[-1][0] == 'Accepted':
            return results[-1]
    return results[-1]


def scan(target, ca_bundle='', run=None):
    host, port = parse_target(target)
    ca_bundle = os.path.expanduser((ca_bundle or '').strip())
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise ValueError('The CA bundle file was not found.')
    openssl = '' if run else find_openssl()
    run = run or _runner(openssl, host, port, ca_bundle)
    first = run([])
    status, negotiated = classify(first)
    if status != 'Accepted':
        raise RuntimeError(f'No TLS handshake with {host}:{port}: {negotiated or "unknown error"}')
    with ThreadPoolExecutor(4) as pool:
        rows = [(family, test, *result) for (family, test, _), result in
                zip(PROBES, pool.map(lambda p: _probe(run, p[2]), PROBES))]
    verify = re.search(r'Verify return code: (\d+) \((.*)\)', first)
    certificate = ('Trusted (chain, hostname and dates verified)' if verify and verify[1] == '0'
                   else f'Finding: {verify[2] if verify else "verification result not reported"}')
    key = re.search(r'Server public key is (\d+) bit', first)

    def accepted(family):
        return [test for fam, test, state, _ in rows if fam == family and state == 'Accepted']
    hybrid, pure = accepted('Hybrid post-quantum'), accepted('Post-quantum')
    if hybrid or pure:
        pqc = 'Ready: accepts ' + ', '.join(hybrid + pure)
    elif any(state == 'Not tested' for fam, _, state, _ in rows if 'ost-quantum' in fam):
        pqc = 'Unknown: some groups could not be tested'
    else:
        pqc = 'Not ready: no ML-KEM or hybrid group accepted'
    summary = [('Certificate', certificate), ('Server public key', f'{key[1]} bit' if key else 'not reported'),
               ('Default handshake', negotiated), ('PQC key exchange', pqc)]
    version = subprocess.run([openssl, 'version'], capture_output=True, text=True).stdout.split(' (')[0] if openssl else ''
    lines = [f'TLS key family test: {host}:{port}', '', '| Check | Result |', '|---|---|',
             *(f'| {a} | {b} |' for a, b in summary), '', f'Handshake tests ({len(rows)})', '',
             '| Family | Test | Result | Detail |', '|---|---|---|---|',
             *(f'| {" | ".join(r)} |' for r in rows), '',
             f'Tested from this computer{" with " + version.strip() if version else ""}. Accepted means the handshake '
             'completed; it does not prove the endpoint is securely configured. Certificates here are the classical '
             'families only: ML-DSA and SLH-DSA certificates are not tested.']
    return {'target': f'{host}:{port}', 'name': re.sub(r'[^A-Za-z0-9.-]', '_', host), 'report': '\n'.join(lines)}
