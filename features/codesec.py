"""CodeSec: clone a Git repository, run SAST, SCA, secrets and IaC scans, and produce an SBOM."""
import json
import os
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

from security import creds

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the app folder
CHECKOV_BIN = os.path.join(HERE, '.venv-checkov', 'bin')
# Provider -> user name that goes with an access token.
HOSTS = {'github.com': 'x-access-token', 'gitlab.com': 'oauth2', 'bitbucket.org': 'x-token-auth'}
TREE = {'github.com': '/tree/', 'gitlab.com': '/-/tree/', 'bitbucket.org': '/src/'}
AUTH_FAILED = re.compile(r'could not read (Username|Password)|Authentication failed|Invalid username|'
                         r'HTTP Basic: Access denied|returned error: 40[13]|Repository not found', re.I)
SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
MAX_ROWS = 500
CLONE_TIMEOUT, SCAN_TIMEOUT = 300, 900


class AuthRequired(Exception):
    """The repository is private (or does not exist) and needs a user name and token."""


def hosts():
    """Public providers, plus self-hosted ones listed in CODESEC_HOSTS."""
    extra = [h.strip().lower() for h in os.environ.get('CODESEC_HOSTS', '').split(',') if h.strip()]
    return {**{h: 'oauth2' for h in extra}, **HOSTS}


def check_branch(branch):
    if branch and (branch.startswith('-') or '..' in branch or not re.fullmatch(r'[\w./-]+', branch)):
        raise ValueError('That branch name is not allowed.')
    return branch


def parse_repo_url(url):
    """Return (clone_url, branch) for an https repository or browser link on a known host."""
    parts = urlsplit(url.strip())
    host = (parts.netloc or '').lower()
    if parts.scheme != 'https' or host not in hosts() or parts.query:
        raise ValueError('Give an https link to a repository on ' + ', '.join(hosts()) + ' (no user, port or query).')
    path, branch = parts.path.rstrip('/'), ''
    marker = TREE.get(host, '/-/tree/')
    if marker in path:
        path, branch = path.split(marker, 1)
    path = path.removesuffix('.git')
    segments = path.strip('/').split('/')
    if len(segments) < 2 or any(s in ('.', '..') or not re.fullmatch(r'[\w.-]+', s) for s in segments):
        raise ValueError('The link needs an owner and a repository name.')
    return f'https://{host}/{"/".join(segments)}.git', check_branch(branch)


def clean_env():
    """The environment for git and the scanners, without this app's own gateway key."""
    drop = {'BIFROST_VIRTUAL_KEY', 'GIT_ASKPASS', 'SSH_ASKPASS', *creds.VARS}
    return {k: v for k, v in os.environ.items() if k not in drop}


def askpass(folder):
    """A helper git calls for credentials; it only echoes two environment variables."""
    path = os.path.join(folder, 'askpass.sh')
    with open(path, 'w') as f:
        f.write('#!/bin/sh\ncase "$1" in\n  Username*) printf \'%s\\n\' "$CODESEC_USER" ;;\n'
                '  *) printf \'%s\\n\' "$CODESEC_TOKEN" ;;\nesac\n')
    os.chmod(path, 0o700)
    return path


def clone(url, branch, dest, username, token):
    # No credential helper: nothing is read from or saved to the keychain. No symlinks or hooks:
    # a hostile repository must not point the scanners at files on this machine.
    cmd = ['git', '-c', 'credential.helper=', '-c', 'core.symlinks=false', '-c', 'core.hooksPath=/dev/null',
           'clone', '--depth', '1', '--single-branch', *(['--branch', branch] if branch else []), '--', url, dest]
    env = {**clean_env(), 'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'https', 'GIT_LFS_SKIP_SMUDGE': '1'}
    with tempfile.TemporaryDirectory() as helper:
        if token:
            env.update(GIT_ASKPASS=askpass(helper), CODESEC_TOKEN=token,
                       CODESEC_USER=username or hosts().get(urlsplit(url).netloc, 'oauth2'))
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=CLONE_TIMEOUT, env=env)
    if done.returncode:
        message = done.stderr.replace(token, '[token]') if token else done.stderr
        if AUTH_FAILED.search(message):
            raise AuthRequired('The user name or token was refused.' if token else
                               'This repository is private or not found. Enter your Git credentials.')
        raise RuntimeError('git clone failed: ' + message.strip()[-400:])


def strip_scanner_config(folder):
    """Delete scanner settings shipped in the repository: they can hide findings or load code."""
    removed = []
    for root, dirs, files in os.walk(folder):
        for name in [d for d in dirs if d == '.lacework']:
            shutil.rmtree(os.path.join(root, name))
            dirs.remove(name)
            removed.append(os.path.relpath(os.path.join(root, name), folder))
        for name in files:
            if name in ('.checkov.yaml', '.checkov.yml'):
                os.remove(os.path.join(root, name))
                removed.append(os.path.relpath(os.path.join(root, name), folder))
    return removed


def _load(path):
    with open(path) as f:
        return json.load(f)


def run_sca(repo, out):
    """Return (results, cyclonedx_text, spdx_text)."""
    cmd = ['lacework', 'sca', 'scan', repo, '--deployment=offprem', '--noninteractive', '--save-results=false',
           '--secret=true', '-f', 'lw-json,cdx-json,spdx-json', '-o', out]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env={**clean_env(), **creds.scanner_env()}, cwd=out)
    try:
        results = _load(os.path.join(out, 'output-lw.json'))
        with open(os.path.join(out, 'output-cdx.json')) as c, open(os.path.join(out, 'output-spdx.json')) as s:
            return results, c.read(), s.read()
    except (OSError, ValueError) as e:
        raise RuntimeError('SCA scan produced no results: ' + (done.stderr or done.stdout).strip()[-600:]) from e


def run_iac(repo, out):
    """Return (results or None, note)."""
    env = {**clean_env(), **creds.scanner_env()}
    env['PATH'] = CHECKOV_BIN + os.pathsep + env.get('PATH', '')
    if not shutil.which('checkov', path=env['PATH']):
        return None, 'IaC not checked: checkov is not installed (see README).'
    target = os.path.join(out, 'iac.json')
    cmd = ['lacework', 'iac', 'scan', '-d', repo, '--format', 'json', '--upload=false', '--disable-docker',
           '--save-result', target, '--noninteractive']
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env=env)
        return _load(target), ''
    except subprocess.TimeoutExpired:
        return None, 'IaC not checked: the scan timed out.'
    except (OSError, ValueError):
        return None, 'IaC not checked: the scan produced no results. ' + done.stderr.strip()[-300:]


def _cell(v):
    return ' '.join(str('' if v is None else v).split()).replace('|', '\\|')[:300]


def _severity(v):
    return str(v or 'Unknown').capitalize()


def _rank(row):
    return SEVERITIES.index(row[0]) if row[0] in SEVERITIES else len(SEVERITIES)


def _table(title, columns, rows):
    if not rows:
        return []
    shown = sorted(rows, key=_rank)[:MAX_ROWS]
    head = f'{title} ({len(shown)} of {len(rows)} shown)' if len(rows) > len(shown) else f'{title} ({len(rows)})'
    return ['', head, '', '| ' + ' | '.join(columns) + ' |', '|' + '---|' * len(columns),
            *('| ' + ' | '.join(_cell(c) for c in r) + ' |' for r in shown)]


def findings(sca, iac):
    """Rows per scan type; the first column is always severity."""
    artifacts = {a.get('Id'): a for a in sca.get('Artifacts') or []}
    vulns, code, secrets = [], [], []
    for v in sca.get('Vulnerabilities') or []:
        info = v.get('Info') or {}
        art = artifacts.get((v.get('AffectedArtifactIds') or [None])[0]) or {}
        version = art.get('Version')
        fix = info.get('FixVersion')
        vulns.append([_severity(info.get('Severity')), info.get('ExternalId'), art.get('Name') or art.get('Path'),
                      version.get('Version') if isinstance(version, dict) else version,
                      fix.get('Version') if isinstance(fix, dict) else fix])
    for w in sca.get('Weaknesses') or []:
        info = w.get('Info') or {}
        for inst in w.get('Instances') or []:
            where = ((inst.get('LocationDetails') or [{}])[0]).get('LineLocation') or {}
            # Only the rule and location: never the matched text, which may be the secret itself.
            row = [_severity(inst.get('Severity')), info.get('ExternalId'), info.get('Name'),
                   where.get('RelativePath'), where.get('Start')]
            (secrets if info.get('Category') == 'Secret' else code).append(row)
    misconfigs = None if iac is None else [
        [_severity(f.get('severity')), f.get('policyId') or f.get('ruleId'), f.get('title'),
         f.get('filePath') or f.get('fileName'), f.get('line')]
        for f in iac.get('findings') or [] if not f.get('pass') and not f.get('isSuppressed')]
    return vulns, code, secrets, misconfigs


def report(name, sca, iac, packages, notes):
    vulns, code, secrets, misconfigs = findings(sca, iac)
    summary = []
    for label, rows in (('SCA (dependencies)', vulns), ('SAST (code)', code), ('Secrets', secrets), ('IaC', misconfigs)):
        counts = ['not checked'] + [''] * len(SEVERITIES) if rows is None else \
            [len(rows)] + [sum(r[0] == s for r in rows) for s in SEVERITIES]
        summary.append(f'| {label} | ' + ' | '.join(map(str, counts)) + ' |')
    place = ['File', 'Line']
    return '\n'.join([
        f'CodeSec report: {name}', f'Packages in SBOM: {packages}', '',
        '| Scan | Findings | ' + ' | '.join(SEVERITIES) + ' |', '|' + '---|' * (len(SEVERITIES) + 2), *summary,
        *_table('Dependency vulnerabilities', ['Severity', 'ID', 'Package', 'Version', 'Fixed in'], vulns),
        *_table('Code weaknesses', ['Severity', 'ID', 'Weakness', *place], code),
        *_table('Secrets', ['Severity', 'ID', 'Type', *place], secrets),
        *_table('IaC misconfigurations', ['Severity', 'Policy', 'Title', *place], misconfigs or []),
        '', *notes, 'A scan with no findings is not proof the code is safe.'])


def scan(url, branch='', username='', token=''):
    """Clone, scan and delete. Returns {name, report, sbom}."""
    clone_url, linked_branch = parse_repo_url(url)
    branch = check_branch(branch) or linked_branch
    name = urlsplit(clone_url).path.strip('/').removesuffix('.git')
    if not shutil.which('lacework'):
        raise RuntimeError('The lacework CLI is not installed.')
    with tempfile.TemporaryDirectory(prefix='codesec-') as work:
        repo, out = os.path.join(work, 'repo'), os.path.join(work, 'out')
        os.mkdir(out)
        clone(clone_url, branch, repo, username, token)
        removed = strip_scanner_config(repo)
        try:
            sca, cdx, spdx = run_sca(repo, out)
        except subprocess.TimeoutExpired as e:
            raise RuntimeError('The SCA scan timed out.') from e
        iac, note = run_iac(repo, out)
        notes = [n for n in (note, removed and 'Ignored scanner settings shipped in the repository: ' + ', '.join(removed)) if n]
        packages = len(json.loads(cdx).get('components') or [])
        text = report(name + (f' @ {branch}' if branch else ''), sca, iac, packages, notes).replace(repo + os.sep, '')
        return {'name': name.replace('/', '_'), 'report': text,
                'sbom': {'cyclonedx': cdx.replace(repo, name), 'spdx': spdx.replace(repo, name)}}
