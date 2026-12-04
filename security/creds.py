"""FortiCNAPP API credentials uploaded from the Admin panel. They are held in this process's memory
only: nothing is written to disk, and a restart forgets them. No local configuration is used instead."""
import json
import os
import re
import sys

from mcp.client.stdio import get_default_environment

from models.providers import ApiError, send

# Every name the LQL server and the lacework CLI read.
SECRET_VARS = ('LW_KEY_ID', 'LW_SECRET', 'LW_API_KEY', 'LW_API_SECRET', 'LW_API_KEY_ID', 'LW_API_KEY_SECRET')
VARS = ('LW_ACCOUNT', 'LW_SUB_ACCOUNT', 'LW_SUBACCOUNT', *SECRET_VARS)
_active = None


def _blank():
    """Present but empty: the LQL server's own .env only fills in variables that are absent."""
    os.environ.update(dict.fromkeys(VARS, ''))


_blank()


def parse(text, account=''):
    """Credentials from the API key .json downloaded from the FortiCNAPP console."""
    try:
        data = json.loads(text)
        key_id, secret = data['keyId'], data['secret']
        account = (data.get('account') or account or '').strip().lower().removeprefix('https://').rstrip('/')
        sub = data.get('subAccount') or ''
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError('That is not a FortiCNAPP API key file (.json with keyId and secret).') from None
    if not all(isinstance(v, str) and v.isascii() and v.isprintable() for v in (key_id, secret, sub)) or not (key_id and secret):
        raise ValueError('The file has an unusable keyId or secret.')
    # The secret is sent to this host, so nothing but a FortiCNAPP (Lacework) address is accepted.
    if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)*\.lacework\.net|[a-z0-9-]+', account):
        raise ValueError('Give the account, for example mycompany.lacework.net.')
    if not account.endswith('.lacework.net'):
        account += '.lacework.net'
    return {'account': account, 'key_id': key_id, 'secret': secret, 'sub_account': sub}


NEEDED = 'No FortiCNAPP API key. Upload it with Admin.'


def _forget_token():
    client = sys.modules.get('mcp_server')  # the in-process client used for compliance reports
    if client:
        client._lw_token, client._lw_token_expiry = None, 0


def _values(c):
    return {'LW_ACCOUNT': c['account'], 'LW_SUB_ACCOUNT': c['sub_account'], 'LW_SUBACCOUNT': c['sub_account'],
            'LW_KEY_ID': c['key_id'], 'LW_API_KEY_ID': c['key_id'], 'LW_API_KEY': c['key_id'],
            'LW_SECRET': c['secret'], 'LW_API_KEY_SECRET': c['secret'], 'LW_API_SECRET': c['secret']}


def upload(text, account=''):
    """Check the key against FortiCNAPP, then use it."""
    global _active
    c = parse(text, account)
    try:
        send(f'https://{c["account"]}/api/v2/access/tokens', {'X-LW-UAKS': c['secret']},
             {'keyId': c['key_id'], 'expiryTime': 3600})
    except ApiError as e:
        raise RuntimeError(f'FortiCNAPP refused this key ({e.status}) for {c["account"]}.') from None
    _active = c
    os.environ.update(_values(c))
    _forget_token()
    return status()


def clear():
    global _active
    _active = None
    _blank()
    _forget_token()


def uploaded():
    return _active is not None


def status():
    if _active is None:
        return {'uploaded': False}
    # No part of the key is ever reported.
    return {'uploaded': True, 'account': _active['account'], 'sub_account': _active['sub_account']}


def mcp_env():
    """Environment for the LQL server subprocess."""
    return {**get_default_environment(), **(dict.fromkeys(VARS, '') if _active is None else _values(_active))}


def scanner_env():
    """What the lacework scanners need to use the uploaded key."""
    if _active is None:
        return {}
    return {name: _values(_active)[name] for name in ('LW_ACCOUNT', 'LW_SUBACCOUNT', 'LW_API_KEY', 'LW_API_SECRET')}
