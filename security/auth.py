"""Admin login. Only a salted scrypt hash of the password is stored, in a local file that git ignores.
Set or change it with:  python -m security.auth"""
import hashlib
import hmac
import json
import os
import secrets
import time

PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'admin_auth.json')
LIFETIME = 8 * 3600
TRIES, LOCKOUT = 5, 60  # wrong passwords before a pause, and its length in seconds
MIN_LENGTH = 12
_sessions, _failures = {}, []


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def set_password(user, password):
    if not user or len(password) < MIN_LENGTH:
        raise ValueError(f'Give a user name and a password of at least {MIN_LENGTH} characters.')
    salt = secrets.token_bytes(16)
    handle = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, 'w') as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump({'user': user, 'salt': salt.hex(), 'hash': _hash(password, salt)}, f)


def _stored():
    try:
        with open(PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def configured():
    return _stored() is not None


def user_name():
    stored = _stored()
    return stored['user'] if stored else ''


def check(user, password):
    stored = _stored()
    if not stored:
        return False
    # Both are always compared, so timing does not reveal which one was wrong.
    same_user = hmac.compare_digest(user.encode(), stored['user'].encode())
    same_password = hmac.compare_digest(_hash(password, bytes.fromhex(stored['salt'])), stored['hash'])
    return same_user and same_password


def locked(now=None):
    now = time.time() if now is None else now
    _failures[:] = [t for t in _failures if now - t < LOCKOUT]
    return len(_failures) >= TRIES


def failed():
    _failures.append(time.time())


def open_session(now=None):
    token = secrets.token_urlsafe(32)
    _sessions[token] = (time.time() if now is None else now) + LIFETIME
    _failures.clear()
    return token


def valid(token, now=None):
    return _sessions.get(token or '', 0) > (time.time() if now is None else now)


def close_session(token):
    _sessions.pop(token or '', None)


def reset():
    _sessions.clear()
    _failures.clear()


if __name__ == '__main__':
    import getpass
    name = input('Admin user [admin]: ').strip() or 'admin'
    first = getpass.getpass('New password: ')
    if first != getpass.getpass('Repeat it: '):
        raise SystemExit('The passwords differ.')
    try:
        set_password(name, first)
    except ValueError as e:
        raise SystemExit(str(e))
    print('Saved.')
