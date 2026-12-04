#!/bin/sh
# Set up (first run) and start the FortiCNAPP AI Agent on http://localhost:${PORT:-8765}
set -e
cd "$(dirname "$0")"

new_enough() { "$1" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; }

if [ ! -x .venv/bin/python ] || ! new_enough .venv/bin/python; then
    if command -v uv >/dev/null 2>&1; then
        uv venv --python '>=3.10' .venv
    else
        new_enough python3 || { echo "Python 3.10 or newer is required." >&2; exit 1; }
        python3 -m venv .venv
    fi
fi
if command -v uv >/dev/null 2>&1; then
    uv pip install -q -p .venv -r requirements.txt
else
    .venv/bin/python -m pip install -q -r requirements.txt
fi

# Optional tools: the app starts without them, the named feature does not work.
command -v lacework >/dev/null 2>&1 || echo "Note: lacework CLI not found - CodeSec will not work."
command -v git >/dev/null 2>&1 || echo "Note: git not found - CodeSec and wiki repositories will not work."
.venv/bin/python -c 'import sys; from features import tlscheck; sys.exit(not tlscheck.find_openssl())' 2>/dev/null ||
    echo "Note: OpenSSL 3.5 or newer not found - Crypto compliance will not work."

if [ ! -f admin_auth.json ]; then
    if [ -t 0 ]; then
        echo "First run: set the admin password (12 characters or more)."
        until .venv/bin/python -m security.auth; do :; done
    else
        echo "Note: no admin password yet - run .venv/bin/python -m security.auth"
    fi
fi

echo "FortiCNAPP AI Agent: http://localhost:${PORT:-8765}  (Ctrl+C to stop)"
exec .venv/bin/python app.py
