# FortiCNAPP AI Agent v2

Local chat agent for FortiCNAPP. A Bifrost model decides which MCP tools to call, shows each
result as a table, and sums up what matters.

[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent?utm_source=readme&utm_medium=badge)

[![Architecture diagram of svuillaume/forticnapp-forensicaiagent](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent/diagram.png)](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent?utm_source=readme&utm_medium=picture)

## Run

    git clone https://github.com/svuillaume/forticnapp-forensicAIAgent.git
    cd forticnapp-forensicAIAgent
    ./start.sh            # http://localhost:8765

`start.sh` (macOS and Linux) creates `.venv`, installs the requirements, reports missing tools, asks
for an admin password on first run, then starts the app. `PORT=9000 ./start.sh` changes the port.

| Needed | For |
|---|---|
| Python 3.10 or newer (`uv` is used if present) | The app |
| A Bifrost URL and virtual key, or an OpenAI or Claude API key | The model |
| A FortiCNAPP API key `.json` | Tenant data |
| `lacework` CLI with `sca` and `iac` components, `git` | CodeSec |
| OpenSSL 3.5 or newer | Crypto compliance |
| Node | JavaScript tests only |

No `.env` file is read. In the page, enter the Bifrost URL and virtual key in **Admin** (or choose
OpenAI or Claude API there), and upload the FortiCNAPP API key with **Admin**. Keys are not saved, so enter
them again after a restart or reload; only the Bifrost URL is remembered by the browser.

## Parts

| File | Role |
|---|---|
| `mcp_tools/mcp_server.py` | MCP server: registers the tools below |
| `mcp_tools/lql_tools.py`, `lql_prompt.py`, `lql_report.py` | LQL writing and running; saved queries go to `mcp_tools/lql_queries/` (gitignored) |
| `mcp_tools/posture_tools.py` | Alerts, risky hosts, inventory, compliance and vulnerability tools |
| `mcp_tools/lw_api.py` | FortiCNAPP API client |
| `core/agent.py` | Agent loop, tool allowlist, skills, step budget |
| `core/ledger.py` | Evidence ledger and claim checking |
| `package.json` | Lets Node run the dashboard tests |
| `web/dashboard.js`, `web/dashboard.css` | Result dashboards (rules in `docs/rendering.md`) |
| `mcp_tools/forensic_tools.py` | Read-only API tools (`fc_*`), shown to the model by category |
| `features/wiki.py` | Knowledge wikis: add folders or repositories, search and read their pages |
| `features/codesec.py` | Clones a GitHub/GitLab/Bitbucket repo; runs `lacework sca scan` (SAST, SCA, secrets, SBOM) and `lacework iac scan` |
| `security/creds.py` | FortiCNAPP API key uploaded from the Admin panel, kept in memory |
| `models/providers.py` | Direct OpenAI and Claude API access with a key typed in the page |
| `features/tlscheck.py` | Crypto compliance: TLS and post-quantum handshake tests with `openssl s_client` |
| `features/frameworks.py` | Compliance frameworks (AWS, Azure, GCP, OCI) and their violations |
| `models/bifrost.py` | Bifrost client and the model call |
| `core/mcp_client.py` | MCP connection and tool routing |
| `security/auth.py` | Admin login |
| `app.py` | Local web server (127.0.0.1 only) |
| `web/index.html` | Chat page |
| `model_test.py` | Compare gateway models on five questions |

`save_lql` runs only from the Save button. `get_token` is never given to the model.
Tool results (tenant data) are sent to the Bifrost gateway.

## Skills and evidence ledger

Add a `skills/*.md` file (front matter: `name`, `description`, `max_steps`, `ledger`) to teach the
agent a method. `ledger.py` records tenant-data tool results as E1, E2… and checks the report:
`Confirmed` needs an exact quote from a successful call, `Likely` needs existing IDs. Anything else is
marked Unverified. This proves quotes exist, not that conclusions are correct.

## Test

    .venv/bin/python -m unittest
    (cd mcp_tools && ../.venv/bin/python -m unittest)
    node --test tests/*.test.js

## Qwen4-35B modes

| | Thinking | Non-thinking |
|---|---|---|
| temperature / top_p / top_k | 1.0 / 0.95 / 20 | 0.7 / 0.80 / 20 |
| max output tokens | 32768 | 8192 |

Thinking is kept between tool steps of one question, not in chat history. The gateway ignores
`presence_penalty`, `min_p` and `repetition_penalty`, so the app does not send them. Other models use
temperature 0.1.

## Admin login

**Admin** asks for a user name and password. Set them once, in the app folder:

    .venv/bin/python -m security.auth

A logged-in admin changes the password under **Admin → Change password** (the current one is
required; other sessions end). A forgotten password is reset with the same command as above.

Only a salted hash is saved, in `admin_auth.json` (gitignored). A login lasts 8 hours and ends on
**Log out** or when the app restarts; five wrong passwords pause logins for a minute. The server
requires it to upload or remove the FortiCNAPP key, and the model settings are shown only after
login. Chat and the other tools are not behind the login, and the app is still meant for
127.0.0.1 only.

## Admin: FortiCNAPP API key

Press **Admin**, then **Upload key file** and choose the API key `.json` downloaded from the FortiCNAPP console (Settings, API
keys). No part of the key or the file name is shown. The key is checked with FortiCNAPP, then held in the app's memory only: it is not written to
disk and is forgotten on restart or **Remove key**. While uploaded it is used for questions, compliance
reports and CodeSec scans instead of any local configuration. It does not delete existing local files such
as `~/.lacework.toml` or any `.env` file (CodeSec without an uploaded key still uses the `lacework` CLI's own
configuration), and the `.json` you downloaded stays where you saved it.
CodeSec dependency analysis can run code from the scanned repository with this key in its environment:
scan repositories you trust.

**Clear** next to the chat box empties the window and closes any open panel. The Admin panel closes by
itself once both the model key and the FortiCNAPP key are accepted.

The `«` button at the top of **Agent Guide** minimizes the menu; `»` brings it back.

## Chat history

Completed questions and reports are listed under **History** (the last 20), stored in this browser's
local storage with their tool results, so they contain tenant data. Keys are never stored. Delete one
with ×, or use **Clear history**. A chat made with another provider or FortiCNAPP account opens for
reading only. SBOM downloads are not kept in history.

## Providers

Open **Admin**, pick **Bifrost**, **OpenAI** or **Claude API** and type the API key in the hidden field
(Bifrost also needs its URL). The key is kept in page memory only, sent to this local server
with each request, and forgotten on reload. Switching provider starts a new chat. With OpenAI or Claude,
questions and tool results (tenant data) go to that provider. Claude requests on recent models opt into
the API's refusal fallback.

## Crypto compliance

Press **Crypto compliance** and enter a URL or `host:port` (optionally a CA bundle path). It reports the
certificate state and which RSA, ECDSA, X25519/P-256/P-384, ML-KEM and hybrid groups are accepted.
Needs OpenSSL 3.5 or newer (`OPENSSL=/path` to choose one). In chat, the agent follows
`skills/tls-key-family-test.md` and can only test hosts you named. ML-DSA and SLH-DSA certificates are
not tested.

Type **help** or "what can you do?" in the chat for one example per feature (answered by the page,
without using the model).

## Knowledge wikis

Press **Knowledge** and pick a folder with **Browse…** (home folder or external drives), or paste a
folder path or an https Git repository link. The agent gets `wiki_search`
and `wiki_read` over its markdown and HTML pages (not PDF; when there is an `index.html`, only the pages it links to) (an `llm-wiki` project's `wiki/` folder is used if present).
Wiki questions follow `skills/wiki-query.md`: index first, cited answers, "not in the wiki" for gaps.
Wiki text is guidance, never evidence. Clones and the source list live in `knowledge/` (gitignored);
tokens are not stored. Add a repository again to refresh it.

## CodeSec

Press **CodeSec**, paste an https repository link, and scan. Private repositories prompt for a read-only
access token, which is passed to git for that clone only and never saved.

Needs the `lacework` CLI with the `sca` and `iac` components. Without Docker, IaC also needs checkov:

    uv venv --python 3.12 .venv-checkov && uv pip install --python .venv-checkov/bin/python checkov

For a self-hosted GitLab, set `CODESEC_HOSTS=gitlab.example.com`.

## License

MIT, see [LICENSE](LICENSE). The license covers this code only. FortiCNAPP, FortiCNAPP CLI and Fortinet are products and
trademarks of Fortinet, Inc.; this project is not an official Fortinet product.

The Fortinet logo (`fortinet-white.svg`) is a trademark of Fortinet, Inc. and is not covered by the MIT license.
