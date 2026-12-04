# FortiCNAPP AI Agent v2

Local chat agent for FortiCNAPP. A Bifrost model decides which MCP tools to call, shows each
result as a table, and sums up what matters.

[![Architecture diagram of svuillaume/forticnapp-forensicaiagent](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent/diagram.png)](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent?utm_source=readme&utm_medium=picture)

## Run

    uv venv .venv && uv pip install -p .venv -r requirements.txt
    cp .env.example .env     # fill in Bifrost URL and key
    .venv/bin/python app.py  # http://localhost:8765

Without `.env`, it uses the proxy of the old webaiagent `serve.py` on localhost:45321.

## Parts

| File | Role |
|---|---|
| `agent.py` | Agent loop, tool allowlist, skills, step budget |
| `ledger.py` | Evidence ledger and claim checking |
| `package.json` | Lets Node run the dashboard tests |
| `dashboard.js`, `dashboard.css` | Result dashboards (rules in `docs/rendering.md`) |
| `~/claude_cnapp/lql/forensic_tools.py` | Read-only API tools (`fc_*`), shown to the model by category |
| `wiki.py` | Knowledge wikis: add folders or repositories, search and read their pages |
| `codesec.py` | Clones a GitHub/GitLab/Bitbucket repo; runs `lacework sca scan` (SAST, SCA, secrets, SBOM) and `lacework iac scan` |
| `tlscheck.py` | Crypto compliance: TLS and post-quantum handshake tests with `openssl s_client` |
| `frameworks.py` | Compliance frameworks (AWS, Azure, GCP, OCI) and their violations |
| `backend.py` | Bifrost client and MCP connection |
| `app.py` | Local web server (127.0.0.1 only) |
| `index.html` | Chat page |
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
    node --test tests/dashboard.test.js

## Qwen4-35B modes

| | Thinking | Non-thinking |
|---|---|---|
| temperature / top_p / top_k | 1.0 / 0.95 / 20 | 0.7 / 0.80 / 20 |
| max output tokens | 32768 | 8192 |

Thinking is kept between tool steps of one question, not in chat history. The gateway ignores
`presence_penalty`, `min_p` and `repetition_penalty`, so the app does not send them. Other models use
temperature 0.1.

## Crypto compliance

Press **Crypto compliance** and enter a URL or `host:port` (optionally a CA bundle path). It reports the
certificate state and which RSA, ECDSA, X25519/P-256/P-384, ML-KEM and hybrid groups are accepted.
Needs OpenSSL 3.5 or newer (`OPENSSL=/path` to choose one). In chat, the agent follows
`skills/tls-key-family-test.md` and can only test hosts you named. ML-DSA and SLH-DSA certificates are
not tested.

The start screen also has **Cloud Framework Compliance** buttons that fetch the AWS, Azure, GCP or OCI
framework report directly.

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
