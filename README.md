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
| `codesec.py` | Clones a GitHub/GitLab/Bitbucket repo; runs `lacework sca scan` (SAST, SCA, secrets, SBOM) and `lacework iac scan` |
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

## CodeSec

Press **CodeSec**, paste an https repository link, and scan. Private repositories prompt for a read-only
access token, which is passed to git for that clone only and never saved.

Needs the `lacework` CLI with the `sca` and `iac` components. Without Docker, IaC also needs checkov:

    uv venv --python 3.12 .venv-checkov && uv pip install --python .venv-checkov/bin/python checkov

For a self-hosted GitLab, set `CODESEC_HOSTS=gitlab.example.com`.
