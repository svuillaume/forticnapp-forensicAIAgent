# FortiCNAPP AI Agent

**Ask questions about your cloud security in plain English and get clear answers.**

The agent runs on your own computer. It looks up information in your FortiCNAPP account, shows it as
tables and charts, and explains what matters. You don't need to know any query language.

## What you can ask

| You want to... | Try this |
|---|---|
| Find something in your cloud | "Which S3 buckets are in Canada?" |
| See what needs attention | "Show the top alerts in the last 7 days" |
| Investigate an incident | "Investigate the latest critical alert" |
| Check a compliance standard (AWS, Azure, Google, Oracle) | Choose it under **Cloud compliance** |
| Check a software project for security problems | **CodeSec**, then paste the project's web link |
| Check a website's encryption, including readiness for quantum computers | **Crypto compliance**, then type its address |
| Get answers from your own documents | **Knowledge**, then add your folder of web or markdown pages |

Not sure where to start? Type **help** in the chat.

## What you need

1. A Mac or Linux computer with Python 3.10 or newer.
2. Access to an AI model: a Bifrost address and key, or an OpenAI or Claude API key.
3. A FortiCNAPP API key file. Download it from the FortiCNAPP website under **Settings → API keys**.

If you don't have one of these, ask your IT or security team.

## Install and start

Open the **Terminal** app and paste these three lines:

    git clone https://github.com/svuillaume/forticnapp-forensicAIAgent.git
    cd forticnapp-forensicAIAgent
    ./start.sh

The first time, you will be asked to create an administrator password (at least 12 characters).
Then open **http://localhost:8765** in your web browser.

Next time, only the last two lines are needed. To stop the agent, press **Ctrl+C** in the Terminal.

## Connect it

1. Click **Admin** and log in (user name `admin`, unless you chose another).
2. Choose your AI model provider and enter its key.
3. Upload your FortiCNAPP key file.
4. Type your question.

For your protection, keys are not saved: enter them again after restarting the agent or reloading the page.
Forgot your password? In the same folder, run `.venv/bin/python -m security.auth`

## Can I trust the answers?

- The agent only **reads** from FortiCNAPP. It cannot change your cloud.
- Answers are written by AI and **can be wrong**. Check anything important in FortiCNAPP before acting.
- In investigations, findings marked **Confirmed** are backed by a quote from your data. Anything the
  agent cannot back up is marked **Unverified**.

## Privacy and safety

- Your questions and the security data the agent looks up are **sent to the AI provider you choose**.
  Make sure your organisation allows this.
- Your chat history stays in your browser. **Clear history** deletes it.
- Use it only on your own computer. Don't make it available to others over a network.
- Only run **CodeSec** on software projects you trust.

## Optional extras

| For | Install |
|---|---|
| CodeSec | `git` and the FortiCNAPP `lacework` command-line tool (with its `sca` and `iac` parts) |
| CodeSec configuration checks without Docker | checkov: `uv venv --python 3.12 .venv-checkov && uv pip install --python .venv-checkov/bin/python checkov` |
| Crypto compliance | OpenSSL 3.5 or newer |

## For developers

[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent?utm_source=readme&utm_medium=badge)

[![Architecture diagram of svuillaume/forticnapp-forensicaiagent](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent/diagram.png)](https://gitdiagram.com/svuillaume/forticnapp-forensicaiagent?utm_source=readme&utm_medium=picture)

| Folder | Contents |
|---|---|
| `core/` | Agent loop, evidence checking, connection to the tools |
| `models/` | AI model providers |
| `mcp_tools/` | FortiCNAPP tools (MCP server) |
| `features/` | CodeSec, compliance, encryption test, documents |
| `security/` | Admin login and key handling |
| `web/` | Chat page |
| `skills/` | Instructions the agent loads when needed; add a `.md` file to teach it a new one |

Tests (the last one needs Node):

    .venv/bin/python -m unittest
    (cd mcp_tools && ../.venv/bin/python -m unittest)
    node --test tests/*.test.js

## License

MIT, see [LICENSE](LICENSE). The license covers this code only. FortiCNAPP, FortiCNAPP CLI and Fortinet are products and
trademarks of Fortinet, Inc.; this project is not an official Fortinet product.

The Fortinet logo (`web/fortinet-white.svg`) is a trademark of Fortinet, Inc. and is not covered by the MIT license.
