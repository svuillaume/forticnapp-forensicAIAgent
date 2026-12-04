#!/usr/bin/env python3
"""
FortiCNAPP LQL MCP Server
Exposes LQL query generation and execution as MCP tools for Claude Desktop / Claude Code.

Prompts:
  generate_lql       — plain English → grounding prompt (SYSTEM_PROMPT + requirement)
                       for the calling agent to write the LQL YAML itself; no LLM
                       call happens inside this server

Tools:
  get_token          — verify FortiCNAPP API credentials
  save_lql           — save LQL YAML (from the generate_lql prompt) to lql_queries/
                       and render its HTML query-definition report
  run_lql            — execute LQL against the FortiCNAPP REST API; returns raw data
                       (interpreting it into a report is the calling agent's job)
  list_queries       — list saved YAML files
  top_noncompliances — top non-compliant CIS policies (AWS / AZURE / GCP)
  top_alerts         — top open alerts by severity + internet exposure
  top_risky_hosts    — most vulnerable hosts by host risk score
  inventory_search   — search Resource Inventory (config, compliance, DSPM data classification)
  dspm_findings      — DSPM data classification findings (PII, PCI, PHI, secrets) per resource
  vuln_packages      — software package CVEs from agentless scanner, filterable by
                       package name, CVE ID, severity, fixable status, host risk score,
                       and internet exposure (e.g. risk ≥ 8 + internet-exposed)

FortiCNAPP credentials (.env in same directory):
  LW_ACCOUNT   subdomain only, e.g. "partner-demo"
  LW_KEY_ID    API key ID
  LW_SECRET    API key secret
"""

import sys

from mcp.server.fastmcp import FastMCP

import forensic_tools
import lql_tools
import lw_api
import posture_tools
from lql_prompt import _RUN_LQL_DESC

mcp = FastMCP("FortiCNAPP LQL")

mcp.prompt()(lql_tools.generate_lql)
for tool in (*lql_tools.TOOLS, *posture_tools.TOOLS):
    mcp.tool(description=_RUN_LQL_DESC if tool is lql_tools.run_lql else None)(tool)
# Read-only investigation tools (alerts, threat, forensic, compliance, vulnerability, query).
forensic_tools.register(mcp, lw_api)


if __name__ == "__main__":
    mcp.run()
