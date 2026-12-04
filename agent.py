"""The Ask agent loop: the model picks read-only tools, we run them, and its claims are checked."""
import glob
import os

from ledger import Ledger

# Tools the model may use. save_lql (writes files) only runs from the UI's Save button;
# get_token (returns a credential) is never exposed.
ALLOWED_TOOLS = {
    'list_queries', 'read_report', 'run_lql', 'lql_guide', 'top_noncompliances',
    'top_alerts', 'top_risky_hosts', 'inventory_search', 'dspm_findings', 'vuln_packages',
    'list_frameworks', 'framework_findings',
}
# Only tenant data counts as evidence; guidance and saved files do not.
EVIDENCE_TOOLS = ALLOWED_TOOLS - {'lql_guide', 'list_queries', 'read_report', 'list_frameworks'}
# Guidance rather than tenant data, so never evidence.
GUIDANCE_API_TOOLS = {'fc_datasources', 'fc_datasource_details', 'fc_saved_queries', 'fc_query_details',
                      'fc_validate_lql'}
MODEL_OUTPUT_LIMIT = 12000
NO_CLAIMS = '\n\n⚠ No claim in this report was verified against the evidence ledger.'

SYSTEM_PROMPT = """You are a FortiCNAPP cloud security analyst. Answer using the tools only.

If a skill matches the question, call load_skill first and follow it.

Decide yourself which tool or combination of tools best answers the question, and chain them
when one result points to the next. Guidance:
- top_alerts, top_risky_hosts, top_noncompliances, inventory_search, dspm_findings and vuln_packages
  answer common questions directly.
- Many more read-only API tools (fc_*) are hidden. Call enable_tools with the categories you need.
- For compliance frameworks (AWS, Azure, GCP, OCI) use framework_findings; list_frameworks gives names.
- list_queries and read_report reach tested saved queries you can run with run_lql.
- For new LQL, call lql_guide first, follow its rules, then run_lql. If it errors, fix and retry.
- Whenever your answer relies on run_lql, include the query in a ```lql block: braces for source,
  filter and return distinct, one field per line, 4-space indents. No LQL block otherwise.

The user already sees every tool result as a table, so do not repeat rows. Unless a skill asks for
a report, finish with a short "So what": what matters, and the next step. Never invent data; if the
tools return nothing, say so."""


def load_skills(folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skills')):
    skills = {}
    for path in sorted(glob.glob(os.path.join(folder, '*.md'))):
        with open(path) as f:
            _, head, body = f.read().split('---\n', 2)
        meta = dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in head.splitlines() if l))
        skills[meta['name']] = {'description': meta['description'], 'body': body.strip(),
                                'max_steps': int(meta.get('max_steps', 6)), 'ledger': meta.get('ledger') == 'true',
                                'tools': [t.strip() for t in meta.get('tools', '').split(',') if t.strip()]}
    return skills


def _skill_tool(skills):
    listing = '\n'.join(f'- {n}: {s["description"]}' for n, s in skills.items())
    return {'name': 'load_skill', 'description': f'Load a method to follow. Skills:\n{listing}',
            'input_schema': {'type': 'object', 'properties': {'name': {'type': 'string', 'enum': list(skills)}},
                             'required': ['name']}}


def _category(tool):
    """API tools are described as "[category] purpose"."""
    return tool['description'][1:].split(']', 1)[0]


def _enable_tool(hidden):
    by_category = {}
    for t in hidden:
        by_category.setdefault(_category(t), []).append(t['name'].removeprefix('fc_'))
    listing = '\n'.join(f'- {c}: {", ".join(n)}' for c, n in by_category.items())
    return {'name': 'enable_tools', 'description': f'Make more read-only API tools available. Categories:\n{listing}',
            'input_schema': {'type': 'object', 'required': ['categories'], 'properties': {
                'categories': {'type': 'array', 'items': {'type': 'string', 'enum': list(by_category)}}}}}


async def run_agent(messages, tools, call_model, call_tool, max_steps=6, skills=None, evidence=None):
    """Yield events: tool_call, tool_result, then final (with history and ledger) or error."""
    messages, skills, ledger = list(messages), skills or {}, Ledger(evidence)
    api = [t for t in tools if t['name'].startswith('fc_') and t['description'].startswith('[')]
    tools = [t for t in tools if t['name'] in ALLOWED_TOOLS]
    if skills:
        tools.append(_skill_tool(skills))
    if api:
        tools.append(_enable_tool(api))
    offered = {t['name'] for t in tools}

    def enable(categories):
        added = [t for t in api if _category(t) in categories and t['name'] not in offered]
        tools.extend(added)
        offered.update(t['name'] for t in added)
        return added
    step, needs_labels, nudged, rechecked = 0, False, False, False

    while True:
        # Past the budget the model gets no tools, which forces a written answer.
        resp = await call_model(SYSTEM_PROMPT, messages, tools if step < max_steps else [])
        content = resp.get('content') or []
        uses = [b for b in content if b.get('type') == 'tool_use'] if step < max_steps else []
        text = ''.join(b.get('text', '') for b in content if b.get('type') == 'text').strip()

        if not uses:
            if not text:
                if nudged:
                    yield {'type': 'error', 'error': 'The model returned no answer.'}
                    return
                nudged = True
                nudge = 'You returned nothing. Continue with a tool, or give your answer now.'
                if messages[-1]['role'] == 'user' and isinstance(messages[-1]['content'], list):
                    messages[-1] = {'role': 'user', 'content': messages[-1]['content'] + [{'type': 'text', 'text': nudge}]}
                step += 1
                continue
            checked, problems = ledger.verify(text)
            unlabelled = needs_labels and not any(w in text for w in ('Confirmed', 'Likely'))
            if (problems or unlabelled) and not rechecked:
                rechecked, step = True, max_steps
                issues = problems or ['the report has no Confirmed or Likely claims with citations']
                messages += [{'role': 'assistant', 'content': text}, {'role': 'user', 'content':
                    'The evidence check failed. Rewrite the full report, fixing or relabelling these:\n- '
                    + '\n- '.join(issues[:20])}]
                continue
            if unlabelled:
                checked += NO_CLAIMS
            messages.append({'role': 'assistant', 'content': checked})
            yield {'type': 'final', 'text': checked, 'messages': messages,
                   'ledger': ledger.entries, 'unverified': len(problems)}
            return

        step += 1
        messages.append({'role': 'assistant', 'content': [b for b in content if b.get('type') in ('text', 'tool_use')]})
        results = []
        for use in uses:
            name, args = use['name'], use.get('input') or {}
            yield {'type': 'tool_call', 'tool': name, 'args': args}
            is_error = False
            if name not in offered:
                output, is_error = f'Error: tool "{name}" is not available.', True
            elif name == 'load_skill':
                skill = skills.get(args.get('name'))
                if skill:
                    output = skill['body']
                    max_steps = max(max_steps, skill['max_steps'])
                    needs_labels = needs_labels or skill['ledger']
                    enable(skill.get('tools') or [])
                else:
                    output, is_error = 'Error: unknown skill.', True
            elif name == 'enable_tools':
                wanted = args.get('categories') or []
                added = enable([wanted] if isinstance(wanted, str) else wanted)
                output = 'Enabled: ' + (', '.join(t['name'] for t in added) or 'nothing new')
            else:
                try:
                    output = await call_tool(name, args)
                except Exception as e:
                    output, is_error = f'Error: {e}', True
            is_error = is_error or output.startswith(('Error', 'Network error'))
            truncated = len(output) > MODEL_OUTPUT_LIMIT
            evidential = name in EVIDENCE_TOOLS or (name.startswith('fc_') and name not in GUIDANCE_API_TOOLS)
            entry = ledger.add(name, args, output, is_error, truncated) if evidential and name in offered else None
            yield {'type': 'tool_result', 'tool': name, 'args': args, 'output': output, 'is_error': is_error,
                   'evidence_id': entry and entry['id']}
            if truncated:
                output = output[:MODEL_OUTPUT_LIMIT] + '\n…(truncated; the user sees the full result)'
            if entry:
                output = f'[{entry["id"]}{" FAILED, not evidence" if is_error else ""}]\n{output}'
            results.append({'type': 'tool_result', 'tool_use_id': use['id'], 'content': output, 'is_error': is_error})
        messages.append({'role': 'user', 'content': results})
