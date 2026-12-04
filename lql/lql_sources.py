"""Ground LQL writing in the datasources that really exist in the tenant."""
import difflib
import re

SKIP = set('a an and are as at be by can do for find from have in is it list me my no not of on or show that the '
           'their them to which who with without all any query lql run write data resources resource instances '
           'enabled'.split())
# What people say -> words used in datasource names.
SYNONYMS = {'database': ['rds', 'sql', 'sqladmin'], 'bucket': ['s3', 'storage'], 'mfa': ['mfa', 'credential'],
            'vm': ['ec2', 'virtualmachines', 'compute'], 'firewall': ['securitygroups', 'networksecuritygroups'],
            'function': ['lambda'], 'admin': ['iam', 'policies'], 'user': ['users']}
UNKNOWN = re.compile(r"Source named '([A-Za-z0-9_]+)' is not found")
ANCHORED = re.compile(r"RLIKE\s+'\^", re.I)


def _words(text):
    found = [w for w in re.findall(r'[a-z0-9]+', text.lower()) if w not in SKIP and len(w) > 1]
    found = [w[:-1] if w.endswith('s') and len(w) > 3 else w for w in found]
    return found + [s for w in found for s in SYNONYMS.get(w, [])]


def match(catalog, requirement, limit=8):
    words = set(_words(requirement))
    clouds = words & {'aws', 'azure', 'gcp', 'oci'}
    scored = []
    for d in catalog:
        name = d['name']
        parts = name.lower().split('_')
        if clouds and parts[:2] == ['lw', 'cfg'] and parts[2] not in clouds:
            continue
        tokens = {p[:-1] if p.endswith('s') and len(p) > 3 else p for p in parts} | set(parts)
        hits = words & (tokens - {'lw', 'cfg', 'he', 'ha', 'aws', 'azure', 'gcp', 'oci'})
        if not hits:
            continue
        described = sum(w in (d.get('description') or '').lower() for w in words)
        # Short names are the base inventory; prefer them, and AWS when no cloud is named.
        score = 10 * len(hits) + described - 4 * len(parts) + (2 if 'aws' in parts else 0)
        scored.append((-score, name, d))
    return [d for _, _, d in sorted(scored)[:limit]]


def grounding(catalog, requirement, sample_keys):
    """sample_keys(name) -> keys found inside RESOURCE_CONFIG."""
    lines = []
    for d in match(catalog, requirement):
        name = d['name']
        if name.startswith('LW_CFG_'):
            try:
                keys = sample_keys(name)
            except Exception:  # a sample is a bonus; the name alone still helps
                keys = []
            detail = 'RESOURCE_CONFIG keys: ' + (', '.join(keys[:40]) or 'unknown')
        else:
            detail = 'fields: ' + ', '.join(f['name'] for f in d.get('resultSchema') or [])
        lines.append(f'- {name}: {(d.get("description") or "")[:120]}\n  {detail}')
    if not lines:
        return ''
    return ('DATASOURCES THAT EXIST IN THIS TENANT AND MATCH THE REQUIREMENT\n'
            'Use only these names and keys, or names listed above. Never invent one.\n' + '\n'.join(lines))


def error_hint(catalog, error):
    found = UNKNOWN.search(error)
    if not found:
        return ''
    wanted = found.group(1)
    names = [d['name'] for d in catalog]
    close = [d['name'] for d in match(catalog, wanted.replace('_', ' '), 6)]
    close += difflib.get_close_matches(wanted, names, 4, 0.6)
    return 'Datasources that do exist: ' + ', '.join(dict.fromkeys(close)) if close else ''


def rlike_hint(query):
    if not ANCHORED.search(query):
        return ''
    return ("Note: RLIKE must match the whole value here, so a leading ^ pattern finds nothing and NOT RLIKE "
            "matches everything. Use LIKE 'prefix%' or RLIKE 'prefix.*'.")
