"""Evidence ledger: records tool results and checks a report's claims against them.

It proves that a cited entry exists and contains the quoted text. It cannot prove the
model interpreted that text correctly."""
import hashlib
import re
from datetime import datetime, timezone

# [E1], [E1: "quote"], or [E1: "Key": value] — the last is quoted as written.
CITE = re.compile(r'\[\s*(E\d+)\s*(?::\s*(?:["“]((?:(?!\[E\d).)*?)["”]\s*|([^\]]+?)\s*))?\]')
LABEL = re.compile(r'\b(Confirmed|Likely)\b')
MIN_QUOTE = 4  # shorter quotes match almost anything


def _norm(s):
    return ' '.join(s.replace('**', '').replace('`', '').replace('\\|', '|').split())


class Ledger:
    def __init__(self, entries=None):
        self.entries = list(entries or [])

    def add(self, tool, args, output, is_error, truncated=False):
        entry = {'id': f'E{len(self.entries) + 1}', 'tool': tool, 'args': args, 'output': output,
                 'is_error': is_error, 'truncated': truncated,
                 'time': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                 'sha256': hashlib.sha256(output.encode()).hexdigest()}
        self.entries.append(entry)
        return entry

    def _problem(self, line):
        """Why this line's claim is unsupported, or None."""
        by_id = {e['id']: e for e in self.entries}
        cites = [(eid, quoted or raw) for eid, quoted, raw in CITE.findall(line)]
        for eid, _ in cites:
            if eid not in by_id:
                return f'{eid} is not in the ledger'
        label = LABEL.search(line)
        if not label or line.lstrip().startswith('#'):
            return None
        if not cites:
            return 'no evidence cited'
        if label.group(1) == 'Likely' and 'Confirmed' not in line:
            return None
        # A bare [E1] may rely on `backtick` quotes on the same line instead.
        spans = [_norm(q) for q in re.findall(r'`([^`]+)`', line)]
        spans = [q for q in spans if len(q.replace(' ', '')) >= MIN_QUOTE and not CITE.search(q)]
        texts = {eid: _norm(by_id[eid]['output']) for eid, _ in cites}
        for eid, quote in cites:
            if by_id[eid]['is_error']:
                return f'{eid} is a failed call'
            quote = _norm(quote)
            if quote:
                if len(quote.replace(' ', '')) < MIN_QUOTE:
                    return f'{eid} needs a quote of at least {MIN_QUOTE} characters'
                if quote not in texts[eid]:
                    return f'the quote is not in {eid}'
            elif not any(q in texts[eid] for q in spans):
                return f'no quote on this line is found in {eid}'
        if any(not quote for _, quote in cites):
            for q in spans:
                if not any(q in t for t in texts.values()):
                    return f'`{q}` is not in the cited evidence'
        return None

    def verify(self, report):
        """Return (report with unsupported claims marked Unverified, list of problems)."""
        lines, problems = report.split('\n'), []
        for i, line in enumerate(lines):
            why = self._problem(line)
            if why:
                problems.append(f'{why}: {line.strip()[:200]}')
                marked = LABEL.sub('Unverified', line)
                end = ' |' if marked.rstrip().endswith('|') else ''
                marked = marked.rstrip().removesuffix('|').rstrip() if end else marked
                lines[i] = f'{marked} (Unverified: {why}){end}'
        return '\n'.join(lines), problems
