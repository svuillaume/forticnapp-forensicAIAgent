"""Knowledge wikis: folders of markdown or HTML pages (local, or cloned from Git) the agent can search and read.

They are background guidance, never evidence about the tenant."""
import json
import os
import re
import shutil
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from features import codesec

HOME = os.environ.get('KNOWLEDGE_DIR') or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'knowledge')
MAX_PAGE = 200_000
MAX_HTML = 5_000_000  # pages with embedded images are large before their markup is removed
# Instructions for coding agents, not knowledge.
IGNORE = {'claude.md', 'agents.md'}
MAX_READ = 11_000
MAX_PAGES = 5000
# The folder browser stays inside the home folder and external drives.
BROWSE_ROOTS = [os.path.expanduser('~'), '/Volumes']
SKIP = set('a an and are as at be by do for from how i in is it of on or our the to we what when which with'.split())

TOOLS = [
    {'name': 'wiki_search', 'description': 'Search the knowledge wiki for background, procedures and remediation guidance.',
     'input_schema': {'type': 'object', 'properties': {'query': {'type': 'string'}}, 'required': ['query']}},
    {'name': 'wiki_read', 'description': 'Read one wiki page, using a name returned by wiki_search.',
     'input_schema': {'type': 'object', 'properties': {'page': {'type': 'string'}}, 'required': ['page']}},
]


def _registry():
    try:
        with open(os.path.join(HOME, 'sources.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(registry):
    os.makedirs(HOME, exist_ok=True)
    with open(os.path.join(HOME, 'sources.json'), 'w') as f:
        json.dump(registry, f, indent=1)


def _files(root):
    """Yield (page name, path) for markdown files that really are inside root."""
    real, found = os.path.realpath(root), 0
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d != 'node_modules')
        for name in sorted(files):
            path = os.path.join(folder, name)
            low = name.lower()
            if low.endswith(('.md', '.html', '.htm')) and low not in IGNORE \
                    and os.path.realpath(path).startswith(real + os.sep):
                page = os.path.relpath(path, root)
                yield page[:-3] if low.endswith('.md') else page, path
                found += 1
                if found >= MAX_PAGES:
                    return


def _root(folder):
    """An llm-wiki project keeps its pages in wiki/, next to raw sources we should not index."""
    inner = os.path.join(folder, 'wiki')
    return inner if os.path.isfile(os.path.join(inner, 'index.md')) else folder


def sources():
    return [{'name': n, 'origin': s['origin'], 'pages': sum(1 for _ in _pages(s['root']))}
            for n, s in sorted(_registry().items())]


def _allowed(path):
    return any(path == r or path.startswith(r + os.sep) for r in map(os.path.realpath, BROWSE_ROOTS) if os.path.isdir(r))


def browse(path=''):
    """Folder names under a path, for picking a wiki. Hidden folders are skipped; files are not listed."""
    if path and not os.path.isabs(path):
        raise ValueError('Give a full path.')
    here = os.path.realpath(path or BROWSE_ROOTS[0])
    if not _allowed(here) or not os.path.isdir(here):
        raise ValueError('Only folders in your home folder or on external drives can be browsed.')
    try:
        folders = [{'name': e.name, 'path': e.path} for e in os.scandir(here)
                   if not e.name.startswith('.') and e.is_dir() and _allowed(os.path.realpath(e.path))]
    except PermissionError as e:
        raise ValueError('macOS does not allow this app to open that folder.') from e
    parent = os.path.dirname(here)
    broad = here in ('/', os.path.realpath(os.path.expanduser('~')))
    pages = 0 if broad else sum(1 for _ in _pages(_root(here)))
    return {'path': here, 'parent': parent if parent != here and _allowed(parent) else '',
            'folders': sorted(folders, key=lambda f: f['name'].lower()), 'pages': pages, 'usable': pages > 0,
            'places': [r for r in BROWSE_ROOTS if os.path.isdir(r)]}


def add(source, branch='', username='', token=''):
    """Add a local folder (absolute path) or a Git repository link."""
    source, registry = source.strip(), _registry()
    if source.startswith('https://'):
        url, linked = codesec.parse_repo_url(source)
        name = url.rsplit('/', 1)[1].removesuffix('.git')
        folder = os.path.join(HOME, 'repos', name)
        fresh = folder + '.new'
        shutil.rmtree(fresh, ignore_errors=True)
        os.makedirs(os.path.dirname(folder), exist_ok=True)
        codesec.clone(url, codesec.check_branch(branch) or linked, fresh, username, token)
        shutil.rmtree(folder, ignore_errors=True)  # adding the same repository again refreshes it
        os.rename(fresh, folder)
        origin, cloned = source, True
    else:
        folder = os.path.expanduser(source).rstrip('/') or '/'
        if not os.path.isabs(folder) or not os.path.isdir(folder):
            raise ValueError('Give the full path of an existing folder, or an https repository link.')
        if os.path.realpath(folder) in ('/', os.path.realpath(os.path.expanduser('~'))):
            raise ValueError('That folder is too broad. Choose the wiki folder itself.')
        name = os.path.basename(folder)
        if name == 'wiki':
            name = os.path.basename(os.path.dirname(folder))
        origin, cloned = folder, False
    name = re.sub(r'[^\w.-]+', '-', name) or 'wiki'
    while name in registry and registry[name]['origin'] != origin:
        name += '-2'
    root = _root(folder)
    pages = sum(1 for _ in _pages(root))
    if not pages:
        if cloned:
            shutil.rmtree(folder, ignore_errors=True)
        raise ValueError('No markdown or HTML pages were found there.')
    registry[name] = {'origin': origin, 'root': root, 'cloned': folder if cloned else ''}
    _save(registry)
    pdfs = sum(f.lower().endswith('.pdf') for _, _, files in os.walk(root) for f in files)
    unlinked = sum(1 for _ in _files(root)) - len(_pages(root))
    return {'name': name, 'origin': origin, 'pages': pages, 'skipped_pdf': pdfs, 'skipped_unlinked': unlinked}


def remove(name):
    registry = _registry()
    entry = registry.pop(name, None)
    if entry is None:
        raise ValueError('No such wiki.')
    if entry['cloned']:  # only our own clones are deleted, never a local folder
        shutil.rmtree(entry['cloned'], ignore_errors=True)
    _save(registry)


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found = []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.found.append(dict(attrs).get('href') or '')


def _pages(root):
    """(page name, path) of the wiki's pages. A site with an index.html holds what the index links to,
    directly or through other pages, so stray copies and drafts stay out."""
    files = dict(_files(root))
    if 'index.html' not in files:
        return list(files.items())
    seen, queue = {'index.html'}, ['index.html']
    while queue:
        page = queue.pop(0)
        if page.endswith('.md'):
            continue
        links = _Links()
        with open(files[page], errors='replace') as f:
            links.feed(f.read(MAX_HTML))
        for href in links.found:
            url = urlsplit(href)
            if url.scheme or url.netloc or not url.path:
                continue
            target = os.path.normpath(os.path.join(os.path.dirname(page), unquote(url.path)))
            target = target[:-3] if target.endswith('.md') else target
            if target in files and target not in seen:
                seen.add(target)
                queue.append(target)
    # An index that links no page is not a catalogue.
    return [(p, files[p]) for p in files if p in seen] if len(seen) > 1 else list(files.items())


class _Page(HTMLParser):
    """The readable text of an HTML page, with its title and description."""
    HIDDEN = {'script', 'style', 'svg', 'noscript', 'template'}
    BLOCKS = {'p', 'div', 'li', 'tr', 'br', 'h1', 'h2', 'h3', 'h4', 'section', 'article', 'table', 'ul', 'ol', 'pre'}

    def __init__(self):
        super().__init__()
        self.parts, self.title, self.summary, self.hidden, self.in_title = [], '', '', 0, False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in self.HIDDEN:
            self.hidden += 1
        elif tag == 'title':
            self.in_title = True
        elif tag == 'meta' and attrs.get('name') == 'description':
            self.summary = attrs.get('content') or ''
        if tag in self.BLOCKS:
            self.parts.append('\n')
        if tag == 'li':
            self.parts.append('- ')
        elif tag in ('h1', 'h2', 'h3', 'h4'):
            self.parts.append('#' * int(tag[1]) + ' ')
        elif tag in ('td', 'th'):
            self.parts.append(' | ')

    def handle_endtag(self, tag):
        if tag in self.HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        elif tag == 'title':
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        elif not self.hidden and data.strip():
            self.parts.append(re.sub(r'\s+', ' ', data))


def _load(page, path):
    """(title, one-line summary, text) of a page."""
    with open(path, errors='replace') as f:
        html = not path.lower().endswith('.md')
        raw = f.read(MAX_HTML if html else MAX_PAGE)
    meta = {}
    if html:
        parsed = _Page()
        parsed.feed(raw)
        text = re.sub(r'\n[ \t]*(\n[ \t]*)+', '\n\n', ''.join(parsed.parts)).strip()[:MAX_PAGE]
        meta = {k: ' '.join(v.split()) for k, v in (('title', parsed.title), ('summary', parsed.summary)) if v.strip()}
    else:
        text = raw
        if raw.startswith('---'):
            meta = dict(re.findall(r'^(title|summary):\s*(.+)$', raw.split('\n---', 1)[0], re.M))
    body = text.split('\n---', 1)[-1] if text.startswith('---') else text
    lines = [l.strip() for l in body.split('\n') if l.strip() and not l.startswith('---')]
    title = meta.get('title') or next((l.lstrip('# ') for l in lines if l.startswith('#')), page)
    return title, (meta.get('summary') or next((l for l in lines if not l.startswith('#')), ''))[:200], text


def _is_listing(page):
    return page.rsplit('/', 1)[-1].lower() in ('index', 'log', 'graph', 'index.html')


def tools():
    """The wiki tools, telling the model what is loaded so it knows when to look."""
    titles = []
    for name, entry in sorted(_registry().items()):
        found = [_load(p, path)[0] for p, path in list(_pages(entry['root']))[:60] if not _is_listing(p)]
        titles.append(f'{name}: ' + '; '.join(t[:70] for t in found[:25]))
    search_tool, read_tool = TOOLS
    return [{**search_tool, 'description': (search_tool['description'] + ' Loaded wikis. ' + ' | '.join(titles))[:1500]},
            read_tool]


def search(query, limit=8):
    words = {w.rstrip('s') if len(w) > 3 else w for w in re.findall(r'[a-z0-9]+', query.lower()) if w not in SKIP}
    hits = []
    for name, entry in _registry().items():
        for page, path in _pages(entry['root']):
            if _is_listing(page):
                continue
            title, summary, text = _load(page, path)
            head, body = f'{page} {title} {summary}'.lower(), text.lower()
            matched = [w for w in words if w in body or w in head]
            if matched:
                score = sum(20 * (w in head) + min(body.count(w), 5) for w in matched) + 15 * len(matched)
                hits.append((-score, f'{name}/{page}', title, summary))
    if not hits:
        return 'No wiki page matches.'
    return 'Wiki pages (open one with wiki_read):\n' + '\n'.join(
        f'- {ref}: {title}. {summary}' for _, ref, title, summary in sorted(hits)[:limit]) + ''.join(
        f'\nIndex: {name}/{page}' for name, entry in sorted(_registry().items())
        for page, _ in _pages(entry['root']) if page in ('index', 'index.html'))


def read(page):
    name, _, wanted = page.strip().removeprefix('[wiki:').strip(' ]').removesuffix('.md').partition('/')
    entry = _registry().get(name)
    path = entry and dict(_pages(entry['root'])).get(wanted)
    if not path:
        return f'Error: no wiki page "{page}". Use wiki_search for names.'
    text = _load(wanted, path)[2]
    cut = '\n…(page truncated)' if len(text) > MAX_READ else ''
    return f'[wiki: {name}/{wanted}] Background guidance, not evidence about this tenant.\n\n{text[:MAX_READ]}{cut}'


def call(tool, args):
    return search(str(args.get('query', ''))) if tool == 'wiki_search' else read(str(args.get('page', '')))
