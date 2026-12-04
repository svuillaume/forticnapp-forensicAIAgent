import asyncio
import os
import shutil
import tempfile
import unittest

from core import agent
from features import wiki


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.addCleanup(setattr, wiki, 'HOME', wiki.HOME)
        wiki.HOME = os.path.join(self.tmp, 'knowledge')
        self.src = os.path.join(self.tmp, 'cloudbook')
        self.page('wiki/index.md', '# Index\n- [[security/ciem]]')
        self.page('wiki/security/ciem.md', '---\ntitle: CIEM\nsummary: Least privilege for cloud identities\n---\nRotate unused access keys.')
        self.page('wiki/security/network.md', '# Network\nClose open SSH ports. Identities are not covered here.')
        self.page('notes.md', 'outside the wiki folder')

    def page(self, path, text):
        full = os.path.join(self.src, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'w') as f:
            f.write(text)


class Sources(Base):
    def test_local_folder_uses_its_wiki_subfolder(self):
        self.assertEqual(wiki.add(self.src), {'name': 'cloudbook', 'origin': self.src, 'pages': 3, 'skipped_pdf': 0, 'skipped_unlinked': 0})
        self.assertEqual([s['name'] for s in wiki.sources()], ['cloudbook'])
        wiki.remove('cloudbook')
        self.assertEqual(wiki.sources(), [])
        self.assertTrue(os.path.isdir(self.src), 'removing must not delete a local folder')

    def test_refuses_folders_without_pages_or_too_broad(self):
        empty = tempfile.mkdtemp(dir=self.tmp)
        for bad in (empty, '/', os.path.expanduser('~'), os.path.join(self.tmp, 'missing'), 'relative/path'):
            with self.assertRaises(ValueError, msg=bad):
                wiki.add(bad)

    def test_git_link_is_cloned_and_deleted_on_remove(self):
        seen = {}

        def fake(url, branch, dest, user, token):
            seen.update(url=url, token=token)
            shutil.copytree(self.src, dest)

        self.addCleanup(setattr, wiki.codesec, 'clone', wiki.codesec.clone)
        wiki.codesec.clone = fake
        added = wiki.add('https://github.com/o/handbook', token='sekret')
        self.assertEqual((added['name'], added['pages'], seen['url']), ('handbook', 3, 'https://github.com/o/handbook.git'))
        with open(os.path.join(wiki.HOME, 'sources.json')) as f:
            self.assertNotIn('sekret', f.read())
        wiki.remove('handbook')
        self.assertFalse(os.path.exists(os.path.join(wiki.HOME, 'repos', 'handbook')))


class Browse(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, wiki, 'BROWSE_ROOTS', wiki.BROWSE_ROOTS)
        wiki.BROWSE_ROOTS = [self.tmp]
        os.makedirs(os.path.join(self.src, '.hidden'))
        os.symlink('/etc', os.path.join(self.tmp, 'escape'))

    def test_starts_at_the_first_root_and_lists_folders_only(self):
        got = wiki.browse('')
        self.assertEqual((got['path'], got['parent']), (os.path.realpath(self.tmp), ''))
        self.assertEqual([f['name'] for f in got['folders']], ['cloudbook'])

    def test_walks_down_and_back_up(self):
        got = wiki.browse(self.src)
        self.assertEqual([f['name'] for f in got['folders']], ['wiki'])
        self.assertEqual(got['parent'], os.path.realpath(self.tmp))
        self.assertEqual((got['pages'], got['usable']), (3, True))

    def test_cannot_leave_the_allowed_places(self):
        for bad in ('/etc', os.path.join(self.tmp, 'escape'), os.path.join(self.src, '..', '..'), 'relative'):
            with self.assertRaises(ValueError, msg=bad):
                wiki.browse(bad)


HTML = ('''<!DOCTYPE html><html><head><title>Polygraph FAQ</title>
<meta name="description" content="How anomaly detection works">
<style>.x{color:red}</style></head><body><h1>Polygraph</h1><script>var secretcode=1</script>
<svg><text>shape</text></svg><p>Baselines process behaviour &amp; connections.</p><ul><li>one</li><li>two</li></ul></body></html>''')


class Html(Base):
    def setUp(self):
        super().setUp()
        self.site = tempfile.mkdtemp(dir=self.tmp, prefix='site')
        for name, text in (('faq.html', HTML), ('index.html', HTML), ('CLAUDE.md', '# agent rules polygraph'),
                           ('paper.pdf', 'x'), ('logo.png', 'x')):
            with open(os.path.join(self.site, name), 'w') as f:
                f.write(text)
        self.added = wiki.add(self.site)
        self.name = self.added['name']

    def test_html_pages_count_and_pdfs_are_reported(self):
        self.assertEqual((self.added['pages'], self.added['skipped_pdf']), (2, 1))

    def test_search_and_read_show_text_only(self):
        out = wiki.search('polygraph baselines')
        self.assertIn(f'{self.name}/faq.html: Polygraph FAQ. How anomaly detection works', out)
        self.assertNotIn(f'- {self.name}/index.html', out)
        self.assertNotIn('CLAUDE', out)
        page = wiki.read(f'{self.name}/faq.html')
        self.assertIn('Baselines process behaviour & connections.', page)
        for hidden in ('secretcode', 'color:red', 'shape', '<p>'):
            self.assertNotIn(hidden, page)

    def test_the_model_is_told_what_is_loaded(self):
        description = wiki.tools()[0]['description']
        self.assertIn(self.name, description)
        self.assertIn('Polygraph FAQ', description)


class Site(Base):
    def setUp(self):
        super().setUp()
        self.site = tempfile.mkdtemp(dir=self.tmp, prefix='web')
        os.makedirs(os.path.join(self.site, 'html'))
        page = '<title>{}</title><p>kubernetes</p>{}'
        files = {'index.html': page.format('Home', '<h1>Home</h1><a href="a.html">a</a> <a href="https://x.test/e.html">e</a> <a href="../out.html">o</a>'),
                 'a.html': page.format('Alpha', '<a href="sub%20dir/b.html#top">b</a> <a href="index.html">home</a>'),
                 'sub dir/b.html': page.format('Beta', ''),
                 'html/a.html': page.format('Old copy', ''), 'draft.html': page.format('Draft', '')}
        for name, text in files.items():
            path = os.path.join(self.site, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as f:
                f.write(text)
        self.added = wiki.add(self.site)
        self.name = self.added['name']

    def test_the_index_decides_which_pages_belong(self):
        self.assertEqual((self.added['pages'], self.added['skipped_unlinked']), (3, 2))
        out = wiki.search('kubernetes')
        self.assertIn(f'{self.name}/sub dir/b.html', out)
        self.assertNotIn('Old copy', out)
        self.assertNotIn('Draft', out)

    def test_search_points_to_the_index_and_it_can_be_read(self):
        self.assertIn(f'Index: {self.name}/index.html', wiki.search('kubernetes'))
        self.assertIn('Home', wiki.tools()[0]['description'] + wiki.read(f'{self.name}/index.html'))


class Reading(Base):
    def setUp(self):
        super().setUp()
        wiki.add(self.src)

    def test_search_ranks_title_and_summary_first(self):
        out = wiki.search('least privilege identities')
        self.assertLess(out.index('cloudbook/security/ciem'), out.index('cloudbook/security/network'))
        self.assertIn('Least privilege for cloud identities', out)
        self.assertNotIn('outside the wiki', out)
        self.assertEqual(wiki.search('zebra'), 'No wiki page matches.')

    def test_read_a_page(self):
        out = wiki.read('cloudbook/security/ciem')
        self.assertIn('Rotate unused access keys.', out)
        self.assertIn('[wiki: cloudbook/security/ciem]', out)

    def test_cannot_read_outside_the_wiki(self):
        os.symlink('/etc/hosts', os.path.join(self.src, 'wiki', 'link.md'))
        for bad in ('cloudbook/../notes', 'cloudbook/link', 'nosuch/page', 'cloudbook//etc/hosts'):
            self.assertTrue(wiki.read(bad).startswith('Error'), bad)


class Agent(unittest.TestCase):
    def test_wiki_is_guidance_not_evidence(self):
        self.assertTrue({'wiki_search', 'wiki_read'} <= agent.ALLOWED_TOOLS)
        self.assertFalse({'wiki_search', 'wiki_read'} & agent.EVIDENCE_TOOLS)
        self.assertIn('[wiki:', agent.SYSTEM_PROMPT)


def converse(replies, max_steps=6):
    sent = []

    async def model(system, messages, tools):
        sent.append((str(messages[-1]['content']), len(tools)))
        return {'content': replies[len(sent) - 1]}

    async def tool(name, args):
        return '[wiki: kb/ciem] page text'

    async def go():
        tools = [{'name': 'wiki_read', 'description': '', 'input_schema': {'type': 'object'}}]
        return [e async for e in agent.run_agent([{'role': 'user', 'content': 'q'}], tools, model, tool, max_steps=max_steps)]

    return sent, asyncio.run(go())[-1]


READ = [{'type': 'tool_use', 'id': '1', 'name': 'wiki_read', 'input': {'page': 'kb/ciem'}}]


class Answers(unittest.TestCase):
    def test_pages_read_are_listed_when_the_model_forgets(self):
        final = converse([READ, [{'type': 'text', 'text': 'Rotate keys.'}]])[1]
        self.assertTrue(final['text'].endswith('Wiki pages read: [wiki: kb/ciem]'))

    def test_not_repeated_when_already_cited(self):
        final = converse([READ, [{'type': 'text', 'text': 'Rotate keys [wiki: kb/ciem].'}]])[1]
        self.assertNotIn('Wiki pages read', final['text'])

    def test_last_call_is_told_to_answer_now(self):
        sent, final = converse([READ, [{'type': 'text', 'text': 'Best answer.'}]], max_steps=1)
        self.assertEqual(sent[1][1], 0)
        self.assertIn('No tool calls are left', sent[1][0])
        self.assertNotIn('No tool calls are left', str(final['messages']))


if __name__ == '__main__':
    unittest.main()
