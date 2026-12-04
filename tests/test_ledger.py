import hashlib
import unittest

from core.ledger import Ledger


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.l = Ledger()
        self.l.add('inventory_search', {}, '| db1 | PubliclyAccessible = true |\n| StorageEncrypted =  false |', False)
        self.l.add('run_lql', {}, 'Error: bad datasource LW_NOPE', True)

    def check(self, report):
        return self.l.verify(report)

    def test_ids_and_hash(self):
        e = self.l.entries[0]
        self.assertEqual([x['id'] for x in self.l.entries], ['E1', 'E2'])
        self.assertEqual(e['sha256'], hashlib.sha256(e['output'].encode()).hexdigest())

    def test_valid_confirmed_claim_is_kept(self):
        r = '- **Confirmed**: public db [E1: "PubliclyAccessible = true"]'
        self.assertEqual(self.check(r), (r, []))

    def test_whitespace_and_curly_quotes_are_tolerated(self):
        self.assertEqual(self.check('Confirmed: x [E1: “StorageEncrypted = false”]')[1], [])

    def test_confirmed_failures_are_downgraded(self):
        for bad in ('Confirmed: no citation',
                    'Confirmed: invented id [E9: "PubliclyAccessible"]',
                    'Confirmed: invented value [E1: "PubliclyAccessible = false"]',
                    'Confirmed: from a failed call [E2: "bad datasource"]',
                    'Confirmed: no quote [E1]',
                    'Confirmed: trivially short [E1: "db"]',
                    '| db1 | Confirmed | none |',
                    'Confirmed: one good one bad [E1: "PubliclyAccessible"] [E1: "10.9.9.9"]'):
            text, problems = self.check(bad)
            self.assertEqual(len(problems), 1, bad)
            self.assertIn('Unverified', text, bad)
            self.assertNotIn('Confirmed', text, bad)

    def test_backtick_quote_beside_bare_citation_is_checked(self):
        ok = 'Confirmed: public `PubliclyAccessible = true` [E1]'
        self.assertEqual(self.check(ok), (ok, []))
        for bad in ('Confirmed: wrong `PubliclyAccessible = false` [E1]',
                    'Confirmed: one invented `PubliclyAccessible` and `10.9.9.9` [E1]',
                    'Confirmed: failed call `bad datasource` [E2]',
                    'Confirmed: second entry unsupported `PubliclyAccessible` [E1] [E2]'):
            self.assertEqual(len(self.check(bad)[1]), 1, bad)

    def test_key_value_quotes_without_outer_quotes(self):
        l = Ledger()
        l.add('inventory_search', {}, '{"PubliclyAccessible": true, "Port": 3306}', False)
        ok = 'Confirmed: public [E1: "PubliclyAccessible": true] on [E1: "Port": 3306]'
        self.assertEqual(l.verify(ok)[1], [])
        for bad in ('Confirmed: private [E1: "PubliclyAccessible": false]',
                    'Confirmed: x [E1: "PubliclyAccessible": false] and [E1: "Port"]'):
            self.assertEqual(len(l.verify(bad)[1]), 1, bad)

    def test_likely_needs_existing_citation(self):
        self.assertEqual(self.check('Likely: exposed [E1]')[1], [])
        self.assertEqual(len(self.check('Likely: guess')[1]), 1)
        self.assertEqual(len(self.check('Likely: guess [E7]')[1]), 1)

    def test_unknown_headings_and_plain_text_need_nothing(self):
        r = '## Confirmed findings\nUnknown: no process data\nVerdict follows.'
        self.assertEqual(self.check(r), (r, []))

    def test_invented_id_on_unlabelled_line_is_flagged(self):
        self.assertEqual(len(self.check('The host was attacked [E42]')[1]), 1)

    def test_reload_keeps_numbering(self):
        again = Ledger(self.l.entries)
        self.assertEqual(again.add('top_alerts', {}, 'x', False)['id'], 'E3')


if __name__ == '__main__':
    unittest.main()
