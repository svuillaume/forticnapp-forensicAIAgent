const test = require('node:test');
const assert = require('node:assert');
const H = require('../web/history.js');

const chat = (id, extra = {}) => ({ id, title: 't' + id, items: [], ...extra });
const store = (limit = 1e9) => {
  const data = {};
  return { getItem: k => data[k] ?? null, setItem: (k, v) => { if (v.length > limit) throw new Error('QuotaExceededError'); data[k] = v; } };
};

test('the newest chat is first, saving again replaces it, and old ones fall off', () => {
  let list = [];
  for (const id of ['a', 'b', 'c']) list = H.upsert(list, chat(id), 2);
  assert.deepStrictEqual(list.map(c => c.id), ['c', 'b']);
  assert.deepStrictEqual(H.upsert(list, chat('b', { title: 'new' }), 2).map(c => c.title), ['new', 'tc']);
});

test('a full store keeps the newest chats that fit', () => {
  const s = store(150);
  const saved = H.persist(s, [chat('new', { items: ['x'.repeat(40)] }), chat('old', { items: ['y'.repeat(200)] })]);
  assert.deepStrictEqual(saved.map(c => c.id), ['new']);
  assert.deepStrictEqual(H.load(s).map(c => c.id), ['new']);
});

test('damaged storage reads as no history', () => {
  for (const value of ['nope', '{"a":1}', null]) assert.deepStrictEqual(H.load({ getItem: () => value }), []);
});

test('a chat can only be continued with the same provider and account', () => {
  const c = chat('a', { provider: 'bifrost', account: 'x.lacework.net' });
  assert.ok(H.sameContext(c, 'bifrost', 'x.lacework.net'));
  assert.ok(!H.sameContext(c, 'openai', 'x.lacework.net'));
  assert.ok(!H.sameContext(c, 'bifrost', ''));
});

test('very long tool output is shortened before it is stored', () => {
  const item = H.slim({ kind: 'step', e: { output: 'z'.repeat(100000) } });
  assert.ok(item.e.output.length < 50100);
  assert.strictEqual(H.slim({ kind: 'report', d: { report: 'r', sbom: { cyclonedx: 'big' } } }).d.sbom, undefined);
});
