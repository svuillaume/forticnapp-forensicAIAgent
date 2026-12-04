const test = require('node:test');
const assert = require('node:assert');
const D = require('../web/dashboard.js');

const MD = `Results: 3 rows (total: 9) | 2026-11-27T00:00:00Z → 2026-12-04T00:00:00Z

| ACCOUNT_ID | RESOURCE_REGION | SEVERITY | NOTE |
|---|---|---|---|
| 1 | ca-central-1 | Critical | a \\| b |
| 1 | us-east-1 | High | <img src=x onerror=alert(1)> |
| 2 | ca-central-1 | High |  |`;

test('parses markdown tables and escaped pipes', () => {
  const [t] = D.datasets(MD);
  assert.deepStrictEqual(t.columns, ['ACCOUNT_ID', 'RESOURCE_REGION', 'SEVERITY', 'NOTE']);
  assert.strictEqual(t.rows.length, 3);
  assert.strictEqual(t.rows[0][3], 'a | b');
});

test('parses JSON result lists, including nested values', () => {
  const [t] = D.datasets(JSON.stringify({ count: 1, results: [{ urn: 'x', tags: { a: 1 } }] }));
  assert.deepStrictEqual(t.columns, ['urn', 'tags']);
  assert.strictEqual(t.rows[0][1], '{"a":1}');
});

test('empty or unstructured output gives no dataset', () => {
  for (const s of ['No results.', '{"results": []}', 'Results: 0 rows\n\n| a |\n|---|', 'not { json'])
    assert.deepStrictEqual(D.datasets(s), [], s);
});

test('distributions cover account, region and severity only', () => {
  const d = D.distributions(D.datasets(MD)[0]);
  assert.deepStrictEqual(d.map(x => x.column), ['ACCOUNT_ID', 'RESOURCE_REGION', 'SEVERITY']);
  assert.deepStrictEqual(d[2].items, [['High', 2], ['Critical', 1]]);
});

test('metadata and alerts come only from the data', () => {
  assert.deepStrictEqual(D.metadata(MD), { range: '2026-11-27T00:00:00Z → 2026-12-04T00:00:00Z', total: 9 });
  assert.deepStrictEqual(D.alerts(D.datasets(MD)[0], MD), ['1 of 3 rows are Critical.', 'Showing 3 of 9 total rows.']);
});

test('secret-looking columns are redacted', () => {
  const [t] = D.datasets('| user | api_token |\n|---|---|\n| bob | abc123 |');
  assert.deepStrictEqual(t.rows[0], ['bob', '[redacted]']);
});

test('filtering is case-insensitive across columns', () => {
  const t = D.datasets(MD)[0];
  assert.strictEqual(D.filterRows(t.rows, 'US-EAST', {}).length, 1);
  assert.strictEqual(D.filterRows(t.rows, '', { 2: 'High' }).length, 2);
});

test('breakdowns that say nothing are left out', () => {
  const same = '| ACCOUNT_ID | REGION | STATUS |\n|---|---|---|\n' + [1, 2, 3, 4, 5].map(n => `| acct${n} | ca-central-1 | ${n > 2 ? 'ok' : 'bad'} |`).join('\n');
  // every account unique, every region identical: only status is informative
  assert.deepStrictEqual(D.distributions(D.datasets(same)[0]).map(d => d.column), ['STATUS']);
});

const FORMATTED = `{
    source {
        LW_CFG_AWS_EC2_EBS_ENCRYPTION_BY_DEFAULT
    }
    filter {
        RESOURCE_CONFIG:EbsEncryptionByDefault = 'false'
    }
    return distinct {
        ACCOUNT_ALIAS,
        ACCOUNT_ID as RESOURCE_KEY,
        'EbsEncryptionNotEnabledByDefault' as COMPLIANCE_FAILURE_REASON
    }
}`;
const ONE_LINE = "{ source { LW_CFG_AWS_EC2_EBS_ENCRYPTION_BY_DEFAULT } filter { RESOURCE_CONFIG:EbsEncryptionByDefault = 'false' } return distinct { ACCOUNT_ALIAS, ACCOUNT_ID as RESOURCE_KEY, 'EbsEncryptionNotEnabledByDefault' as COMPLIANCE_FAILURE_REASON } }";

test('LQL on one line is laid out in blocks', () => {
  assert.strictEqual(D.formatLql(ONE_LINE), FORMATTED);
});

test('LQL is taken out of YAML and code fences', () => {
  const yaml = '# title\n---\nqueryId: Custom_X\nqueryText: |-\n ' + FORMATTED.split('\n').join('\n ');
  assert.strictEqual(D.formatLql(yaml), FORMATTED);
  assert.strictEqual(D.formatLql('```yaml\n' + yaml + '\n```'), FORMATTED);
});

test('formatting leaves strings, function arguments and filter lines intact', () => {
  const q = "{ source { A a, array_to_rows(a.X, 'p') as (p) }\nfilter { p:Cidr = '0.0.0.0/0, {x}'\n  and p:Port in (22, 3389) }\nreturn { ARN } }";
  assert.strictEqual(D.formatLql(q), `{
    source {
        A a,
        array_to_rows(a.X, 'p') as (p)
    }
    filter {
        p:Cidr = '0.0.0.0/0, {x}'
        and p:Port in (22, 3389)
    }
    return {
        ARN
    }
}`);
});

test('only LQL tools have a query to show', () => {
  assert.strictEqual(D.usedLql('run_lql', { query: ONE_LINE }), FORMATTED);
  assert.strictEqual(D.usedLql('fc_validate_lql', { query_text: ONE_LINE }), FORMATTED);
  assert.strictEqual(D.usedLql('top_alerts', { query: ONE_LINE }), '');
  assert.strictEqual(D.usedLql('run_lql', {}), '');
});

test('fenced LQL in an answer is separated and formatted', () => {
  const md = 'Found it.\n```lql\n' + ONE_LINE + '\n```\nNext step.\n```bash\naws s3 ls\n```';
  assert.deepStrictEqual(D.segments(md), [
    { text: 'Found it.' }, { lql: FORMATTED }, { text: 'Next step.\n```bash\naws s3 ls\n```' }]);
});

test('answers without LQL stay as they are', () => {
  assert.deepStrictEqual(D.segments('a\nb'), [{ text: 'a\nb' }]);
});

test('the answer shows the query once, adding it only if the model left it out', () => {
  const written = 'Done.\n```lql\n' + ONE_LINE + '\n```';
  assert.deepStrictEqual(D.answer(written, FORMATTED), D.segments(written));
  assert.deepStrictEqual(D.answer('Done.', FORMATTED), [{ text: 'Done.' }, { lql: FORMATTED }]);
  assert.deepStrictEqual(D.answer('Done.', ''), [{ text: 'Done.' }]);
});

test('framework menu lists every framework by cloud, with whole-cloud choices', () => {
  const menu = D.frameworkMenu([
    { name: 'AWS HIPAA', cloud: 'AWS', legacy: false }, { name: 'AWS HIPAA Report', cloud: 'AWS', legacy: true },
    { name: 'GCP SOC 2', cloud: 'GCP', legacy: false }]);
  assert.deepStrictEqual(menu.map(g => g.cloud), ['AWS', 'GCP']);
  assert.deepStrictEqual(menu[0].items, [
    { label: 'All AWS frameworks', value: 'all:AWS', disabled: false },
    { label: 'AWS HIPAA', value: 'AWS HIPAA', disabled: false },
    { label: 'AWS HIPAA Report (legacy, cannot be checked)', value: 'AWS HIPAA Report', disabled: true }]);
});

test('scan progress says it takes minutes and shows the time spent', () => {
  assert.strictEqual(D.scanProgress(5), 'CodeSec scan running (0:05). It usually takes a few minutes; large projects take longer. Keep this page open.');
  assert.match(D.scanProgress(125), /\(2:05\)/);
});

test('answers are read as headings, lists, tables, code and paragraphs', () => {
  const md = '### Verdict\nConfirmed: one [E1]\nLikely: two [E2]\n\n- a\n- b\n\n1. x\n2. y\n---\n| h |\n|---|\n| v |\n```bash\naws s3 ls\n```\ntail';
  assert.deepStrictEqual(D.blocks(md), [
    { type: 'h', level: 3, text: 'Verdict' }, { type: 'p', text: 'Confirmed: one [E1]\nLikely: two [E2]' },
    { type: 'ul', items: ['a', 'b'] }, { type: 'ol', items: ['x', 'y'] }, { type: 'hr' },
    { type: 'table', rows: [['h'], ['v']] }, { type: 'code', text: 'aws s3 ls' }, { type: 'p', text: 'tail' }]);
});

test('bold, italics and code are recognised without touching names with underscores or stars', () => {
  assert.deepStrictEqual(D.inline('**So** *(none)* `a_b` LW_CFG_AWS "*:*" 2 * 3'), [
    { b: 'So' }, { t: ' ' }, { i: '(none)' }, { t: ' ' }, { code: 'a_b' }, { t: ' LW_CFG_AWS "*:*" 2 * 3' }]);
});

test('tool steps read in plain words', () => {
  assert.strictEqual(D.toolLabel('run_lql'), 'Run LQL query');
  assert.strictEqual(D.toolLabel('fc_alert_details'), 'Alert details');
  assert.strictEqual(D.toolLabel('top_risky_hosts'), 'Top risky hosts');
  assert.strictEqual(D.stepSummary(MD, false), '9 rows');
  assert.strictEqual(D.stepSummary('| a |\n|---|\n| 1 |', false), '1 row');
  assert.strictEqual(D.stepSummary('Error: nope', true), 'failed');
  assert.strictEqual(D.stepSummary('Enabled: x', false), '');
});

test('token counts read plainly', () => {
  const usage = { input: 12345, output: 678, calls: 3, context: 8000 };
  assert.strictEqual(D.answerTokens(usage), 'Tokens: 12,345 in, 678 out over 3 model calls. Last prompt 8,000.');
  assert.strictEqual(D.answerTokens({ ...usage, calls: 1 }), 'Tokens: 12,345 in, 678 out over 1 model call. Last prompt 8,000.');
  assert.strictEqual(D.answerTokens(null), '');
  assert.strictEqual(D.chatTokens({ input: 20000, output: 1000, context: 9500 }), 'This chat: 21,000 tokens (20,000 in, 1,000 out). Last prompt 9,500.');
  assert.strictEqual(D.chatTokens({ input: 0, output: 0, context: 0 }), 'This chat: 0 tokens');
});

test('help requests are recognised, real questions are not', () => {
  const { wantsHelp } = require('../web/dashboard.js');
  for (const ask of ['help', 'Help me', '/help', '?', 'What can you do?', 'what can u do', 'How can you help me?',
    'what are your features', 'show me examples', 'can you help me?', 'Could you help', 'can u help me please', 'What can I ask here?', 'menu']) assert.ok(wantsHelp(ask), ask);
  for (const ask of ['help me investigate the last alert', 'can you help me fix this bucket?', 'What can you do about CVE-2026-1?', 'Show the top alerts',
    'what can i do to fix this bucket', 'show options for remediation']) assert.ok(!wantsHelp(ask), ask);
});
