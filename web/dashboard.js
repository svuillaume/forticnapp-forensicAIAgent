// Result dashboards. Rendering is done here, in code, so every tool result looks the same and
// all values are inserted with textContent (never as HTML). Spec: docs/rendering.md
(function (exports) {
  const DIMENSIONS = [/account|owner|assignee|user|customer/i, /region|location|country/i,
    /status|state|stage|category|type|severity|priority/i];
  const SECRET = /secret|token|password|passwd|private_?key|api_?key|connection_?string/i;

  const cells = line => line.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/)
    .map(c => c.trim().replace(/\\\|/g, '|'));
  const text = v => v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);

  function redact(t) {
    t.columns.forEach((c, i) => { if (SECRET.test(c)) t.rows.forEach(r => { if (r[i]) r[i] = '[redacted]'; }); });
    return t;
  }

  function fromJson(output) {
    let data;
    try { data = JSON.parse(output); } catch { return []; }
    const list = Array.isArray(data) ? data : data && (data.results || data.data || data.rows);
    if (!Array.isArray(list) || !list.length || list.some(r => !r || typeof r !== 'object')) return [];
    const columns = [...new Set(list.flatMap(Object.keys))];
    return [redact({ columns, rows: list.map(r => columns.map(c => text(r[c]))) })];
  }

  // Every non-empty table (markdown or JSON list) found in a tool result.
  function datasets(output) {
    if (/^\s*[[{]/.test(output)) return fromJson(output);
    const lines = output.split('\n'), found = [];
    for (let i = 0; i + 1 < lines.length; i++) {
      if (!lines[i].trim().startsWith('|') || !/^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) continue;
      const columns = cells(lines[i]), rows = [];
      for (i += 2; i < lines.length && lines[i].trim().startsWith('|'); i++) {
        const r = cells(lines[i]);
        rows.push(columns.map((_, n) => r[n] ?? ''));
      }
      i--;
      if (rows.length) found.push(redact({ columns, rows }));
    }
    return found;
  }

  function counts(rows, i) {
    const m = new Map();
    rows.forEach(r => { const v = r[i] || '(blank)'; m.set(v, (m.get(v) || 0) + 1); });
    return [...m].sort((a, b) => b[1] - a[1]);
  }

  function distributions(t) {
    const out = [];
    for (const pattern of DIMENSIONS) {
      // Only informative columns: more than one value, and not a different value on nearly every row.
      const informative = k => k > 1 && k <= 30 && (t.rows.length < 4 || k < t.rows.length);
      const i = t.columns.findIndex((c, n) => pattern.test(c) && !out.some(o => o.index === n) &&
        informative(counts(t.rows, n).length));
      if (i >= 0) out.push({ column: t.columns[i], index: i, items: counts(t.rows, i) });
    }
    return out;
  }

  function metadata(output) {
    const range = output.match(/(\d{4}-\d\d-\d\d[T\d:Z.]*)\s*→\s*(\d{4}-\d\d-\d\d[T\d:Z.]*)/);
    const total = output.match(/\(total: (\d+)\)|total open alerts in period: (\d+)|"total_rows_available": (\d+)/i);
    return { range: range ? `${range[1]} → ${range[2]}` : '', total: total ? Number(total.slice(1).find(Boolean)) : null };
  }

  function alerts(t, output) {
    const out = [], i = t.columns.findIndex(c => /severity/i.test(c));
    const critical = i < 0 ? 0 : t.rows.filter(r => /^critical$/i.test(r[i])).length;
    if (critical) out.push(`${critical} of ${t.rows.length} rows are Critical.`);
    const { total } = metadata(output);
    if (total > t.rows.length) out.push(`Showing ${t.rows.length} of ${total} total rows.`);
    if (/PARTIAL/.test(output)) out.push('Results are partial.');
    return out;
  }

  function filterRows(rows, query, filters) {
    const q = query.toLowerCase();
    return rows.filter(r => (!q || r.some(c => c.toLowerCase().includes(q))) &&
      Object.entries(filters).every(([i, v]) => !v || (r[i] || '(blank)') === v));
  }

  const LQL_ARG = { run_lql: 'query', fc_validate_lql: 'query_text' };

  // The query itself, without code fences or the YAML wrapper.
  function lqlBody(source) {
    const lines = source.replace(/^\s*```.*$/gm, '').split('\n');
    const start = lines.findIndex(l => l.trim().startsWith('queryText:'));
    if (start < 0) return lines.join('\n');
    const block = [];
    let indent = 0;
    for (const line of lines.slice(start + 1)) {
      if (!line.trim()) continue;
      const n = line.length - line.trimStart().length;
      indent = indent || n;
      if (!n || n < indent) break;
      block.push(line);
    }
    return block.join('\n');
  }

  // Re-indents by braces; strings and comments pass through untouched.
  function formatLql(source) {
    const body = lqlBody(source), lines = [];
    let line = '', depth = 0, parens = 0;
    const end = () => { if (line.trim()) lines.push('    '.repeat(depth) + line.trim()); line = ''; };
    for (const [t] of body.matchAll(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|(?:--|\/\/|#)[^\n]*|\s+|[\s\S]/g)) {
      if (/^\s/.test(t)) { if (t.includes('\n')) end(); else if (line && !line.endsWith(' ')) line += ' '; }
      else if (t === '{') { line = line.trim() ? line.trimEnd() + ' {' : '{'; end(); depth++; }
      else if (t === '}') { end(); depth = Math.max(0, depth - 1); line = '}'; end(); }
      else {
        if (t === '(') parens++;
        if (t === ')') parens--;
        line += t;
        if ((t === ',' && !parens) || /^(--|\/\/|#)/.test(t)) end();
      }
    }
    end();
    return lines.join('\n');
  }

  function usedLql(tool, args) {
    const query = LQL_ARG[tool] && args[LQL_ARG[tool]];
    return typeof query === 'string' ? formatLql(query) : '';
  }

  // Splits an answer into plain text and fenced LQL queries; other fences stay in the text.
  function segments(md) {
    const out = [];
    let last = 0;
    for (const m of md.matchAll(/^```[ \t]*(\w*)[ \t]*\n([\s\S]*?)\n```[ \t]*$/gm)) {
      if (!/^(lql|yaml|sql)?$/i.test(m[1]) || !/\bsource\s*\{/.test(m[2])) continue;
      const before = md.slice(last, m.index).trim();
      if (before) out.push({ text: before });
      out.push({ lql: formatLql(m[2]) });
      last = m.index + m[0].length;
    }
    const rest = last ? md.slice(last).trim() : md;
    if (rest) out.push({ text: rest });
    return out;
  }

  // What the final answer shows: the model's own query blocks, or else the query that ran.
  function answer(md, ran) {
    const out = segments(md);
    return ran && !out.some(s => s.lql) ? [...out, { lql: ran }] : out;
  }

  // Dropdown content: every framework, grouped by cloud, each group led by a whole-cloud choice.
  function frameworkMenu(list) {
    return ['AWS', 'AZURE', 'GCP', 'OCI'].map(cloud => ({ cloud, found: list.filter(f => f.cloud === cloud) }))
      .filter(g => g.found.length)
      .map(g => ({ cloud: g.cloud, items: [{ label: `All ${g.cloud} frameworks`, value: `all:${g.cloud}`, disabled: false },
        ...g.found.map(f => ({ label: f.legacy ? `${f.name} (legacy, cannot be checked)` : f.name, value: f.name, disabled: f.legacy }))] }));
  }

  function scanProgress(seconds) {
    const time = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
    return `CodeSec scan running (${time}). It usually takes a few minutes; large projects take longer. Keep this page open.`;
  }

  // A question that only asks what the agent can do; it is answered by the page, without the model.
  const HELP = /^\s*(?:(?:please\s+)?help(?:\s+me)?(?:\s+please)?|\/help|\?|menu|(?:can|could|will) (?:you|u) help(?:\s+me)?(?:\s+please)?|options|features|capabilities|what (?:can|do) (?:you|u) (?:do|help(?: me)?(?: with)?)|how can you help(?: me)?|what are (?:your|the) (?:features|capabilities|options)|what can i (?:do|ask)(?: here)?|show (?:me )?(?:the )?(?:help|menu|features|options|examples))\s*[?.!]*\s*$/i;
  const wantsHelp = text => HELP.test(text);

  const TABLE_RULE = /^\s*\|[\s:|-]+\|\s*$/;

  // A small markdown reader for answers. It returns data; text only ever reaches the page as text.
  function blocks(md) {
    const lines = md.split('\n'), out = [];
    let para = [];
    const flush = () => { if (para.length) out.push({ type: 'p', text: para.join('\n') }); para = []; };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i], head = line.match(/^(#{1,6})\s+(.*)/), item = line.match(/^\s*(?:([-*•])|(\d+)[.)])\s+(.*)/);
      if (/^\s*```/.test(line)) {
        flush();
        const code = [];
        while (++i < lines.length && !/^\s*```/.test(lines[i])) code.push(lines[i]);
        out.push({ type: 'code', text: code.join('\n') });
      } else if (line.trim().startsWith('|') && TABLE_RULE.test(lines[i + 1] || '')) {
        flush();
        const rows = [cells(line)];
        for (i += 2; i < lines.length && lines[i].trim().startsWith('|'); i++) rows.push(cells(lines[i]));
        i--;
        out.push({ type: 'table', rows });
      } else if (head) { flush(); out.push({ type: 'h', level: head[1].length, text: head[2] }); }
      else if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) { flush(); out.push({ type: 'hr' }); }
      else if (item) {
        flush();
        const type = item[1] ? 'ul' : 'ol', last = out[out.length - 1];
        if (last && last.type === type && lines[i - 1].trim()) last.items.push(item[3]);
        else out.push({ type, items: [item[3]] });
      } else if (!line.trim()) flush();
      else para.push(line);
    }
    flush();
    return out;
  }

  function inline(source) {
    const out = [];
    let last = 0;
    for (const m of source.matchAll(/`([^`]+)`|\*\*([^*]+?)\*\*|(?<![\w*"])\*(?![\s*:])([^*\n]+?)(?<![\s:])\*(?![\w*"])/g)) {
      if (m.index > last) out.push({ t: source.slice(last, m.index) });
      out.push(m[1] ? { code: m[1] } : m[2] ? { b: m[2] } : { i: m[3] });
      last = m.index + m[0].length;
    }
    if (last < source.length) out.push({ t: source.slice(last) });
    return out;
  }

  function toolLabel(name) {
    const words = name.replace(/^fc_/, '').replace(/_/g, ' ').replace(/\blql\b/, 'LQL').replace(/^run LQL$/, 'run LQL query')
      .replace(/\bdspm\b/, 'DSPM').replace(/\bvuln\b/, 'vulnerable');
    return words[0].toUpperCase() + words.slice(1);
  }

  function stepSummary(output, isError) {
    if (isError) return 'failed';
    const found = datasets(output);
    if (!found.length) return '';
    const n = metadata(output).total ?? found[0].rows.length;
    return `${n} ${n === 1 ? 'row' : 'rows'}`;
  }

  const count = n => n.toLocaleString('en-US');

  function answerTokens(u) {
    return u ? `Tokens: ${count(u.input)} in, ${count(u.output)} out over ${u.calls} model ${u.calls === 1 ? 'call' : 'calls'}. Last prompt ${count(u.context)}.` : '';
  }

  function chatTokens(u) {
    const total = u.input + u.output;
    return total ? `This chat: ${count(total)} tokens (${count(u.input)} in, ${count(u.output)} out). Last prompt ${count(u.context)}.` : 'This chat: 0 tokens';
  }

  // ── DOM ──────────────────────────────────────────────────────────────────
  function el(tag, cls, content) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (content != null) e.textContent = content;
    return e;
  }

  function lqlBlock(query) {
    const root = el('section', 'dash lql'), copy = el('button', 'small', 'Copy LQL');
    copy.type = 'button';
    copy.onclick = () => navigator.clipboard.writeText(query).then(() => { copy.textContent = 'Copied'; });
    root.setAttribute('aria-label', 'LQL');
    root.append(el('h3', null, 'LQL'), el('pre', null, query), copy);
    return root;
  }

  function spans(parent, source) {
    for (const s of inline(source)) {
      parent.append(s.b ? el('strong', null, s.b) : s.i ? el('em', null, s.i) : s.code ? el('code', null, s.code) : document.createTextNode(s.t));
    }
    return parent;
  }

  function markdown(md) {
    const root = el('div', 'md');
    for (const b of blocks(md)) {
      if (b.type === 'h') root.append(spans(el(`h${Math.min(4, Math.max(3, b.level))}`), b.text));
      else if (b.type === 'p') root.append(spans(el('p'), b.text));
      else if (b.type === 'hr') root.append(el('hr'));
      else if (b.type === 'code') root.append(el('pre', null, b.text));
      else if (b.type === 'table') {
        const wrap = el('div', 'wide'), table = el('table');
        b.rows.forEach((r, n) => { const tr = table.insertRow(); r.forEach(c => tr.append(spans(el(n ? 'td' : 'th'), c))); });
        wrap.append(table); root.append(wrap);
      } else { const list = el(b.type); b.items.forEach(i => list.append(spans(el('li'), i))); root.append(list); }
    }
    return root;
  }

  function widget(t, output, title, subtitle) {
    const root = el('section', 'dash'), meta = metadata(output), dist = distributions(t);
    root.setAttribute('aria-label', title);
    root.append(el('h3', null, title), el('p', 'sub', subtitle));

    const tiles = el('div', 'tiles');
    const tile = (label, value) => { const d = el('div', 'tile'); d.append(el('span', null, label), el('b', null, value)); tiles.append(d); };
    tile('Rows', t.rows.length); tile('Columns', t.columns.length);
    if (meta.total != null) tile('Total available', meta.total);
    if (meta.range) tile('Time range', meta.range);
    root.append(tiles);

    alerts(t, output).forEach(a => { const n = el('div', 'alert', a); n.setAttribute('role', 'status'); root.append(n); });

    const panels = el('div', 'panels');
    dist.forEach(d => {
      const p = el('div', 'panel'); p.append(el('h4', null, d.column));
      d.items.slice(0, 8).forEach(([value, n]) => {
        const row = el('div', 'bar'), fill = el('i');
        fill.style.width = `${Math.max(2, 100 * n / t.rows.length)}%`;
        row.title = value;
        row.append(el('span', null, value), el('em', null, `${n} · ${Math.round(100 * n / t.rows.length)}%`), fill);
        p.append(row);
      });
      if (d.items.length > 8) p.append(el('small', null, `+ ${d.items.length - 8} more values`));
      panels.append(p);
    });
    if (dist.length) root.append(panels);

    const controls = el('div', 'controls'), search = el('input'), count = el('small'), filters = {};
    search.type = 'search'; search.placeholder = 'Search rows…'; search.setAttribute('aria-label', 'Search rows');
    controls.append(search);
    dist.forEach(d => {
      const s = el('select'); s.setAttribute('aria-label', `Filter by ${d.column}`);
      s.append(new Option(`All ${d.column}`, ''), ...d.items.map(([v]) => new Option(v.slice(0, 60), v)));
      s.onchange = () => { filters[d.index] = s.value; draw(); };
      controls.append(s);
    });
    controls.append(count);

    const scroll = el('div', 'scroll'), table = el('table'), head = table.createTHead().insertRow(), body = table.createTBody();
    scroll.tabIndex = 0;
    t.columns.forEach(c => { const th = el('th', null, c); th.scope = 'col'; head.append(th); });
    function draw() {
      const rows = filterRows(t.rows, search.value, filters);
      count.textContent = `${rows.length} of ${t.rows.length} rows`;
      body.replaceChildren(...rows.map(r => {
        const tr = el('tr');
        r.forEach(c => {
          const td = el('td');
          if (c.length > 140) { const d = el('details'); d.append(el('summary', null, c.slice(0, 100) + '…'), el('div', null, c)); td.append(d); }
          else if (/^(critical|high|medium|low|info)$/i.test(c)) td.append(el('span', 'badge ' + c.toLowerCase(), c));
          else td.textContent = c;
          tr.append(td);
        });
        return tr;
      }));
    }
    search.oninput = draw;
    scroll.append(table); root.append(controls, scroll); draw();
    return root;
  }

  Object.assign(exports, { datasets, distributions, metadata, alerts, filterRows, formatLql, usedLql, segments, answer, frameworkMenu, scanProgress, blocks, inline, toolLabel, stepSummary, markdown, lqlBlock, answerTokens, chatTokens, wantsHelp, widget });
})(typeof module !== 'undefined' ? module.exports : (window.Dash = {}));
