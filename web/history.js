// Saved chats, kept in this browser's local storage. They hold questions and tool results, never keys.
(function (exports) {
  const KEY = 'chats', MAX = 20, OUTPUT = 50000;
  const upsert = (list, chat, max = MAX) => [chat, ...list.filter(c => c.id !== chat.id)].slice(0, max);

  function load(storage) {
    try {
      const list = JSON.parse(storage.getItem(KEY));
      return Array.isArray(list) ? list : [];
    } catch { return []; }
  }

  // Storage is limited, so the oldest chats give way.
  function persist(storage, list) {
    for (let kept = list; ; kept = kept.slice(0, -1)) {
      try { storage.setItem(KEY, JSON.stringify(kept)); return kept; } catch (e) { if (!kept.length) return kept; }
    }
  }

  // Earlier evidence must not follow a chat to another provider or FortiCNAPP account.
  const sameContext = (chat, provider, account) => chat.provider === provider && chat.account === account;

  function slim(item) {
    if (item.kind === 'step' && item.e.output.length > OUTPUT)
      return { ...item, e: { ...item.e, output: item.e.output.slice(0, OUTPUT) + '\n…(shortened in history)' } };
    if (item.kind === 'report') { const { sbom, ...d } = item.d; return { ...item, d }; }
    return item;
  }

  Object.assign(exports, { upsert, load, persist, sameContext, slim });
})(typeof module !== 'undefined' ? module.exports : (window.Chats = {}));
