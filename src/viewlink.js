/* straylogon view links — puts the view into the part of a link after #, which browsers never send to a server, and reads
 * it back. Sign-in logs are full of real names, so a link carries none: a name that got into the filter by a click, and
 * every name in the graph's trail, is written as its number in this log's own list (user:@17), which means nothing
 * without the log. Only what was typed goes in as typed, and the page says so when the link is copied.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const FE = root.StraylogonFilterEdit || require('./filteredit.js');
  const CHOICES = { metric: ['signins', 'failures'], scale: ['linear', 'sqrt', 'log'], colorBy: ['score', 'src', 'user'] };
  const NAMED = { user: 'accounts', src: 'places', svc: 'places', dc: 'places' };

  // names: { accounts: [...], places: [...] }, each sorted, the same for anyone who loads the same log.
  // clicked: Set of "field:value" that clicks wrote. -> { q, typed: [names that stay readable] }
  function hideNames(q, names, clicked) {
    const typed = [];
    const out = FE.terms(q).map((t) => {
      if (!t.field) { if (!/[<>=]/.test(t.text)) typed.push(t.text.replace(/^[!-]/, '').replace(/"/g, '')); return t.text; }
      if (t.field === 'log') typed.push(...t.vals);
      if (!NAMED[t.field]) return t.text;
      let changed = false;
      const vals = t.vals.map((v) => {
        const i = clicked.has(t.field + ':' + v) ? names[NAMED[t.field]].indexOf(v) : -1;
        if (i < 0) { if (!(t.field === 'dc' && v === 'none')) typed.push(v); return v; }
        changed = true;
        return '@' + i;
      });
      return changed ? (t.neg ? '!' : '') + t.field + ':' + (/\s/.test(vals.join(',')) ? '"' + vals.join(',') + '"' : vals.join(',')) : t.text;
    });
    return { q: out.join(' '), typed: Array.from(new Set(typed)) };
  }
  // -> { q, clicked: ["field:value"], lost: true if a number has no name in this log }
  function showNames(q, names) {
    const clicked = []; let lost = false;
    const out = FE.terms(q).map((t) => {
      if (!t.field || !NAMED[t.field] || !t.vals.some((v) => /^@\d+$/.test(v))) return t.text;
      const vals = [];
      for (const v of t.vals) {
        const m = /^@(\d+)$/.exec(v), n = m ? names[NAMED[t.field]][+m[1]] : v;
        if (n === undefined) { lost = true; continue; }
        if (m) clicked.push(t.field + ':' + n);
        vals.push(n);
      }
      const s = vals.join(',');
      return vals.length ? (t.neg ? '!' : '') + t.field + ':' + (/\s/.test(s) ? '"' + s + '"' : s) : '';
    });
    return { q: out.filter(Boolean).join(' '), clicked, lost };
  }

  function encode(v) {
    const p = new URLSearchParams();
    if (v.query) p.set('q', v.query);
    for (const k of Object.keys(CHOICES)) if (v[k]) p.set(k, v[k]);
    if (v.win) p.set('t', v.win.map((x) => +x.toFixed(3)).join('-'));
    if (v.machine) p.set('machinery', '1');
    if (v.tgt) p.set('tgt', '1');
    if (v.odd === false) p.set('all', '1');
    if (v.view === 'map') p.set('view', 'map');
    if (v.view === 'map' && v.mapDC) p.set('dcs', '1');
    if (v.page > 1) p.set('page', String(v.page));
    if (v.trail && v.trail.length) p.set('graph', v.trail.join(','));   // a17: account number 17, m203: machine or service
    if (v.fp) p.set('fp', v.fp);
    return p.toString();
  }
  // Links come from other people, so nothing is taken on trust. Returns null if there is no view in it.
  function decode(hash) {
    const p = new URLSearchParams(String(hash || '').replace(/^#/, ''));
    const v = {};
    if (p.get('q')) v.query = p.get('q').slice(0, 2000);
    for (const [k, allowed] of Object.entries(CHOICES)) if (allowed.includes(p.get(k))) v[k] = p.get(k);
    const t = /^(\d{1,10}(?:\.\d{1,6})?)-(\d{1,10}(?:\.\d{1,6})?)$/.exec(p.get('t') || '');
    if (t && +t[2] > +t[1]) v.win = [+t[1], +t[2]];
    if (p.get('machinery') === '1') v.machine = true;
    if (p.get('tgt') === '1') v.tgt = true;
    if (p.get('all') === '1') v.odd = false;
    if (p.get('view') === 'map') { v.view = 'map'; if (p.get('dcs') === '1') v.mapDC = true; }
    if (/^[1-9]\d{0,4}$/.test(p.get('page') || '')) v.page = +p.get('page');
    const g = (p.get('graph') || '').split(',').filter((x) => /^[am]\d{1,8}$/.test(x)).slice(0, 20);
    if (g.length) v.trail = g;
    if (/^[0-9a-f]{8}$/.test(p.get('fp') || '')) v.fp = p.get('fp');
    return Object.keys(v).length ? v : null;
  }

  // Which log a view belongs to: how many events of each kind, the first and last times, how many accounts and places.
  // Counts and times only, so it says nothing about who is in it.
  function fingerprint(L) {
    const s = [L.n, L.t0.toFixed(3), L.t1.toFixed(3), L.accounts.length, L.places.length, ...Object.keys(L.counts).sort().map((k) => k + ':' + L.counts[k])].join('|');
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16).padStart(8, '0');
  }

  const api = { encode, decode, fingerprint, hideNames, showNames };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonViewLink = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
