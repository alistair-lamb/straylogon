/* straylogon session — the files that are open. Each is read once and kept apart, so one can be added later, taken away or
 * given another time zone, and everything is merged and scored again as if it had all been opened together. Also writes the
 * merged events out as one file. No DOM: runs in the page's worker, and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const F = root.StraylogonFields || require('./fields.js');
  const Collect = root.StraylogonCollect || require('./collect.js');
  const Readers = root.StraylogonReaders || require('./readers.js');

  const ZONES = ['UTC', 'America/Los_Angeles', 'America/Phoenix', 'America/Denver', 'America/Chicago', 'America/New_York', 'America/Halifax', 'America/Sao_Paulo', 'Europe/London', 'Europe/Paris', 'Europe/Athens', 'Europe/Moscow', 'Asia/Dubai', 'Asia/Karachi', 'Asia/Kolkata', 'Asia/Bangkok', 'Asia/Singapore', 'Asia/Tokyo', 'Australia/Brisbane', 'Australia/Sydney', 'Pacific/Auckland'];
  const shortName = (h) => (/^[\d.:]+$/.test(h) ? h : h.split('.')[0]);

  function create() {
    let open = [], next = 1, trouble = [];

    // opt: { names }. onProgress(fraction, records). -> [{ name, message, denied }] for files that couldn't be read
    async function add(files, opt, onProgress) {
      files = Array.from(files);
      const total = files.reduce((s, f) => s + f.size, 0) || 1, errors = [];
      let before = 0, records = 0;
      for (const file of files) {
        const r = await Readers.read(file, opt, onProgress && ((at, n) => onProgress((before + at) / total, records + n)));
        before += file.size; records += r.stats.records;
        if (r.error) errors.push({ name: r.name, message: r.error, denied: r.denied });
        if (r.part.n || r.part.priv.t.length || !r.error) open.push({ id: next++, name: r.name, size: r.size, format: r.format, stats: r.stats, part: r.part, zone: null });
      }
      trouble = errors;
      return errors;
    }
    const remove = (id) => { open = open.filter((f) => f.id !== id); };
    const setZone = (id, zone) => { const f = open.find((x) => x.id === id); if (f) f.zone = zone; };

    // What zone was a file with no zones written in? If some of its records are also in a file whose times are known, the
    // difference says. -> { zone, matches } or null. here: this computer's own zone, tried first.
    function guessZone(f, here) {
      const p = f.part, mine = new Map(), t = p.cols.t, rec = p.cols.rec, names = p.hosts.map(shortName);
      const step = Math.max(1, Math.floor(p.n / 40000));
      for (let i = 0; i < p.n; i += step) if (rec[i] && p.cols.bare[i]) mine.set(names[p.cols.host[i]] + '|' + rec[i] + '|' + p.cols.id[i], t[i]);
      if (!mine.size) return null;
      const pairs = [];
      for (const g of open) {
        if (g === f || (g.part.bare && !g.zone)) continue;
        const q = g.part, theirs = q.hosts.map(shortName), shift = g.zone ? F.zoneShift(g.zone) : null;
        for (let i = 0; i < q.n && pairs.length < 4000; i++) { if (!q.cols.rec[i]) continue; const x = mine.get(theirs[q.cols.host[i]] + '|' + q.cols.rec[i] + '|' + q.cols.id[i]); if (x !== undefined) { const u = shift && q.cols.bare[i] ? shift(q.cols.t[i]) : q.cols.t[i], d = x - u, r = Math.round(d / 900) * 900; if (Math.abs(d - r) <= 1.01 && Math.abs(r) <= 14 * 3600) pairs.push([x, u, r]); } }
      }
      if (pairs.length < 3) return null;
      const fits = (zone) => { let s; try { s = F.zoneShift(zone) || ((v) => v); } catch (e) { return false; } return pairs.filter(([x, u]) => Math.abs(s(x) - u) <= 1.01).length >= pairs.length * 0.9; };
      const found = [here].concat(ZONES).find((z) => z && fits(z));
      if (found) return { zone: found, matches: pairs.length };
      const r = pairs[pairs.length >> 1][2], o = Math.abs(r), fixed = 'UTC' + (r < 0 ? '-' : '+') + String(Math.floor(o / 3600)).padStart(2, '0') + ':' + String(o % 3600 / 60).padStart(2, '0');
      return fits(fixed) ? { zone: fixed, matches: pairs.length } : null;
    }

    // what the page lists and asks about. t0 and t1 are as the file wrote them until its zone is known
    const files = (here) => open.map((f) => {
      const p = f.part, shift = f.zone ? F.zoneShift(f.zone) : null, at = (t) => (shift && p.bare && Number.isFinite(t) ? shift(t) : t);
      const by = new Map(); for (let i = 0; i < p.n; i++) by.set(p.cols.host[i], (by.get(p.cols.host[i]) || 0) + 1);
      return { id: f.id, name: f.name, size: f.size, format: f.format, n: p.n, other: f.stats.other, bad: f.stats.bad, bare: p.bare > 0, zone: f.zone, t0: at(p.t0), t1: at(p.t1), w0: p.t0, w1: p.t1,
        hosts: Array.from(by).sort((a, b) => b[1] - a[1]).map(([h]) => p.hosts[h]), guess: here !== undefined && p.bare && !f.zone ? guessZone(f, here) : null };
    });

    // the collector with every open file in it, in an order that doesn't depend on which was opened first
    function gather() {
      const c = Collect.create();
      const l = open.map((f) => { const shift = f.zone ? F.zoneShift(f.zone) : null; return { f, shift, t: f.part.bare && shift ? shift(f.part.t0) : f.part.t0, h: f.part.hosts[0] || '' }; });
      l.sort((a, b) => a.t - b.t || (a.h < b.h ? -1 : a.h > b.h ? 1 : 0) || a.f.part.n - b.f.part.n || (a.f.format < b.f.format ? -1 : 1));
      for (const x of l) c.take(x.f.part, x.f.id, x.shift);
      return c;
    }
    // opt.alias: services that go by two names, see collect.js
    function merge(opt) {
      const log = gather().finish(opt);
      const all = { records: 0, other: 0, bad: 0, expected: 0, got: 0, badChunks: 0, ap: 0, noTime: 0, bytes: 0, errors: trouble, bareTime: false, files: [] };
      for (const f of open) {
        for (const k of ['records', 'other', 'bad', 'expected', 'got', 'badChunks', 'ap', 'noTime']) all[k] += f.stats[k];
        all.bytes += f.size;
        if (f.part.bare && !f.zone) all.bareTime = true;
        all.files.push({ id: f.id, name: f.name, size: f.size, format: f.format, n: f.part.n, dup: log.notes.dupOf[f.id] || 0, zone: f.zone, bare: f.part.bare > 0, ...f.stats });
      }
      all.missing = Math.max(0, all.expected - all.got);
      return { log, stats: all };
    }

    // Everything as JSON lines, in UTC, under Windows' own field names, each saying which file it came from. This page
    // opens it like any other log. push(text) is given a few thousand lines at a time. -> how many events
    const stamp = (t) => { const s = Math.floor(t), us = Math.round((t - s) * 1e6), x = new Date((us === 1e6 ? s + 1 : s) * 1000).toISOString().slice(0, 19); return x + '.' + String(us % 1e6).padStart(6, '0') + 'Z'; };
    function save(push) {
      const names = new Map(open.map((f) => [f.id, f.name]));
      let buf = [];
      const n = gather().spell((e) => {
        buf.push(JSON.stringify({ TimeCreated: stamp(e.t), EventID: e.id, Computer: e.host, EventRecordID: e.rec || undefined, ...e.f, entra: e.cloud, straylogon: { file: names.get(e.file), zeek: e.zeek || undefined, ap: e.ap || undefined, failed: e.fail || undefined } }));
        if (buf.length === 4000) { push(buf.join('\n') + '\n'); buf = []; }
      });
      if (buf.length) push(buf.join('\n') + '\n');
      return n;
    }
    return { add, remove, setZone, files, merge, save, clear() { open = []; }, get size() { return open.length; } };
  }

  const api = { create, ZONES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonSession = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
