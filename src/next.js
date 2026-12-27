/* straylogon next — what a lead's accounts and machines did afterwards. The later steps of a break-in often score too
 * little to be leads: an administrator's account on a path it takes every day, a file share read once. Here they're
 * followed in time from the lead: which account it was, which machine it came from or reached, and what those did next
 * that was odd or hadn't been seen before. It changes no score, and says for each step why it's listed. No DOM.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const { RULES } = root.StraylogonRules || require('./rules.js');
  const { KIND, FLAG } = root.StraylogonCollect || require('./collect.js');
  const Story = root.StraylogonStory || require('./story.js');
  const DAY = 86400;
  const LONG = 3 * DAY;                                     // how long after being reached a machine or an account is followed
  const HOPS = 3;                                           // and how far from the lead: past the first step only from what was odd as well as new
  const MOST = 60;                                          // steps; past that it says little
  const WIDE = 5, CROWD = 20;                               // a lead that reached more machines than that, or used more accounts, says little about any one of them
  const GUESS = new Set(['spray', 'spray-wide', 'user-enum', 'guessing', 'mfa-push', 'mfa-probe']);      // the accounts tried aren't the intruder's until one gets in

  // Every path that could be a step, by its source and by its account. at: the times it did something odd, or was new
  function index(L, J) {
    const bySrc = new Map(), byUser = new Map(), put = (m, k, x) => { const l = m.get(k); if (l) l.push(x); else m.set(k, [x]); }, usual = Story.usual(L, J), t0 = L.n ? L.t[0] : 0;
    for (let c = 0; c < L.convSrc.length; c++) {
      const u = L.convUser[c], s = L.convSrc[c];
      if (L.isMachine[u] || L.isSystem[u] || L.accounts[u] === '(no name)' || L.places[s] === '(unknown)') continue;
      const first = L.t[L.rows[L.start[c]]], odd = [];
      for (const g of J.tags[c]) if (!RULES[g.id].context) for (const t of g.at) odd.push([t, g]);
      const x = { c, src: L.places[s], user: L.accounts[u], svc: L.places[L.convSvc[c]], type: L.svcType[L.convSvc[c]], first, odd: odd.sort((a, b) => a[0] - b[0] || b[1].points - a[1].points), known: first - t0 >= 3 * DAY };
      put(bySrc, x.src, x); put(byUser, x.user, x);
    }
    return { L, J, bySrc, byUser, usual };
  }
  // when a path first worked, at t or later
  function worked(L, c, t) { for (let r = L.start[c]; r < L.start[c + 1]; r++) { const i = L.rows[r]; if (L.t[i] >= t && !(L.flags[i] & FLAG.FAIL)) return L.t[i]; } return -1; }

  // leads: the ones to start from, whose own paths aren't steps -> { steps: [{ x: the path, at, tag or null, new, why, hop }], more }
  function after(ix, leads) {
    const { L, J } = ix, own = new Set(leads.flatMap((l) => l.convs.map((c) => c.i))), pairs = new Set(leads.flatMap((l) => l.convs.map((c) => c.src + '\n' + c.user))), listed = new Map(), taken = new Map(), steps = [], queue = [];
    // k: 'a' + account, 'm' + machine, or 'p' + machine + account where so many share the machine that only the account says something
    const take = (k, since, why, hop) => {
      const had = taken.get(k) || [], till = since + LONG;
      if (had.includes(since)) return;           // a later lead starts the days again
      had.push(since); taken.set(k, had);
      const [s, u] = k.slice(1).split('\n'), l = k[0] === 'a' ? ix.byUser.get(s) : k[0] === 'm' ? ix.bySrc.get(s) : (ix.bySrc.get(s) || []).filter((x) => x.user === u);
      for (const x of l || []) {
        if (own.has(x.c)) continue;
        const o = x.odd.find(([t]) => t >= since && t <= till), isNew = x.first >= since && x.first <= till;
        if (!o && (x.type === 3 || x.type === 4) && pairs.has(x.src + '\n' + x.user)) continue;      // the password check or the ticket behind the lead itself
        if (o || isNew) queue.push({ x, did: o ? o[0] : x.first, at: isNew && !(o && o[0] < x.first) ? x.first : o[0], tag: o ? o[1] : null, isNew, k, why, hop: hop + 1 });
      }
    };
    const machine = (name, user, since, why, hop) => { if (name !== '(unknown)') take(ix.usual.source(name) ? 'p' + name + '\n' + user : 'm' + name, since, why, hop); };
    for (const l of leads) {
      const f = Story.facts(l, L, J); if (!(f.t0 < Infinity)) continue;
      const guess = GUESS.has(f.rule), got = new Set([...f.in, ...f.right]), who = guess ? got : f.users;
      for (const s of f.srcs) for (const u of ix.usual.source(s) ? who : ['']) machine(s, u, f.t0, 'the same machine', 0);
      if (who.size <= CROWD) for (const u of who) if (u !== '(no name)') take('a' + u, f.t0, 'the same account', 0);
      for (const u of f.took) take('a' + u, f.t0, 'a ticket to crack ' + u + '\'s password with had been taken', 0);
      for (const u of f.roasted) take('a' + u, f.t0, u + '\'s ticket had been taken', 0);
      const to = l.convs.filter((c) => L.svcType[L.convSvc[c.i]] === 1 && c.svc !== c.src && (!guess || got.has(c.user)));
      if (new Set(to.map((c) => c.svc)).size <= WIDE) for (const c of to) { const t = worked(L, c.i, f.t0); if (t >= 0) machine(c.svc, c.user, t, c.svc + ' had been reached from ' + c.src, 0); }
    }
    while (queue.length) {
      let b = 0; for (let i = 1; i < queue.length; i++) if (queue[i].at < queue[b].at) b = i;      // the earliest first, so nothing is followed before it was reached
      const q = queue[b]; queue[b] = queue[queue.length - 1]; queue.pop();
      const { x, hop } = q, odd = !!q.tag && q.tag.points >= 10, s = listed.get(x.c);
      if (s && (s.odd || !odd)) continue;                                                // new at first, and odd later: followed from then on
      if (s) { s.odd = odd; s.step.tag = q.tag; s.step.did = q.did; } else {
        if (steps.length >= MOST) return { steps, more: true };
        const step = { x, at: q.at, did: q.did, tag: q.tag, isNew: q.isNew, why: q.why, hop };
        listed.set(x.c, { odd, step }); steps.push(step);
      }
      if (hop >= HOPS || !odd) continue;
      const t = worked(L, x.c, q.at); if (t < 0) continue;
      if (q.k[0] !== 'a' && !ix.usual.account(x.user)) take('a' + x.user, t, x.user + ' had been used from ' + x.src, hop);
      if (q.k[0] === 'a') machine(x.src, x.user, t, x.user + ' had turned up on ' + x.src, hop);
      if (x.type === 1 && x.svc !== x.src) machine(x.svc, x.user, t, x.svc + ' had been reached from ' + x.src, hop);
    }
    return { steps, more: false };
  }
  // The steps as rows, one for each account on each machine, in the order they began. show: how many to list first; those
  // are the oddest and nearest ones, and the rest are marked late.
  // at: when it did what its tag says, and svcs has that target first.
  // -> [{ src, user, svcs, at, score, tag, isNew, failed, why, steps, late }]
  function rows(ix, steps, show) {
    const { L, J } = ix, by = new Map();
    for (const s of steps) {
      const k = s.x.src + '\n' + s.x.user; let r = by.get(k);
      if (!r) by.set(k, r = { src: s.x.src, user: s.x.user, at: s.at, score: 0, tag: null, isNew: false, failed: true, why: s.why, hop: s.hop, steps: [] });
      r.steps.push(s); r.score = Math.max(r.score, J.score[s.x.c]); r.isNew = r.isNew || s.isNew; r.hop = Math.min(r.hop, s.hop);
      if (s.tag && (!r.tag || s.tag.points > r.tag.points)) { r.tag = s.tag; r.at = s.did; r.top = s.x.svc; }
      if (r.failed && worked(L, s.x.c, s.at) >= 0) r.failed = false;
    }
    const l = Array.from(by.values()).sort((a, b) => a.at - b.at);
    // where to: signing in to the domain, or a check that names no server, only when there is nothing better to say
    for (const r of l) { const to = r.steps.filter((s) => s.x.type !== 3 && s.x.type !== 4); r.svcs = Array.from(new Set((to.length ? to : r.steps).map((s) => s.x.svc))); if (r.svcs.includes(r.top)) r.svcs.sort((a, b) => (b === r.top) - (a === r.top)); }
    const odd = (r) => (r.tag ? r.tag.points : 0);
    l.slice().sort((a, b) => (odd(b) >= 10) - (odd(a) >= 10) || a.hop - b.hop || odd(b) - odd(a) || a.at - b.at).forEach((r, i) => { r.late = i >= show; });
    return l;
  }
  const api = { index, after, rows, LONG, HOPS, MOST };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonNext = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
