/* straylogon story — puts the leads that look like one person's work in one place, in the order they happened. Two leads
 * belong together when they share a source, an account that got in, a network in the cloud, a cracked service account, or a
 * server that one reached and the next came from. Each link keeps its reason, so it can be argued with. No DOM.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const { RULES, MEDIUM } = root.StraylogonRules || require('./rules.js');
  const Entra = root.StraylogonEntra || require('./entra.js');
  const SHARED = 5;                                         // a source this many accounts use as a matter of course is shared, and so is an account with this many sources
  const SOON = 2 * 86400, CROWD = 3;                        // a server that was reached says who came from it next only for a while, and only if few leads reached it
  const READABLE = 30;                                      // nobody reads a story longer than this: past it, only the stronger links count
  const APART = 7 * 86400;                                  // further apart than this, sharing a name says little
  const MOST = 2000;                                        // every lead is compared with every other, so only the worst this many
  const isIP = (p) => /^[\d.]+$|^[0-9a-f:]+:[0-9a-f:]*$/i.test(p), net = (p) => (p.includes(':') ? p.split(':').slice(0, 4).join(':') + '::/64' : p.slice(0, p.lastIndexOf('.')) + '.0/24');

  // One burst can touch a hundred paths. It's one lead, named by its worst path; what belongs to no burst is one lead for
  // each account and source. convs: the view's paths. -> [{ f: finding or -1, convs, score, top }], worst first
  function leads(convs, J) {
    const by = new Map();
    for (const c of convs) {
      const s = J.score[c.i];
      if (s < 10) continue;
      let g = null; for (const x of J.tags[c.i]) if (x.f >= 0 && (!g || x.points > g.points)) g = x;
      const k = g ? 'f' + g.f : 'p' + c.src + '\n' + c.user;     // with no burst to share, one source and account are one lead
      let l = by.get(k);
      if (!l) by.set(k, l = { f: g ? g.f : -1, convs: [], score: 0, top: c });
      l.convs.push(c);
      if (s > l.score) { l.score = s; l.top = c; }
    }
    return Array.from(by.values()).sort((a, b) => b.score - a.score || b.convs.length - a.convs.length || a.top.first - b.top.first);
  }

  // what a lead is about: when, from where, who, and who got in
  function facts(l, L, J) {
    const x = { l, t0: Infinity, t1: -Infinity, srcs: new Set(), users: new Set(), svcs: new Set(), in: new Set(), right: new Set(), took: new Set(), cloud: false, rule: null };
    let best = -1; const main = Math.min(MEDIUM, l.score);
    for (const c of l.convs) {
      if (J.score[c.i] >= main) { x.srcs.add(c.src); x.svcs.add(c.svc); }   // a burst can take in the account's usual place, which isn't where this came from
      x.users.add(c.user); if (L.svcType[L.convSvc[c.i]] === 5) x.cloud = true;
      for (const g of J.tags[c.i]) {
        if (RULES[g.id].context) continue;
        for (const t of g.at) { if (t < x.t0) x.t0 = t; if (t > x.t1) x.t1 = t; }
        if (g.id === 'asrep-roast') x.took.add(c.user); else if (/-hit$/.test(g.id)) (g.d && g.d.mfa ? x.right : x.in).add(c.user);
        const p = g.f === l.f && l.f >= 0 && J.findings[l.f].rule === g.id ? 1000 : g.id === 'odd-hours' ? g.points / 2 : g.points; if (p > best) { best = p; x.rule = g.id; }
      }
    }
    for (const u of x.took) x.in.delete(u);                 // a ticket given out with no password asked for isn't a way in, only something to crack
    const f = l.f >= 0 ? J.findings[l.f] : null; if (f) { x.rule = f.rule; x.d = f.d; if (f.t0 < x.t0) x.t0 = f.t0; if (f.t1 > x.t1) x.t1 = f.t1; }
    x.roasted = new Set(f && f.rule === 'kerberoast' ? Array.from(f.d.services, (s) => L.places[s]) : []);
    x.who = x.users.size === 1 ? Array.from(x.users)[0] : null; x.net = x.cloud ? new Set(Array.from(x.srcs).filter(isIP).map(net)) : new Set();
    return x;
  }

  // Who uses what as a matter of course, from the paths with nothing against them. Everybody meets on a terminal server, and
  // a shared account turns up everywhere, so neither says two leads are one person's work.
  function usual(L, J) {
    const on = new Map(), at = new Map(), pair = new Set(), put = (m, k, v) => { let s = m.get(k); if (!s) m.set(k, s = new Set()); s.add(v); };
    const days = new Map(), bad = new Set(), name = (c) => L.places[L.convSrc[c]] + '\n' + L.accounts[L.convUser[c]], n = J.score.length, span = L.n ? (L.t[L.n - 1] - L.t[0]) / 86400 : 0, need = span < 3 ? 1 : 3;      // on three days, where the log is long enough to say
    for (let c = 0; c < n; c++) if (J.score[c] >= MEDIUM) bad.add(name(c));
    for (let c = 0; c < n; c++) if (J.score[c] < 10 && !bad.has(name(c)) && !L.isMachine[L.convUser[c]] && !L.isSystem[L.convUser[c]]) {   // Windows' own accounts are on every machine, which makes none of them shared
      const k = name(c); for (let r = L.start[c]; r < (c + 1 < n ? L.start[c + 1] : L.rows.length); r++) put(days, k, Math.floor(L.t[L.rows[r]] / 86400)); }
    for (const [k, d] of days) if (d.size >= need) { const [s, u] = k.split('\n'); put(on, s, u); put(at, u, s); pair.add(k); }
    const many = (m, k) => { const s = m.get(k); return !!s && s.size >= SHARED; };
    return { source: (s) => many(on, s), account: (u) => many(at, u), pair: (s, u) => pair.has(s + '\n' + u) };
  }

  // why b goes with a, which came first; null when nothing says so. w: { servers, usual, reached: leads that reached a server }
  function link(a, b, w) {
    if (b.t0 - a.t1 > APART) return null;
    for (const s of b.srcs) if (s !== '(unknown)' && a.srcs.has(s) && (!w.usual.source(s) || (a.who && a.who === b.who))) return { kind: 'src', name: s, says: 'from ' + s + ' as well' };
    if (b.who && b.who !== '(no name)') {
      if (a.who === b.who && !w.usual.account(b.who)) return { kind: 'user', name: b.who, says: 'the same account, ' + b.who };
      if (a.in.has(b.who)) return { kind: 'user', name: b.who, says: b.who + ' had just been got into' };
      if (a.right.has(b.who)) return { kind: 'user', name: b.who, says: b.who + '\'s password had just been found' };
      if (a.took.has(b.who)) return { kind: 'roasted', name: b.who, says: 'a ticket to crack ' + b.who + '\'s password with had just been taken' };
      if (a.roasted.has(b.who)) return { kind: 'roasted', name: b.who, says: b.who + ' is one of the service accounts whose tickets were taken' };
    }
    if (a.in.size === 0 || a.who) if (b.t0 - a.t1 <= SOON) for (const s of b.srcs) if (a.svcs.has(s) && w.servers.has(s) && w.reached.get(s) <= CROWD && !(b.who && w.usual.pair(s, b.who)) && a.rule !== 'spray' && a.rule !== 'user-enum' && a.rule !== 'guessing') return { kind: 'hop', name: s, says: s + ' had just been reached' };
    for (const n of b.net) if (a.net.has(n)) return { kind: 'net', name: n, says: 'from the same network, ' + n };
    return null;
  }

  const list = (s, most) => { const l = Array.from(s), n = most || 3; return l.length <= n ? (l.length > 1 ? l.slice(0, -1).join(', ') + ' and ' + l[l.length - 1] : l[0] || '') : l.slice(0, n - 1).join(', ') + ' and ' + (l.length - n + 1) + ' others'; };
  // the computers of a chain, in the order they were reached
  const places = (route) => { const l = new Set(); for (const [s, , v] of route) { l.add(s); l.add(v); } return Array.from(l); };
  // one lead as something that happened
  function tell(x) {
    const who = x.who || x.users.size + ' accounts', d = x.d || {}, n = (v, one) => v + ' ' + one + (v === 1 ? '' : /s$/.test(one) ? 'es' : 's');
    const s = {
      'user-enum': () => 'tried ' + n(d.accounts.size, 'account name') + ' that don\'t exist', spray: () => 'tried passwords on ' + n(d.accounts.size, 'account'), 'spray-wide': () => 'tried passwords on ' + n(d.accounts.size, 'account') + ' from ' + n(d.from.size, 'address'),
      guessing: () => n(d.n, 'wrong password') + ' for ' + who, kerberoast: () => who + ' asked for tickets to ' + n(d.services.size, 'service account'), 'asrep-roast': () => who + ' signed in with no pre-authentication',
      'fan-out': () => (x.who || 'it') + ' reached ' + n(d.servers.size, 'server'), sweep: () => who + ' reached ' + n(d.servers.size, 'server') + ' in seconds',
      'mfa-push': () => 'MFA prompts to ' + who + ' were turned down ' + d.n + ' times', 'mfa-probe': () => 'was stopped as ' + who + ', then tried ' + n(d.apps, 'app'), 'device-code': () => 'signed in as ' + who + ' with a device code', 'session-moved': () => who + '\'s session was used here too',
      'stepping-stone': () => 'went from ' + d.route[0][0] + ' to ' + list(places(d.route).slice(1)) + ', one computer to the next, as ' + list(new Set(d.route.map((r) => r[1]))), 'bad-company': () => n(d.accounts.size, 'account') + ' new to this machine did something quietly',
      sideways: () => who + ' signed in to somebody else\'s computer', borrowed: () => who + ' was used from somebody else\'s computer',
      'many-accounts': () => n(d.accounts.size, 'account') + ' signed in from here for the first time, one after another', 'new-machine': () => who + ' signed in from here for the first time', 'ntlm-switch': () => who + ' used NTLM instead of Kerberos', 'two-places': () => who + ' was used here while still busy on its usual machine', 'many-places': () => who + ' was used from ' + n(d.places.size, 'machine') + ' at once', 'odd-hours': () => who + ' signed in at an hour it never keeps', surge: () => who + ' signed in to one server far more than usual', 'logon-type': () => who + ' used remote desktop, which it never had', 'dc-remote': () => who + ' opened a remote desktop on a domain controller', 'new-account': () => who + ' appeared for the first time', 'woke-up': () => who + ' came back after weeks of quiet', 'service-by-hand': () => who + ' is a service account, and was used by hand', 'service-at-desk': () => who + ' is a service account, and was used from somebody\'s computer', automated: () => who + ' was started by Windows for the first time', stranger: () => who + ' signed in from a computer that isn\'t in the domain', 'piling-up': () => who + ' signed in ' + Array.from(d.kinds).join(', '),
      'rc4-change': () => who + ' got an RC4 ticket where AES is normal', 'entra-risk': () => 'Entra ID called ' + who + '\'s sign-in risky',
    }[x.rule];
    return (s ? s() : who + ': ' + RULES[x.rule].name.toLowerCase()) + (x.in.size ? ', then got in' + (x.who && x.in.has(x.who) ? '' : ' as ' + list(x.in)) : '') + (x.right.size ? (x.in.size ? ' and' : ', and') + ' had the right password for ' + list(x.right) : '') + (x.took.size && x.rule !== 'asrep-roast' ? ', and took a ticket to crack for ' + list(x.took) : '');
  }

  // -> { stories: [{ key, score, from, t0, t1, steps: [{ lead, t0, t1, says, why }], convs }], rest: leads in none }
  function stories(all, L, J, min) {
    const servers = new Set(); L.places.forEach((p, i) => { if (L.svcType[i] === 1 && !L.dcs.includes(i)) servers.add(p); });   // controllers are where everyone goes, so meeting there says nothing
    const big = all.filter((l) => l.score >= (min === undefined ? MEDIUM : min)).slice(0, MOST).map((l) => facts(l, L, J)).sort((a, b) => a.t0 - b.t0 || b.l.score - a.l.score);
    const reached = new Map(); for (const x of big) for (const s of x.svcs) reached.set(s, (reached.get(s) || 0) + 1);
    const w = { servers, reached, usual: usual(L, J) };
    // what's left out, from the weakest link up, when a story gets too long to read
    const drop = [[], ['hop', 'net'], ['hop', 'net', 'user']];
    const group = (xs, step) => {
      const up = xs.map((_, i) => i), top = (i) => { while (up[i] !== i) i = up[i] = up[up[i]]; return i; }, why = xs.map(() => null), g = new Map(), no = new Set(drop[step]);
      for (let j = 1; j < xs.length; j++) for (let i = j - 1; i >= 0; i--) {
        if (why[j] && top(i) === top(j)) continue;
        const y = link(xs[i], xs[j], w); if (!y || no.has(y.kind)) continue;
        if (!why[j]) why[j] = y; up[top(j)] = top(i);
      }
      xs.forEach((x, i) => { const r = top(i); if (!g.has(r)) g.set(r, []); g.get(r).push([x, why[i]]); });
      return Array.from(g.values()).flatMap((l) => (l.length > READABLE && step + 1 < drop.length ? group(l.map(([x]) => x), step + 1) : [l]));
    };
    const out = [], used = new Set();
    for (const g of group(big, 0)) {
      if (g.length < 2) continue;
      const from = []; for (const [x] of g) { const nets = new Set(x.net), s = nets.size === 1 && x.srcs.size > 1 ? nets : x.srcs.size > 3 ? [x.srcs.size + ' sources'] : x.srcs; for (const v of s) if (!from.includes(v) && !(isIP(v) && from.includes(net(v)))) from.push(v); }
      for (const [x] of g) used.add(x.l);
      out.push({ key: g[0][0].l.top.key, score: Math.max(...g.map(([x]) => x.l.score)), from, t0: Math.min(...g.map(([x]) => x.t0)), t1: Math.max(...g.map(([x]) => x.t1)), steps: g.map(([x, y]) => ({ lead: x.l, t0: x.t0, t1: x.t1, says: tell(x), why: y ? y.says : '', srcs: Array.from(x.srcs) })), convs: Array.from(new Set(g.flatMap(([x]) => x.l.convs))) });
    }
    out.sort((a, b) => b.score - a.score || b.steps.length - a.steps.length || a.t0 - b.t0);
    return { stories: out, rest: all.filter((l) => !used.has(l)) };
  }

  const api = { leads, stories, tell, facts, link, usual, places, APART };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonStory = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
