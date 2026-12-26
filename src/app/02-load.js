  /* straylogon viewer: Reading logs (in a worker when the browser allows) and preparing them for the viewer.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ loading
  const busy = { ov: $('#busyOv'), t: $('#busyT'), p: $('#busyP'), bar: $('#busyBar') };
  function showBusy(title, text, frac) {
    busy.ov.classList.add('on');
    busy.t.textContent = title;
    busy.p.textContent = text;
    busy.bar.style.width = Math.round((frac || 0) * 100) + '%';
  }
  function hideBusy() { busy.ov.classList.remove('on'); }
  function toast(msg, ms) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('on');
    clearTimeout(toast.h);
    toast.h = setTimeout(() => t.classList.remove('on'), ms || 3200);
  }

  // The files stay parsed in a worker (or here, when the browser won't have one), so adding one, taking one away or giving
  // one another time zone doesn't read the rest again. Every change scores everything again.
  async function engineDo(session, op, x, onProg) {
    if (op === 'add') {
      const was = new Set(session.files().map((f) => f.id)), errors = await session.add(x.files, { names: x.names }, onProg), files = session.files(x.here);
      return { errors, files, added: files.filter((f) => !was.has(f.id)).map((f) => f.id) };
    }
    if (op === 'keep') { for (const f of session.files()) if (!x.ids.includes(f.id)) session.remove(f.id); return session.files(); }
    if (op === 'zones') { for (const [id, z] of x.zones) session.setZone(id, z); return session.files(); }
    if (op === 'build') {
      onProg(1, 0, 'Joining events and scoring');
      await new Promise((r) => setTimeout(r, 0));
      const { log, stats } = session.merge({ alias: x.alias }), J = StraylogonRules.judge(log, { expected: new Set(x.expected), state: x.state || undefined });
      J.state = null;
      return { log, stats, J, files: session.files() };
    }
    if (op === 'base') {                                    // an older log: only what's usual in it comes back, not its events
      const one = StraylogonSession.create(), errors = await one.add(x.files, { names: x.names }, onProg), { log } = one.merge({ alias: x.alias });
      if (!log.n) return { n: 0, errors };
      return { state: StraylogonRules.judge(log, { expected: new Set(x.expected), until: x.until }).state, errors, t0: log.t0, t1: log.t1, n: log.n };
    }
    if (op === 'save') {
      const parts = [], enc = new TextEncoder(); let held = [], size = 0;
      const pack = () => { if (held.length) parts.push(new Blob(held)); held = []; size = 0; };   // the browser can keep a Blob on disk
      const n = session.save((text) => { const b = enc.encode(text); held.push(b); size += b.length; if (size > 3e7) pack(); });
      pack();
      let blob = new Blob(parts, { type: 'application/x-ndjson' });
      if (x.gzip) blob = await new Response(blob.stream().pipeThrough(new CompressionStream('gzip'))).blob();
      return { blob, n };
    }
  }
  const engine = { w: null, here: null, starting: null, turn: Promise.resolve() };
  function startWorker() {
    const src = document.getElementById('straylogon-parser').textContent + '\nconst engineDo=' + engineDo.toString() + '\nconst session=StraylogonSession.create();' +
      '\nself.onmessage=async function(e){var m=e.data;if(m.ping){m.ping.arrayBuffer().then(function(){self.postMessage({type:"pong"})},function(){self.postMessage({type:"pong",blind:true})});return;}' +
      'try{var r=await engineDo(session,m.op,m.x,function(p,n,w){self.postMessage({type:"progress",p:p,n:n,w:w})});' +
      'var move=r&&r.log?Object.values(r.log).filter(function(x){return ArrayBuffer.isView(x)}).map(function(x){return x.buffer}):[];' +
      'self.postMessage({type:"done",r:r},Array.from(new Set(move)));}' +
      'catch(err){self.postMessage({type:"error",message:String(err&&err.message||err)})}};';
    return new Promise((res) => {
      let w;
      try { w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' }))); } catch (e) { res(null); return; }
      const no = setTimeout(() => { w.terminate(); res(null); }, 2000);
      w.onerror = (e) => { e.preventDefault(); clearTimeout(no); w.terminate(); res(null); };
      // Safari won't let a worker read anything from a page that was opened as a file, so have it try before relying on it
      w.onmessage = (e) => { clearTimeout(no); w.onerror = w.onmessage = null; if (e.data.blind) { w.terminate(); res(null); } else res(w); };
      w.postMessage({ ping: new Blob(['x']) });
    });
  }
  // One job at a time, in order. When the worker dies (out of memory, nearly always) what it held is gone, so say so.
  function run(op, x, onProg) {
    const job = async () => {
      if (!engine.w && !engine.here) { engine.w = await startWorker(); if (!engine.w) engine.here = StraylogonSession.create(); }
      const prog = onProg || (() => {});
      if (engine.here) { await new Promise((r) => setTimeout(r, 30)); return engineDo(engine.here, op, x, prog); }
      const w = engine.w;
      const r = await new Promise((res, rej) => {
        const lost = (why) => { w.terminate(); engine.w = null; const e = new Error(why); e.lost = true; rej(e); };
        w.onerror = (e) => { e.preventDefault(); lost('the reader stopped, most likely out of memory' + (e.message ? ' (' + e.message + ')' : '')); };
        w.onmessageerror = () => lost('the log is too big to pass to the page');
        w.onmessage = (e) => { const m = e.data; if (m.type === 'progress') prog(m.p, m.n, m.w); else if (m.type === 'done') res(m.r); else if (m.type === 'error') rej(new Error(m.message)); };
        w.postMessage({ op, x });
      });
      // some browsers won't let a worker read a file the page was given: read it here instead
      if (op === 'add' && !r.added.length && r.files.length === 0 && r.errors.some((e) => e.denied)) { w.terminate(); engine.w = null; engine.here = StraylogonSession.create(); return engineDo(engine.here, op, x, prog); }
      return r;
    };
    const p = engine.turn.then(job, job);
    engine.turn = p.catch(() => {});
    return p;
  }
  const progress = (what) => (p, n, w) => showBusy(w ? 'Working on ' + what : 'Reading ' + what, w ? w + '…' : fmtInt(n) + ' records · ' + Math.round(p * 100) + '%', p);
  const HERE = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; } })();
  const nameOf = (files) => (files.length === 1 ? files[0].name : files.length + ' files');

  let loading = false;
  // Files dropped on a log are added to it. On the demo, or with fresh, they replace what's there.
  async function loadFiles(files, name, opt) {
    files = Array.from(files);
    if (!files.length || loading) return;
    opt = opt || {};
    stopPlay();
    loading = true;
    const adding = !!D && !D.demo && !opt.fresh, what = name || (files.length > 1 ? files.length + ' files' : files[0].name);
    showBusy('Reading ' + what, fmtBytes(d3.sum(files, (f) => f.size)), 0);
    try {
      const r = await run('add', { files, names: SET.names, here: HERE }, progress(what));
      const mine = r.files.filter((f) => r.added.includes(f.id)), rest = r.files.filter((f) => !r.added.includes(f.id)).map((f) => f.id), good = mine.filter((f) => f.n);
      const undo = () => run('keep', { ids: rest });
      if (!good.length) {
        await undo();
        const other = d3.sum(mine, (f) => f.other);
        throw new Error(r.errors.length ? r.errors[0].message : other ? 'it has ' + plural(other, 'record') + ', but none of the sign-in events this reads (4768, 4769, 4770, 4771, 4776, 4624, 4625, 4648, or Entra ID sign-ins)' : 'it holds no events');
      }
      const ask = good.filter((f) => f.bare);
      if (ask.length) {
        hideBusy();
        const zones = await askZones(ask);
        if (!zones) { await undo(); loading = false; if (!D) showEmptyStart(); return; }
        showBusy('Working on ' + what, 'Joining events and scoring…', 1);
        await run('zones', { zones });
      }
      await run('keep', { ids: (adding ? rest : []).concat(good.map((f) => f.id)) });
      await build({ name, adding, change: adding ? { added: good.map((f) => f.name) } : null });
      hideBusy();
      const empty = mine.filter((f) => !f.n && !f.other && !r.errors.some((e) => e.name === f.name)).map((f) => f.name);
      if (empty.length && !r.errors.length) toast((empty.length === 1 ? empty[0] + ' has' : empty.length + ' of the files have') + ' nothing in ' + (empty.length === 1 ? 'it' : 'them') + ', so ' + (empty.length === 1 ? 'it was' : 'they were') + ' left out', 6000);
      if (r.errors.length) toast(r.errors.map((e) => e.name + ': ' + e.message).join('\n'), 8000);
    } catch (e) {
      hideBusy();
      if (!D) showEmptyStart();
      toast('Could not read ' + what + ': ' + e.message + (e.lost && D && !D.demo ? '. What you see stays, but open the files again before adding more' : ''), 9000);
    }
    loading = false;
  }
  // merge whatever is open, score it, and show it. change: what to say about it afterwards
  async function build(opt) {
    const r = await run('build', { expected: Array.from(SET.expected), alias: SET.alias, state: BASE.state }, progress(opt.name || 'the logs'));
    if (!r.log.n) throw new Error('no sign-in events are left');
    if (BASE.state && BASE.to > r.log.t0 + 3600) {          // a baseline has to come before what it's compared with
      dropBaseline();
      r.J = StraylogonRules.judge(r.log, { expected: SET.expected });
      toast('The baseline isn\'t older than this log, so it was dropped', 6000);
    }
    const before = opt.adding ? leadList() : null;
    prepare(r, opt.name || nameOf(r.files), opt.adding);
    if (before && opt.change) showChanges({ ...opt.change, ...compareLeads(before, leadList()) });
  }
  // a file taken away, or given another zone, from the list of files
  async function changeFiles(op, x, change) {
    if (loading) return;
    loading = true; stopPlay();
    showBusy('Working on the logs', 'Joining events and scoring…', 1);
    try { await run(op, x); await build({ adding: true, change }); } catch (e) { toast('That didn\'t work: ' + e.message, 8000); }
    hideBusy(); loading = false;
  }
  function startOver() { loadDemo(); }

  // ---- which zone was it? Asked, never assumed, because eight hours' error turns a night into a working day.
  function askZones(files) {
    const ov = $('#zoneOv'), all = StraylogonSession.ZONES;
    const opt = (z, text, on) => '<option value="' + esc(z) + '"' + (on ? ' selected' : '') + '>' + esc(text) + '</option>';
    $('#zoneList').innerHTML = files.map((f) => {
      const g = f.guess && f.guess.zone, wrote = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' ');
      const list = Array.from(new Set([g, f.zone, 'UTC', HERE].concat(all).filter(Boolean)));
      return '<label for="z' + f.id + '">' + esc(f.name) + '</label><p>' + esc(f.hosts.slice(0, 3).join(', ')) + (f.hosts.length ? ' · ' : '') + 'times run from <b>' + wrote(f.w0) + '</b> to <b>' + wrote(f.w1) + '</b>, as written.' +
        (g ? ' <span class="ok">' + fmtInt(f.guess.matches) + ' of its records are also in another file, and their times fit this zone.</span>' : '') + '</p>' +
        '<select id="z' + f.id + '" data-id="' + f.id + '">' + list.map((z) => opt(z, z === g ? z + ' (fits)' : z === HERE && z !== 'UTC' ? z + ' (this computer)' : z, z === (g || f.zone || 'UTC'))).join('') + '</select>';
    }).join('');
    ov.classList.add('on');
    const first = ov.querySelector('select'); if (first) first.focus();
    return new Promise((res) => {
      const end = (v) => { ov.classList.remove('on'); ov.onclick = ov.onkeydown = null; res(v); };
      ov.onclick = (e) => { const b = e.target.closest('[data-z]'); if (b) end(b.dataset.z === 'go' ? Array.from(ov.querySelectorAll('select'), (s) => [+s.dataset.id, s.value]) : null); };
      ov.onkeydown = (e) => { if (e.key === 'Escape') { e.stopPropagation(); end(null); } };
    });
  }

  // ---- what changed. A lead is a burst, or one account from one source; it's the same lead if it's still there under the
  // same names, or began at the same moment (an address may have got its machine's name).
  function leadList() {
    if (!D) return [];
    const L = D.log;
    return leads(D.convs.filter((c) => scoreOf(c) >= StraylogonRules.MEDIUM)).map((l) => {
      const f = l.f >= 0 ? D.J.findings[l.f] : null, users = new Set(l.convs.map((c) => c.user)), who = users.size === 1 ? l.top.user : plural(users.size, 'account');
      const rule = f ? f.rule : (D.J.tags[l.top.i].find((g) => !RULES[g.id].context) || D.J.tags[l.top.i][0]).id;
      return { rule, src: L.places[f ? f.src : L.convSrc[l.top.i]], who, single: users.size === 1, t: f ? f.t0 : d3.min(l.convs, (c) => c.first), score: l.score, key: l.top.key, f: l.f, says: RULES[rule].name };
    });
  }
  function compareLeads(was, now) {
    const same = [(a, b) => a.rule === b.rule && a.src === b.src && (a.single ? a.who === b.who : !b.single) && Math.abs(a.t - b.t) < 3600, (a, b) => a.src === b.src && a.who === b.who && Math.abs(a.t - b.t) < 3600, (a, b) => a.rule === b.rule && Math.abs(a.t - b.t) < 1.01, (a, b) => a.src === b.src && a.who === b.who];
    const left = new Set(was), out = { fresh: [], up: [], down: [], gone: [], still: 0 }, found = new Map();
    for (const test of same) for (const b of now) { if (found.has(b)) continue; const a = Array.from(left).find((x) => test(x, b)); if (a) { found.set(b, a); left.delete(a); } }
    for (const b of now) { const a = found.get(b); if (!a) out.fresh.push(b); else if (b.score > a.score) out.up.push({ ...b, was: a.score }); else if (b.score < a.score) out.down.push({ ...b, was: a.score }); else out.still++; }
    out.gone = Array.from(left);
    return out;
  }
  let lastChange = null;
  function showChanges(c) {
    lastChange = { ...c, dup: D.log.notes.duplicates };
    select({ type: 'changes' });
    const bits = [[c.fresh, 'new'], [c.up, 'higher'], [c.down, 'lower'], [c.gone, 'gone']].filter(([l]) => l.length).map(([l, w], i) => (w === 'new' ? plural(l.length, 'new lead') : (i ? fmtInt(l.length) : plural(l.length, 'lead')) + ' ' + w));
    toast((bits.length ? bits.join(', ') : 'No lead changed') + (lastChange.dup ? '. ' + plural(lastChange.dup, 'duplicate') + ' merged' : ''), 5000);
  }

  // keep: the same investigation with other files, so the filter, the time window and the lead you were on stay
  function prepare(r, name, keep) {
    const old = keep && S.sel && S.sel.type === 'finding' && D ? (() => { const f = D.J.findings[+S.sel.key], L = D.log; return { rule: f.rule, src: L.places[f.src], user: L.accounts[f.user], t: f.t0 }; })() : null;
    const win = keep ? S.win : null;
    if (HG.on) closeHostGraph(true);
    MP.key = '';
    S.hover = null; hideTip();
    const first = !D, L = r.log, J = r.J;
    const convs = [];
    for (let i = 0; i < L.convSrc.length; i++) {
      const src = L.places[L.convSrc[i]], user = L.accounts[L.convUser[i]], svc = L.places[L.convSvc[i]];
      convs.push({ i, own: L.own[i] === 1, key: src + '\n' + user + '\n' + svc, src, user, svc, first: L.t[L.rows[L.start[i]]], last: L.t[L.rows[L.start[i + 1] - 1]] });
    }
    // stable colours: rank by sign-ins over the whole log
    const total = (list) => { const m = new Map(); for (let i = 0; i < L.n; i++) if (!L.hide[i] && !(L.flags[i] & FLAG.ABSORBED)) { const k = list[i]; m.set(k, (m.get(k) || 0) + 1); } return Array.from(m).sort((a, b) => b[1] - a[1]); };
    const bySrc = total(L.src), byUser = total(L.user), bySvc = total(L.svc), byDC = total(L.via).filter(([k]) => k >= 0);
    const colour = (l, names) => new Map(l.map(([k], i) => [names[k], i < 8 ? i + 1 : 0]));
    const sugg = (l, names) => l.slice(0, 400).map(([k, v]) => ({ v: names[k], d: plural(v, 'sign-in') }));
    const ids = Object.keys(L.counts).filter((k) => k !== '4672');
    D = {
      name, log: L, J, stats: r.stats, files: r.files, convs, n: L.n, t0: L.t0, t1: Math.max(L.t1, L.t0 + 1),
      colSrc: colour(bySrc, L.places), colUser: colour(byUser, L.accounts), dcs: new Set(L.dcs.concat(L.cloud ? [L.entra] : []).map((x) => L.places[x])), kinds: StraylogonMap.kinds(L, J.info.desks), type: new Map(L.places.map((p, i) => [p, L.svcType[i]])),
      sorted: { accounts: L.accounts.slice().sort(), places: L.places.slice().sort() }, hidden: { tgt: 0, machine: 0 }, ready: BASE.state ? { ...BASE } : null,
      sugg: { user: sugg(byUser, L.accounts), src: sugg(bySrc, L.places), svc: sugg(bySvc, L.places), dc: sugg(byDC, L.places), event: ids.map((v) => ({ v, d: EVENT[v] })), enc: ['rc4', 'aes', 'aes256', 'aes128', 'des'].map((v) => ({ v, d: '' })),
        logon: ['network', 'interactive', 'rdp', 'batch', 'service', 'unlock', 'cleartext', 'new', 'cached'].concat(L.cloud ? ['noninteractive', 'app', 'managed'] : []).map((v) => ({ v, d: '' })), status: [['ok', ''], ['fail', 'any failure'], ['password', 'wrong password'], ['nouser', 'no such account'], ['blocked', 'disabled, locked or expired']].concat(L.cloud ? [['mfa', 'stopped at MFA'], ['policy', 'blocked by policy']] : []).map(([v, d]) => ({ v, d })),
        auth: [{ v: 'kerberos', d: '' }, { v: 'ntlm', d: '' }].concat(L.cloud ? [{ v: 'entra', d: '' }] : []), ...cloudSugg(L), log: L.hosts.map((v) => ({ v, d: 'log' })), tag: Object.entries(RULES).map(([v, x]) => ({ v, d: '+' + x.points })) },
    };
    for (let i = 0; i < L.n; i++) if (!(L.flags[i] & FLAG.ABSORBED)) { if (L.hide[i] === HIDE.TGT) D.hidden.tgt++; else if (L.hide[i] === HIDE.MACHINE) D.hidden.machine++; }
    D.demo = name === DEMO_NAME;
    D.fp = StraylogonViewLink.fingerprint(L);
    // a new log keeps what you typed, but not the last log's names from clicks, its time window or its undo steps
    if (keep) {
      if (win) S.query = FE.setTime(S.query, FE.formatTime(win, D.t0, D.t1, isUTC()));
      S.win = winFromQuery(S.query); qHist.clear();
      const f = old ? J.findings.findIndex((x) => x.rule === old.rule && Math.abs(x.t0 - old.t) < 3600 && (L.places[x.src] === old.src || L.accounts[x.user] === old.user)) : -1;
      S.sel = old ? (f >= 0 ? { type: 'finding', key: String(f) } : null) : S.sel && S.sel.type === 'conv' ? S.sel : null;
    } else {
      S.query = FE.setTime(dropClicked(S.query), null); qHist.clear(); S.clicked = new Set();
      S.win = null; S.sel = null; lastChange = null;
    }
    qEl.value = S.query; S.lastClick = null; resetPages();
    $('#open').textContent = D.demo ? 'Open logs' : 'Add logs';
    $('#dropT').textContent = D.demo ? 'Drop your logs' : 'Drop to add these logs';
    $('#dropP').textContent = D.demo ? 'Security.evtx from any number of machines, exports, Zeek, or Entra ID sign-ins. They stay in your browser.' : 'They join what\'s open, and everything is scored again.';
    const lv = linkFor();
    if (lv) useLink(lv);
    renderSub();
    render({ anim: 0, timeline: true });
    if (keep) refreshDetail(); else setDetail(null);
    if (lv) afterLink(lv);
    newCapture(first);
  }
  // the apps and countries in Entra's log, busiest first
  function cloudSugg(L) {
    if (!L.cloud) return { app: [], country: [] };
    const n = new Map(), app = new Map(), country = new Map(), up = (m, k, v) => k && m.set(k, (m.get(k) || 0) + v);
    for (let i = 0; i < L.n; i++) if (L.kind[i] === TOKEN) n.set(L.extra[i], (n.get(L.extra[i]) || 0) + 1);
    for (const [x, v] of n) { const y = ENTRA.infoOf(L.extras[x]); up(app, y.app, v); up(country, y.country, v); }
    const l = (m) => Array.from(m).sort((a, b) => b[1] - a[1]).slice(0, 200).map(([v, k]) => ({ v, d: plural(k, 'sign-in') }));
    return { app: l(app), country: l(country) };
  }
  const dropClicked = (q) => Array.from(S.clicked).reduce((a, x) => { const i = x.indexOf(':'); return FE.clear(a, x.slice(0, i), x.slice(i + 1)); }, q);

  // the same events, judged again: a setting changed, or there's a baseline now
  function rejudge() {
    if (!D) return;
    D.J = StraylogonRules.judge(D.log, { expected: SET.expected, state: BASE.state || undefined });
    D.J.state = null; MP.key = '';
    D.ready = BASE.state ? { ...BASE } : null;
    D.mask = D.maskAll = null;
    renderSub(VIEW);
    if (HG.on) hgRefilter(); else render({ anim: 300, timeline: true });
  }
  async function loadBaseline(files) {
    files = Array.from(files);
    if (!D) { toast('Open the log you want to look at first, then the older one'); return; }
    const what = files.length > 1 ? files.length + ' older files' : files[0].name;
    showBusy('Reading ' + what, 'Learning what is usual', 0);
    try {
      const r = await run('base', { files, names: SET.names, expected: Array.from(SET.expected), alias: SET.alias, until: D.t0 }, progress(what));
      if (!r.n) throw new Error(r.errors.length ? r.errors[0].message : 'it has no sign-in events');
      if (r.t0 >= D.t0) throw new Error('it isn\'t older than the log on screen');
      Object.assign(BASE, { state: r.state, name: what, from: r.t0, to: Math.min(r.t1, D.t0), span: r.state.span });
      showBusy('Reading ' + what, 'Scoring again…', 1);
      await new Promise((x) => setTimeout(x, 30));
      rejudge();
      hideBusy();
      toast('Compared with ' + fmtDur(BASE.span) + ' of older log');
    } catch (e) { hideBusy(); toast('Could not use ' + what + ' as the baseline: ' + e.message, 8000); }
  }
  function dropBaseline() { Object.assign(BASE, { state: null, name: '', from: 0, to: 0, span: 0 }); }
