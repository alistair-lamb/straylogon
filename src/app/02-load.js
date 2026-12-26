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

  // Reads the files and scores them. job: { files, names, expected, state, until, base }. With base, only what's usual
  // comes back, not the events.
  async function readLogs(job, onProg) {
    const { log, stats } = await StraylogonReaders.open(job.files, { names: job.names }, onProg);
    const J = StraylogonRules.judge(log, { expected: new Set(job.expected), state: job.state || undefined, until: job.until });
    if (job.base) return { state: J.state, stats, t0: log.t0, t1: log.t1, n: log.n };
    J.state = null;
    return { log, stats, J };
  }
  function inWorker(job, onProg) {
    const workerSrc = document.getElementById('straylogon-parser').textContent + '\nconst readLogs=' + readLogs.toString() +
      '\nself.onmessage=async function(e){if(e.data==="ping"){self.postMessage({type:"pong"});return;}' +
      'try{var r=await readLogs(e.data,function(p,n,w){self.postMessage({type:"progress",p:p,n:n,w:w})});' +
      'var move=r.log?Object.values(r.log).filter(function(x){return ArrayBuffer.isView(x)}).map(function(x){return x.buffer}):[];' +
      'self.postMessage({type:"done",r:r},Array.from(new Set(move)));}' +
      'catch(err){self.postMessage({type:"error",message:String(err&&err.message||err)})}};';
    const mainThread = () => new Promise((res) => setTimeout(res, 30)).then(() => readLogs(job, onProg));
    let w;
    try { w = new Worker(URL.createObjectURL(new Blob([workerSrc], { type: 'text/javascript' }))); } catch (e) { return mainThread(); }
    return new Promise((res, rej) => {
      let ready = false;
      const fallback = setTimeout(() => { if (!ready) { w.terminate(); mainThread().then(res, rej); } }, 2000);
      w.onerror = (e) => { e.preventDefault(); if (!ready) { clearTimeout(fallback); w.terminate(); mainThread().then(res, rej); } else { w.terminate(); rej(new Error('the reader stopped, most likely out of memory' + (e.message ? ' (' + e.message + ')' : ''))); } };
      w.onmessageerror = () => { w.terminate(); rej(new Error('the log is too big to pass to the page')); };
      w.onmessage = (e) => {
        const m = e.data;
        if (m.type === 'pong') { ready = true; clearTimeout(fallback); w.postMessage(job); }
        else if (m.type === 'progress') onProg(m.p, m.n, m.w);
        else if (m.type === 'done') { w.terminate(); res(m.r); }
        else if (m.type === 'error') { w.terminate(); if (/could not be read|not readable|NotReadable/i.test(m.message)) mainThread().then(res, rej); else rej(new Error(m.message)); }
      };
      w.postMessage('ping');
    });
  }
  const jobOf = (files, x) => ({ files: Array.from(files), names: SET.names, expected: Array.from(SET.expected), ...x });
  const progress = (what) => (p, n, w) => showBusy('Reading ' + what, w ? w + '…' : fmtInt(n) + ' records · ' + Math.round(p * 100) + '%', p);

  let loading = false;
  async function loadFiles(files, name) {
    files = Array.from(files);
    if (!files.length || loading) return;
    stopPlay();
    loading = true;
    const what = name || (files.length > 1 ? files.length + ' files' : files[0].name);
    showBusy('Reading ' + what, fmtBytes(d3.sum(files, (f) => f.size)), 0);
    try {
      const r = await inWorker(jobOf(files, { state: BASE.state }), progress(what));
      const bad = r.stats.errors;
      if (!r.log.n) throw new Error(bad.length ? bad[0].message : r.stats.records ? 'it has ' + plural(r.stats.records, 'record') + ', but none of the sign-in events this reads (4768, 4769, 4770, 4771, 4776, 4624, 4625, 4648)' : 'it holds no events');
      if (BASE.state && BASE.to > r.log.t0 + 3600) {        // a baseline has to come before what it's compared with
        dropBaseline();
        r.J = StraylogonRules.judge(r.log, { expected: SET.expected });
        toast('The baseline isn\'t older than this log, so it was dropped', 6000);
      }
      prepare(r, what);
      hideBusy();
      if (bad.length) toast(bad.map((e) => e.name + ': ' + e.message).join('\n'), 8000);
    } catch (e) {
      hideBusy();
      if (!D) showEmptyStart();
      toast('Could not read ' + what + ': ' + e.message, 9000);
    }
    loading = false;
  }

  function prepare(r, name) {
    if (HG.on) closeHostGraph(true);
    const first = !D, L = r.log, J = r.J;
    const convs = [];
    for (let i = 0; i < L.convSrc.length; i++) {
      const src = L.places[L.convSrc[i]], user = L.accounts[L.convUser[i]], svc = L.places[L.convSvc[i]];
      convs.push({ i, key: src + '\n' + user + '\n' + svc, src, user, svc, first: L.t[L.rows[L.start[i]]], last: L.t[L.rows[L.start[i + 1] - 1]] });
    }
    // stable colours: rank by sign-ins over the whole log
    const total = (list) => { const m = new Map(); for (let i = 0; i < L.n; i++) if (!L.hide[i] && !(L.flags[i] & FLAG.ABSORBED)) { const k = list[i]; m.set(k, (m.get(k) || 0) + 1); } return Array.from(m).sort((a, b) => b[1] - a[1]); };
    const bySrc = total(L.src), byUser = total(L.user), bySvc = total(L.svc);
    const colour = (l, names) => new Map(l.map(([k], i) => [names[k], i < 8 ? i + 1 : 0]));
    const sugg = (l, names) => l.slice(0, 400).map(([k, v]) => ({ v: names[k], d: plural(v, 'sign-in') }));
    const ids = Object.keys(L.counts).filter((k) => k !== '4672');
    D = {
      name, log: L, J, stats: r.stats, convs, n: L.n, t0: L.t0, t1: Math.max(L.t1, L.t0 + 1),
      colSrc: colour(bySrc, L.places), colUser: colour(byUser, L.accounts), dcs: new Set(L.dcs.map((x) => L.places[x])), type: new Map(L.places.map((p, i) => [p, L.svcType[i]])),
      sorted: { accounts: L.accounts.slice().sort(), places: L.places.slice().sort() }, hidden: { tgt: 0, machine: 0 }, ready: BASE.state ? { ...BASE } : null,
      sugg: { user: sugg(byUser, L.accounts), src: sugg(bySrc, L.places), svc: sugg(bySvc, L.places), event: ids.map((v) => ({ v, d: EVENT[v] })), enc: ['rc4', 'aes', 'aes256', 'aes128', 'des'].map((v) => ({ v, d: '' })),
        logon: ['network', 'interactive', 'rdp', 'batch', 'service', 'unlock', 'cleartext', 'new', 'cached'].map((v) => ({ v, d: '' })), status: [['ok', ''], ['fail', 'any failure'], ['password', 'wrong password'], ['nouser', 'no such account'], ['blocked', 'disabled, locked or expired']].map(([v, d]) => ({ v, d })),
        auth: [{ v: 'kerberos', d: '' }, { v: 'ntlm', d: '' }], log: L.hosts.map((v) => ({ v, d: 'log' })), tag: Object.entries(RULES).map(([v, x]) => ({ v, d: '+' + x.points })) },
    };
    for (let i = 0; i < L.n; i++) if (!(L.flags[i] & FLAG.ABSORBED)) { if (L.hide[i] === HIDE.TGT) D.hidden.tgt++; else if (L.hide[i] === HIDE.MACHINE) D.hidden.machine++; }
    D.demo = name === DEMO_NAME;
    D.fp = StraylogonViewLink.fingerprint(L);
    // a new log keeps what you typed, but not the last log's names from clicks, its time window or its undo steps
    S.query = FE.setTime(dropClicked(S.query), null); qEl.value = S.query; qHist.clear(); S.clicked = new Set();
    S.win = null; S.sel = null; S.lastClick = null; resetPages();
    const lv = linkFor();
    if (lv) useLink(lv);
    renderSub();
    render({ anim: 0, timeline: true });
    setDetail(null);
    if (lv) afterLink(lv);
    newCapture(first);
  }
  const dropClicked = (q) => Array.from(S.clicked).reduce((a, x) => { const i = x.indexOf(':'); return FE.clear(a, x.slice(0, i), x.slice(i + 1)); }, q);

  // the same events, judged again: a setting changed, or there's a baseline now
  function rejudge() {
    if (!D) return;
    D.J = StraylogonRules.judge(D.log, { expected: SET.expected, state: BASE.state || undefined });
    D.J.state = null;
    D.ready = BASE.state ? { ...BASE } : null;
    D.mask = null;
    renderSub(VIEW);
    if (HG.on) hgRefilter(); else render({ anim: 300, timeline: true });
  }
  async function loadBaseline(files) {
    files = Array.from(files);
    if (!D) { toast('Open the log you want to look at first, then the older one'); return; }
    const what = files.length > 1 ? files.length + ' older files' : files[0].name;
    showBusy('Reading ' + what, 'Learning what is usual', 0);
    try {
      const r = await inWorker(jobOf(files, { base: true, until: D.t0 }), progress(what));
      if (!r.n) throw new Error(r.stats.errors.length ? r.stats.errors[0].message : 'it has no sign-in events');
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
