  /* straylogon viewer: Shared view links and the browser history: the view in the address after #, Back, Forward and ↶.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ view links
  // The view lives in the address after #, which the browser never sends anywhere: the filter (time included), the
  // display settings, the page, the host graph, and an 8-digit fingerprint of the log it was made on. It follows
  // the view as it changes, so the browser's back and forward buttons and bookmarks work too.
  // A link waits for its log: it applies when a log with the same fingerprint is loaded, and asks first if a
  // different one is. Older links, with no fingerprint, go on the demo and then on the first log opened.
  const DEMO_NAME = 'Demo: a made-up domain';
  let pending = StraylogonViewLink.decode(location.hash);
  let pendingUses = pending && !pending.fp ? 2 : 1;
  const waiting = () => !!pending && !!pending.fp;   // a link waiting for its own log: the address keeps it until then
  const linkBar = $('#linkbar');
  function showLinkBar(html) { linkBar.innerHTML = html; linkBar.hidden = false; }
  function hideLinkBar() { linkBar.hidden = true; linkBar.innerHTML = ''; }
  const WAIT_HTML = '<b>Load the log this link was made from.</b> Its view will apply once it\'s open. <button class="btn" data-l="drop">Never mind</button>';
  // the view to apply to the log just opened, if any; otherwise says what the link is waiting for
  function linkFor() {
    const v = pending;
    if (!v) return null;
    if (!v.fp) { if (--pendingUses <= 0) pending = null; hideLinkBar(); return v; }
    if (v.fp === D.fp) { pending = null; hideLinkBar(); return v; }
    if (D.demo) showLinkBar(WAIT_HTML);
    else showLinkBar('<b>This isn\'t the log the link was made from.</b> Its view may not make sense here. <button class="btn" data-l="apply">Apply it anyway</button><button class="btn" data-l="drop">Ignore the link</button>');
    return null;
  }
  linkBar.addEventListener('click', (e) => {
    const b = e.target.closest('[data-l]');
    if (!b) return;
    const v = pending || away;
    if (away) nav.base = nav.n;   // what's behind this entry belongs to another log
    pending = null; away = null; hideLinkBar();
    if (b.dataset.l === 'apply' && v && D) { applyLinked(v); toast('Applied the linked view'); }
    else syncURL(false);
    updateBack();
  });
  // settings first, then the filter; the page and the host graph need the diagram drawn, so they come after
  function useLink(v) {
    for (const k of ['metric', 'scale', 'colorBy']) if (v[k]) setChoice(k, v[k]);
    S.machine = !!v.machine;
    S.tgt = !!v.tgt;
    S.odd = v.odd !== false;
    S.view = v.view === 'map' ? 'map' : 'sankey'; S.mapDC = !!v.mapDC; showStage();
    const back = StraylogonViewLink.showNames(v.query || '', v.fp === D.fp ? D.sorted : { accounts: [], places: [] });   // numbers mean something only in the log they came from
    let q = back.q;
    S.clicked = new Set(back.clicked);
    if (back.lost) toast('Some names in that link belong to another log, so they were left out', 6000);
    // the window as the link holds it, seconds from the log's start, so it's the same moment in any zone: the
    // term is written again in this reader's zone. (A link with only a term, typed by hand, is read as it stands.)
    if (v.win && D.t0 + v.win[0] < D.t1) q = FE.setTime(q, FE.formatTime([D.t0 + v.win[0], Math.min(D.t1, D.t0 + v.win[1])], D.t0, D.t1, isUTC()));
    qEl.value = S.query = q;
    S.win = winFromQuery(q);
    S.sel = null; S.lastClick = null;
    resetPages();
  }
  function afterLink(v) {
    if (v.trail && v.trail.length) { if (v.page > 1) S.page = v.page - 1; openTrail(v.trail); return; }   // the Sankey's page waits behind the graph
    if (v.page > 1 && VIEW.pages && VIEW.pages.length > 1) { S.page = Math.min(v.page, VIEW.pages.length) - 1; render({ anim: 0 }); }
    if (HG.on) closeHostGraph();
  }
  // a view applied to the log that's open (a link, or the browser's Back and Forward)
  function relink(v) {
    const was = S.query, graph = !!(v.trail && v.trail.length);
    if (HG.on && !graph) closeHostGraph(true);
    useLink(v);
    if (!nav.own && S.query !== was) qHist.push(was);   // in a frame, ↶ keeps its own list
    renderSub();
    if (!graph) { render({ anim: 0, timeline: true }); refreshDetail(); }
    afterLink(v);
    updateBack();
  }
  function applyLinked(v) { relink(v); syncURL(false); }
  function viewState() {
    const h = D ? StraylogonViewLink.hideNames(S.query, D.sorted, S.clicked) : { q: S.query, typed: [] };
    return { query: h.q, typed: h.typed, win: D && S.win ? S.win.map((x) => x - D.t0) : null, metric: S.metric, scale: S.scale, colorBy: S.colorBy, machine: S.machine, tgt: S.tgt, odd: S.odd, view: S.view, mapDC: S.mapDC,
      page: VIEW && VIEW.pages ? S.page + 1 : 0, trail: graphTrail(), fp: D && D.fp };
  }
  // a file's own path would give away where it sits and often whose computer it is, so only the page's name goes in
  const LOOSE = IN_FRAME || !/^https?:$/.test(location.protocol);
  function viewLink() { return (LOOSE ? (IN_FRAME ? 'straylogon.html' : location.pathname.split('/').pop() || 'straylogon.html') : location.origin + location.pathname) + '#' + StraylogonViewLink.encode(viewState()); }

  // The browser's history holds the views: each change you make is a new entry, so Back and Forward walk through them,
  // and ↶ is the same as Back. Each entry knows its place (n) and where the open log's entries begin (base), so ↶
  // never steps into another log's views; the browser's Back can, and then it asks. A drag or play is one entry,
  // written when it ends. In a frame the history may not be ours to use: there ↶ keeps its own list of filters.
  const nav = { own: false, n: 0, base: 0 };
  try {
    if (!IN_FRAME) {
      const st = history.state;
      nav.n = st && typeof st.sf === 'number' ? st.sf : 0;
      history.replaceState(Object.assign({}, st, { sf: nav.n, base: nav.n }), '');
      nav.base = nav.n; nav.own = true;
    }
  } catch (e) { /* no history here */ }
  let away = null;   // a view from another log, reached with the browser's Back or Forward
  function setURL(push, h) {
    const url = h === '#' ? location.pathname + location.search : h;
    const st = { sf: push ? nav.n + 1 : nav.n, base: nav.base };
    try {
      if (push && nav.own) { history.pushState(st, '', url); nav.n++; } else history.replaceState(nav.own ? st : history.state, '', url);
    } catch (e) { /* not allowed in some frames */ }
  }
  function syncURL(push) {
    if (!D || waiting()) return;
    if (away) { away = null; hideLinkBar(); nav.base = nav.n; push = false; }   // working on: this log stays, in this entry
    const h = '#' + StraylogonViewLink.encode(viewState());
    if (location.hash === h || (h === '#' && !location.hash)) return;
    setURL(push, h);
    updateBack();
  }
  // a log was opened: the first one takes over the page's entry; any later one is a new entry, and starts afresh
  function newCapture(first) {
    away = null;
    if (!waiting()) {
      const h = '#' + StraylogonViewLink.encode(viewState());
      if (first || !nav.own) setURL(false, h);
      else { setURL(true, h); }
    }
    nav.base = nav.n;
    updateBack();
  }
  window.addEventListener('popstate', (e) => {
    const st = e.state || {};
    if (nav.own) { nav.n = typeof st.sf === 'number' ? st.sf : 0; nav.base = typeof st.base === 'number' ? Math.min(st.base, nav.n) : nav.n; }
    if (!D || waiting()) return;
    const v = StraylogonViewLink.decode(location.hash) || {};
    if (v.fp && v.fp !== D.fp) {
      away = v;
      showLinkBar('<b>That view was made on another log.</b> Open that log to see it, or stay on this one. <button class="btn" data-l="apply">Apply it here anyway</button><button class="btn" data-l="drop">Stay on this log</button>');
      updateBack();
      return;
    }
    if (away) { away = null; hideLinkBar(); }
    relink(v);
  });
  // a log you opened is lost if the page goes: ask first
  window.addEventListener('beforeunload', (e) => { if (D && !D.demo) { e.preventDefault(); e.returnValue = ''; } });
  function canUndo() { return nav.own ? nav.n > nav.base && !away : qHist.size > 0; }
  function updateBack() { qBack.disabled = !D || !canUndo(); }
  function copyLink() {
    if (!D) return;
    const typed = viewState().typed;
    copyText(viewLink(), (typed.length ? 'Link copied. It carries what you typed in the filter: ' + typed.slice(0, 4).join(', ') + (typed.length > 4 ? ' and ' + (typed.length - 4) + ' more' : '') + '. No other account or machine names are in it.'
      : 'Link copied. No account or machine names are in it.') + (LOOSE ? ' To open it, put the part from # on after the address of your own copy of this page.' : ''), 7000);
  }
