  /* straylogon viewer: Drawing the Sankey: layout, bands, nodes, pages, clicks, the tooltip and the summary line.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ rendering: sankey
  const svg = d3.select('#sk').on('mouseleave', () => { if (S.hover) { S.hover = null; applyFocus(); hideTip(); } });
  const gHit = svg.append('g');   // wider, invisible targets under the thin bands
  const gLinks = svg.append('g');
  const gNodes = svg.append('g');
  const chartEl = $('#chart');
  const tip = $('#tip');

  function nodeLabel(nd) {
    const narrow = chartEl.clientWidth < 760;
    if (nd.other) return { main: fmtInt(nd.count) + (narrow ? ' more' : ' other ' + OTHER_OF[nd.col]), sub: '' };
    if (nd.col === 'd' && !nd.key) return { main: narrow ? 'not here' : 'not in these logs', sub: '' };
    if (nd.col !== 'v') return { main: nd.key, sub: '', mono: true };
    const x = svcLabel(nd.key);
    return { main: x.main, sub: chartEl.clientWidth < 1000 ? '' : x.sub, mono: true };
  }
  // what a service is, in a word: krbtgt and an NTLM check aren't places anyone signed in to
  function svcLabel(k) {
    const t = D.type.get(k);
    if (t === 3) return { main: 'krbtgt', sub: 'signing in to the domain' };
    if (t === 4) return { main: 'NTLM', sub: 'server not named' };
    if (t === 5) return { main: k, sub: '' };
    if (D.dcs.has(k)) return { main: k, sub: 'domain controller' };
    return { main: k, sub: t === 2 ? 'service account' : '' };
  }
  // text measuring for label gutters
  const measureCtx = document.createElement('canvas').getContext('2d');
  let fonts = null;
  function textW(str, kind) {
    if (!fonts) {
      const cs = getComputedStyle(document.documentElement);
      const mono = cs.getPropertyValue('--mono') || 'monospace', sans = cs.getPropertyValue('--sans') || 'sans-serif';
      fonts = { mono: '11px ' + mono, sans: '11.5px ' + sans, sub: '10.5px ' + mono };
    }
    measureCtx.font = fonts[kind];
    return measureCtx.measureText(str).width;
  }
  function labelW(L) {
    return textW(L.main, L.mono ? 'mono' : 'sans') + (L.sub ? 6 + textW(L.sub, 'sub') : 0);
  }
  function fitLabel(L, cap) {
    if (labelW(L) <= cap) return L;
    const out = { ...L, sub: '' };
    if (labelW(out) <= cap) return out;
    let s = out.main;
    while (s.length > 4 && textW('…' + s, L.mono ? 'mono' : 'sans') > cap) s = s.slice(1);
    out.main = '…' + s;
    return out;
  }

  // Moves a column's nodes apart, keeping their order, so label centres sit LABEL_GAP apart and bodies keep their padding.
  // Uses the layout's own height first, then the whole chart. When the column can't fit it moves nothing and
  // says how many pixels short it is.
  const LABEL_GAP = 13;
  function spreadColumn(ns, top, bottom, maxBottom, pad) {
    if (ns.length < 2) return { moved: false, short: 0 };
    ns.sort((a, b) => a.y0 - b.y0);
    const h = ns.map((n) => n.y1 - n.y0);
    const need = ns.map((n, i) => i ? Math.max(LABEL_GAP, (h[i - 1] + h[i]) / 2 + Math.min(pad, 3)) : 0);
    const c0 = ns.map((n) => (n.y0 + n.y1) / 2);
    if (need.every((v, i) => !i || c0[i] - c0[i - 1] >= v - 0.01)) return { moved: false, short: 0 };
    let short = 0;
    for (const end of [bottom, maxBottom]) {
      const c = c0.slice();
      for (let i = 1; i < c.length; i++) c[i] = Math.max(c[i], c[i - 1] + need[i]);
      const last = c.length - 1;
      c[last] = Math.min(c[last], end - h[last] / 2);
      for (let i = last - 1; i >= 0; i--) c[i] = Math.min(c[i], c[i + 1] - need[i + 1]);
      short = top - (c[0] - h[0] / 2);
      if (short > 0.01) continue;
      ns.forEach((n, i) => { const dy = c[i] - c0[i]; n.y0 += dy; n.y1 += dy; });
      return { moved: true, short: 0 };
    }
    return { moved: false, short };
  }

  // Lays the graph out in W x H. Paged layouts keep a label's height between nodes, so labels never collide and
  // nothing needs folding; the one-screen layout folds its smallest nodes into Other when labels don't fit.
  const PAD_X = 14, PAGER_H = 38, HIT_W = 9;
  function layoutGraph(build, W, H, paged) {
    // label gutters: source labels sit left of their nodes, service labels right of theirs, clear of the bands
    const narrowW = W < 760;
    const capL = Math.max(60, W * (narrowW ? 0.24 : 0.17)), capR = Math.max(80, W * (narrowW ? 0.24 : W < 1000 ? 0.18 : 0.24));
    // lay out; if a column has more nodes than labels can fit, fold its smallest into Other and lay out again
    const trim = { s: 0, u: 0, d: 0, v: 0 };
    let g, gutL, gutR, Hs;
    for (let pass = 0; ; pass++) {
      g = build(trim);
      let needL = 0, needR = 0;
      for (const nd of g.nodes) {
        if (nd.col === 's') { nd.L = fitLabel(nodeLabel(nd), capL); needL = Math.max(needL, labelW(nd.L)); }
        else if (nd.col === 'v') { nd.L = fitLabel(nodeLabel(nd), capR); needR = Math.max(needR, labelW(nd.L)); }
        else nd.L = nodeLabel(nd);
      }
      gutL = PAD_X + Math.ceil(needL) + 8; gutR = PAD_X + Math.ceil(needR) + 8;
      const maxNodes = Math.max(1, ...['s', 'u', 'd', 'v'].map((k) => g.nodes.filter((n) => n.col === k).length));
      const pad = paged ? StraylogonPager.GAP : Math.max(2, Math.min(14, (H * 0.35) / maxNodes));
      Hs = Math.min(H, 34 + maxNodes * 52);   // a handful of nodes shouldn't become giant slabs
      const sk = d3.sankey()
        .nodeId((d) => d.id)
        .nodeAlign(d3.sankeyJustify)
        .nodeWidth(9)
        .nodePadding(pad)
        // the highest scores sit at the top of each column
        .nodeSort((a, b) => (a.other - b.other) || (b.score - a.score) || (b.value - a.value))
        .extent([[gutL, 6], [W - gutR, Hs]]);
      if (!g.links.length) break;
      sk({ nodes: g.nodes, links: g.links });
      // small nodes bunch up where their links point, closer than a label is tall; move them apart so every label fits
      let moved = false, again = false;
      for (const col of ['s', 'u', 'd', 'v']) {
        const r = spreadColumn(g.nodes.filter((n) => n.col === col), 6, Hs, H, pad);
        moved = r.moved || moved;
        if (!paged && r.short > 0 && g.counts[col].shown > 1 && pass < 8) { trim[col] += Math.ceil(r.short / LABEL_GAP); again = true; }
      }
      if (again) continue;
      if (moved) sk.update({ nodes: g.nodes, links: g.links });
      break;
    }
    return { g, gutL, gutR, Hs };
  }

  function resetPages() { S.page = 0; S.expanded = new Set(); S.anchor = null; }   // the anchor is for resizes; anything else starts at page 1

  // the first of several pages is what stands out; the rest are everything, by service, highest scores first
  function toPages(convs, cap, opts) {
    const pages = StraylogonPager.paginate(convs, cap, opts);
    if (pages.length < 2) return pages;
    const odd = StraylogonPager.standOut(convs, StraylogonRules.MEDIUM, scoreOf);
    if (odd && odd.convs.length < convs.length) pages.unshift(odd);
    return pages;
  }

  // a band and the wider target under a thin one behave the same
  const bandEvents = (sel) => sel
    .on('mouseenter', (e, d) => { S.hover = { type: 'path', key: d.path.key }; applyFocus(); showTip(e, d.path); })
    .on('mousemove', moveTip)
    .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
    .on('click', (e, d) => { e.stopPropagation(); select({ type: 'path', key: d.path.key }); });
  // colour says the score, in the host graph's shades, or who it was, if you ask for that
  const SHADE = { none: ['var(--s0)', 0.42], low: ['var(--s1)', 0.6], medium: ['var(--s2)', 0.6], high: ['var(--s3)', 0.85] };
  const shadeOf = (score) => SHADE[StraylogonRules.level(score)];
  function nodeFill(d) {
    if (d.other || (d.col === 'd' && !d.key)) return null;
    if (S.colorBy === 'score') return shadeOf(d.score)[0];
    if (S.colorBy === 'src') return 'var(--c' + (d.col === 's' ? D.colSrc.get(d.key) || 0 : 0) + ')';
    return 'var(--c' + (d.col === 'u' ? D.colUser.get(d.key) || 0 : 0) + ')';
  }
  function render(opt) {
    if (!D) return;
    opt = opt || {};
    const anim = opt.anim == null ? 450 : opt.anim;
    const view = computeView();
    VIEW_ODD = view.odd;
    const under = view.convs.length ? 0 : hiddenMatches();
    $('#emptyMsg').innerHTML = view.odd && !nonTime(S.query).trim() ? '<b>Nothing stands out here</b>' + fmtInt(view.every) + ' ordinary sign-ins in this log are hidden. <button class="chip" data-show="all">Show everything</button>'
      : under ? '<b>' + plural(under, 'matching sign-in') + ' hidden</b>What matches is ordinary, or Windows talking to itself. <button class="chip" data-show="hidden">Show ' + (under === 1 ? 'it' : 'them') + '</button>' : '<b>No sign-ins match</b>Loosen the filter, widen the time window, or show what is hidden.';
    if (S.view === 'map') {
      VIEW = { ...view, graph: { nodes: [], links: [], counts: {}, paths: new Map() }, pages: null, paged: false };
      if (S.sel && !selectionAlive()) S.sel = null;
      drawMap(view, opt);
      if (opt.timeline) drawTimeline(view);
      renderSub(view);
      if (!opt.keepDetail) refreshDetail();
      return;
    }
    const W = chartEl.clientWidth;
    const baseH = chartEl.clientHeight - 30;
    const H0 = Math.max(220, baseH - 16);
    const padX = PAD_X;
    // One screen if everything fits the way it always has. Otherwise pages, each a share of the services with
    // every source and service that feeds them, worst first. The pager bar takes some height, so measure twice.
    const oneScreen = (h) => layoutGraph((trim) => buildGraph(view, h, trim), W, h, false);
    const opts = { scoreOf, expanded: S.expanded };
    const quick = buildGraph(view, H0);   // already folding before any layout: no need to lay it out
    let H = H0, L = quick.nodes.some((n) => n.other) ? { g: quick } : oneScreen(H0), pages = null, cap = 0;
    if (L.g.nodes.some((n) => n.other)) { cap = StraylogonPager.capacity(H0); pages = toPages(view.convs, cap, opts); }
    const bar = !!pages && pages.length > 1;
    if (bar) {
      H = Math.max(200, H0 - PAGER_H);
      if (!pages) { L = oneScreen(H); if (L.g.nodes.some((n) => n.other)) pages = []; }
      if (pages) { cap = StraylogonPager.capacity(H); pages = toPages(view.convs, cap, opts); }
    }
    if (pages && pages.length) {
      // after a resize, stay with the services that were on screen
      const resized = S.anchor && S.cap && S.cap !== cap;
      if (resized) { const i = pages.findIndex((p) => p.dests.includes(S.anchor)); if (i >= 0) S.page = i; }
      S.page = Math.max(0, Math.min(S.page, pages.length - 1));
      const page = pages[S.page];
      S.cap = cap;
      if (!resized) S.anchor = page.dests[0];
      L = layoutGraph(() => buildPage(page, cap), W, H, true);
    } else { pages = null; S.page = 0; S.cap = 0; S.anchor = null; }
    const { g, gutL, gutR } = L;
    VIEW = { ...view, graph: g, pages, paged: !!pages };

    svg.attr('width', W).attr('height', H + 16);
    $('#empty').classList.toggle('on', g.links.length === 0);
    renderPager(bar, view);

    // column x positions for headers
    const colX = { u: null, d: null }, midW = { u: 0, d: 0 };
    for (const nd of g.nodes) if (nd.col === 'u' || nd.col === 'd') { if (colX[nd.col] == null) colX[nd.col] = nd.x0; midW[nd.col] = Math.max(midW[nd.col], labelW(nd.L)); }
    VIEW.zones = colX.u == null ? [] : [[0, gutL], ...['u', 'd'].map((k) => [colX[k], colX[k] + 9 + midW[k] + 12]), [W - gutR, W]];
    const c = g.counts;
    const hdr = [
      ['From', c.s, 'left:' + padX + 'px'],
      ['Account', c.u, colX.u != null ? 'left:' + colX.u + 'px' : 'left:50%'],
      [D.log.cloud ? 'Answered by' : W < 760 ? 'DC' : W < 900 ? 'Controller' : 'Domain controller', c.d, colX.d != null ? 'left:' + colX.d + 'px' : 'left:70%'],
      ['Target' + (W < 1000 ? '' : D.log.cloud ? ', as it was asked for' : ', as the controller saw it'), c.v, 'right:' + padX + 'px', '', 'What the controller was asked for. A solid block means the target\'s own log shows the sign-in too; a pale one means only the controller says so.' + (D.log.cloud ? ' Entra ID gives out a token for an app; whether it was used is in that app\'s own log.' : '')],
    ];
    const inView = VIEW.paged ? Object.fromEntries(COLS.map((col) => [col.k, new Set(view.convs.flatMap(col.keys)).size])) : null;
    hdr.forEach((h, i) => { h[3] = inView && W >= 760 && inView[COLS[i].k] > (h[1] ? h[1].all : 0) ? ' of ' + fmtInt(inView[COLS[i].k]) : ''; });
    $('#cols').innerHTML = g.links.length ? hdr.map(([t, n, pos, of, say]) => '<div style="' + pos + '"' + (say ? ' title="' + esc(say) + '"' : '') + '>' + t + ' <span>' + fmtInt(n ? n.all : 0) + of + '</span></div>').join('') : '';

    const t = svg.transition().duration(anim).ease(d3.easeCubicOut);
    const linkPath = d3.sankeyLinkHorizontal();

    gLinks.selectAll('path.lnk')
      .data(g.links, (d) => d.key)
      .join(
        (enter) => enter.append('path').attr('class', 'lnk')
          .attr('d', linkPath).attr('stroke-width', 0)
          .call((e) => e.transition(t).attr('stroke-width', (d) => Math.max(1, d.width))),
        (update) => update.call((u) => u.transition(t).attr('d', linkPath).attr('stroke-width', (d) => Math.max(1, d.width))),
        (exit) => exit.call((x) => x.transition(t).attr('stroke-width', 0).remove()),
      )
      .style('stroke', (d) => d.path.color).style('--o', (d) => d.path.opacity)
      .call(bandEvents)
      .sort((a, b) => a.path.score - b.path.score);   // the worst are drawn last, on top
    // a band thinner than HIT_W gets a target that wide underneath it: easy to hit, and it never covers another band
    gHit.selectAll('path.hit')
      .data(g.links.filter((d) => d.width < HIT_W), (d) => d.key)
      .join('path').attr('class', 'hit')
      .attr('d', linkPath).attr('stroke-width', HIT_W)
      .call(bandEvents);

    // label collision pass per column
    const shown = new Set();
    for (const col of ['s', 'u', 'd', 'v']) {
      // "Other" first, then bigger nodes win; a label needs LABEL_GAP of clearance from every label already placed
      const placed = [];
      g.nodes.filter((n) => n.col === col)
        .sort((a, b) => (b.other - a.other) || ((b.y1 - b.y0) - (a.y1 - a.y0)))
        .forEach((n) => {
          const cy = (n.y0 + n.y1) / 2;
          if (placed.every((y) => Math.abs(y - cy) >= LABEL_GAP - 0.5)) { shown.add(n.id); placed.push(cy); }
        });
    }

    const nsel = gNodes.selectAll('g.nd')
      .data(g.nodes, (d) => d.id)
      .join(
        (enter) => {
          const ge = enter.append('g').attr('class', 'nd').attr('opacity', 0)
            .attr('transform', (d) => 'translate(' + d.x0 + ',' + d.y0 + ')');
          ge.append('rect');
          ge.append('text').attr('class', 'lbl');
          return ge;
        },
        (update) => update,
        (exit) => exit.call((x) => x.transition(t).attr('opacity', 0).remove()),
      )
      .classed('other', (d) => d.other)
      .classed('asked', (d) => d.col === 'v' && !d.other && !d.own)
      .classed('none', (d) => d.col === 'd' && !d.key);
    nsel.transition(t).attr('opacity', 1).attr('transform', (d) => 'translate(' + d.x0 + ',' + d.y0 + ')');
    nsel.select('rect')
      .style('fill', nodeFill).style('stroke', (d) => (d.col === 'v' && !d.other && !d.own ? nodeFill(d) : null))
      .transition(t)
      .attr('width', (d) => d.x1 - d.x0)
      .attr('height', (d) => Math.max(1, d.y1 - d.y0));
    nsel.select('text').each(function (d) {
      const L = d.L || nodeLabel(d);
      const right = d.col !== 's';
      const sel = d3.select(this);
      sel.attr('text-anchor', right ? 'start' : 'end')
        .classed('mono', !!L.mono && !L.sub)
        .classed('hide', !shown.has(d.id));
      sel.selectAll('tspan').remove();
      sel.append('tspan').attr('class', L.mono ? 'mono' : null).style('font-family', L.mono ? 'var(--mono)' : null).text(L.main);
      if (L.sub) sel.append('tspan').attr('class', 'ip').attr('dx', 6).text(L.sub);
      sel.transition(t)
        .attr('x', right ? (d.x1 - d.x0) + 6 : -6)
        .attr('y', (d.y1 - d.y0) / 2)
        .attr('dy', '0.35em');
    });
    nsel
      .on('mouseenter', (e, d) => { S.hover = { type: 'node', key: d.id }; applyFocus(); showNodeTip(e, d); })
      .on('mousemove', moveTip)
      .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
      .on('click', (e, d) => {
        e.stopPropagation();
        if (d.other) { spreadPage(); return; }
        clickNode(d, e.shiftKey);
      });

    // keep the selection only while it still exists in this view
    if (S.sel && !selectionAlive()) S.sel = null;
    applyFocus();
    if (opt.timeline) drawTimeline(view);
    renderSub(view);
    if (!opt.keepDetail) refreshDetail();
  }

  // ------------------------------------------------------------ pages
  const pagerEl = $('#pager');
  function renderPager(bar, view) {
    pagerEl.hidden = !bar;
    if (!bar) { pagerEl.innerHTML = ''; return; }
    let h = '';
    const P = VIEW.pages;
    if (P && P.length > 1) {
      const page = P[S.page], off = P[0].odd ? 1 : 0;
      const before = new Set();
      for (let i = off; i < S.page; i++) for (const k of P[i].dests) before.add(k);
      const all = new Set(view.convs.map((c) => c.svc)).size;
      const what = page.odd ? 'what stands out: ' + plural(page.convs.length, 'path') + ' scoring ' + StraylogonRules.MEDIUM + ' or more'
        : page.parts ? 'part ' + page.part + ' of ' + page.parts + ' of one service\'s ' + fmtInt(new Set(P.filter((p) => !p.odd && p.dests[0] === page.dests[0]).flatMap((p) => p.convs.map((c) => c.src))).size) + ' sources'
        : page.dests.length === 1 ? 'service ' + fmtInt(before.size + 1) + ' of ' + fmtInt(all)
          : 'services ' + fmtInt(before.size + 1) + '–' + fmtInt(before.size + page.dests.length) + ' of ' + fmtInt(all);
      h += '<button id="pprev" title="Previous page (←)" aria-label="Previous page"' + (S.page ? '' : ' disabled') + '>‹</button>' +
        '<b>Page ' + fmtInt(S.page + 1) + ' of ' + fmtInt(P.length) + '</b>' +
        '<button id="pnext" title="Next page (→)" aria-label="Next page"' + (S.page < P.length - 1 ? '' : ' disabled') + '>›</button>' +
        '<span>' + what + (!page.odd && S.page === off ? ', highest scores first' : '') + '</span>';
    }
    pagerEl.innerHTML = h;
  }
  pagerEl.addEventListener('click', (e) => {
    e.stopPropagation();
    if (e.target.closest('#pprev')) turnPage(-1);
    else if (e.target.closest('#pnext')) turnPage(1);
  });
  function turnPage(dir) {
    if (!VIEW || !VIEW.pages) return;
    const next = S.page + dir;
    if (next < 0 || next >= VIEW.pages.length) return;
    S.page = next;
    S.hover = null; hideTip();
    render({ anim: 300 });
    syncURL(true);
  }
  // a service with too many sources for one page: spread it over as many pages as it takes
  function spreadPage() {
    const page = VIEW && VIEW.pages && VIEW.pages[S.page];
    if (!page || !page.fold) return;
    if (page.odd) { setQuery((S.query + ' score>=' + StraylogonRules.MEDIUM).trim()); return; }
    S.expanded.add(page.dests[0]);
    S.hover = null; hideTip();
    render();
    const n = VIEW.pages.filter((p) => p.dests[0] === page.dests[0] && p.parts).length;
    if (n > 1) toast('Spread over ' + n + ' pages');
  }
  // Clicking a node puts it in the filter bar, which is the only place the filter lives: src:, user: or svc:, replacing
  // only that field. Shift adds it to the field instead (src:a,b). The same click again, or Esc, takes it back out.
  // While Shift is held the picks only go into the bar (and are outlined), so the nodes stay on screen to pick more;
  // letting go of Shift applies them all as one change.
  const FIELD_OF = { s: 'src', u: 'user', d: 'dc', v: 'svc' };
  const valueOf = (nd) => nd.key || 'none';                 // only a controller can be missing: dc:none
  let picking = null;   // the filter being built with shift-clicks
  function clickNode(nd, shift) {
    clearTimeout(qTimer);
    const field = FIELD_OF[nd.col], value = valueOf(nd);
    const q = FE.click(picking != null ? picking : qEl.value.trim(), field, value, shift);
    S.lastClick = FE.has(q, field, value).shown ? { field, value } : null;
    if (S.lastClick) S.clicked.add(field + ':' + value);   // links write a clicked name as a number
    if (shift) {
      picking = q; qEl.value = q;
      gNodes.selectAll('g.nd').classed('picked', (d) => !d.other && FE.has(q, FIELD_OF[d.col], valueOf(d)).shown);
      return;
    }
    picking = null;
    S.hover = null; hideTip();
    // put in: its panel. Taken out again: the overview, which shows the filter as it now is
    S.sel = S.lastClick ? { type: 'node', key: nd.id } : null;
    detail.classList.add('open');
    applyQuery(q, { keepSel: true });
    if (!S.sel && VIEW.pages) {   // added with shift, it may be on a later page: go there
      const col = COLS.find((x) => x.k === nd.col);
      const i = VIEW.pages.findIndex((p) => p.convs.some((c) => col.keys(c).includes(nd.key)));
      if (i > 0) { S.page = i; S.sel = { type: 'node', key: nd.id }; render({ anim: 300 }); }
    }
  }

  // the graph's trail, for links: each account or machine by its number in this log's own list, never by name
  function graphTrail() {
    if (!HG.on) return null;
    return HG.trail.map((k) => k[0] + D.sorted[k[0] === 'a' ? 'accounts' : 'places'].indexOf(k.slice(2)));
  }
  function openTrail(trail) {
    const keys = (trail || []).map((x) => { const n = D.sorted[x[0] === 'a' ? 'accounts' : 'places'][+x.slice(1)]; return n === undefined ? null : x[0] + ':' + n; });
    if (!keys.length || keys.includes(null)) { if (HG.on) closeHostGraph(); return; }
    openHostGraph(keys[0], true);
    for (const k of keys.slice(1)) recenter(k, true);
  }

  function selectionAlive() {
    const s = S.sel;
    if (s.type === 'conv') return VIEW.convMap.has(s.key);
    if (s.type === 'story') return !!storyOf(s.key);
    if (s.type === 'path') return VIEW.graph.paths.has(s.key);
    if (s.type === 'hnode') return VIEW.convs.some((c) => (s.key[0] === 'a' ? c.user === s.key.slice(2) : c.src === s.key.slice(2) || c.svc === s.key.slice(2) || c.legs.some((l) => l.dc === s.key.slice(2))));
    if (s.type === 'mlink') return mapped() && !!MP.g.links.find((l) => l.id === s.key);
    if (s.type === 'node') return VIEW.graph.nodes.some((n) => n.id === s.key);
    return true;
  }

  function focusKeys() {
    const f = S.hover || (S.sel && S.sel.type !== 'help' && S.sel.type !== 'rules' ? S.sel : null);
    if (!f || !VIEW) return null;
    const g = VIEW.graph;
    if (f.type === 'path') return new Set([f.key]);
    if (f.type === 'pair') { const k = new Set(); for (const p of g.paths.values()) if (p.convs.some((c) => c.src + '\n' + c.user === f.key)) k.add(p.key); return k.size ? k : null; }
    if (f.type === 'story') { const s = storyOf(f.key), mine = new Set(s ? s.convs.map((c) => c.i) : []), k = new Set(); for (const p of g.paths.values()) if (p.convs.some((c) => mine.has(c.i))) k.add(p.key); return k.size ? k : null; }
    if (f.type === 'finding') { const mine = new Set(D.J.findings[+f.key].convs), k = new Set(); for (const p of g.paths.values()) if (p.convs.some((c) => mine.has(c.i))) k.add(p.key); return k.size ? k : null; }
    if (f.type === 'node') { const nd = g.nodes.find((n) => n.id === f.key); return nd ? new Set(nd.paths) : null; }
    if (f.type === 'conv') {
      for (const p of g.paths.values()) if (p.convs.some((c) => c.key === f.key)) return new Set([p.key]);
    }
    return null;
  }

  function applyFocus() {
    if (mapped()) { focusMap(); return; }
    const keys = focusKeys();
    svg.classed('focus', !!keys);
    if (!keys) return;
    const hotNodes = new Set();
    for (const k of keys) for (const id of k.split('>')) hotNodes.add(id);
    gLinks.selectAll('path.lnk').classed('hot', (d) => keys.has(d.path.key));
    gNodes.selectAll('g.nd').classed('hot', (d) => hotNodes.has(d.id));
    // bring the hot bands forward, but only if they aren't already: moving the band under the pointer between the press
    // and the release of a click would lose the click
    const hot = gLinks.selectAll('path.lnk.hot').nodes(), kids = gLinks.node().children;
    if (!hot.every((el, i) => kids[kids.length - hot.length + i] === el)) gLinks.selectAll('path.lnk.hot').raise();
  }

  // ------------------------------------------------------------ tooltip
  function placeTip(e) {
    const pad = 16;
    const r = tip.getBoundingClientRect();
    const w = r.width, h = r.height, cx = e.clientX, cy = e.clientY;
    const inChart = e.target && e.target.closest && e.target.closest('#sk');
    const box = $('#sk').getBoundingClientRect();
    const zones = inChart && VIEW && VIEW.zones ? VIEW.zones.map(([a, z]) => [box.left + a, box.left + z]) : [];
    const below = cy + pad, above = cy - h - pad;
    const cands = [[cx + pad, below], [cx - w - pad, below], [cx + pad, above], [cx - w - pad, above]];
    // also try centring the tip in the band-only gap the cursor is in
    const edges = [box.left, ...zones.flat(), box.right].sort((a, b) => a - b);
    for (let i = 0; i < edges.length - 1; i++) {
      const g0 = edges[i], g1 = edges[i + 1];
      if (cx >= g0 && cx <= g1 && g1 - g0 >= w + 8 && !zones.some(([a, z]) => g0 >= a && g1 <= z)) {
        const x = Math.min(Math.max(cx - w / 2, g0 + 4), g1 - w - 4);
        cands.push([x, below], [x, above]);
      }
    }
    let best = cands[0], bestScore = Infinity;
    cands.forEach(([x, y], i) => {
      let s = 0;
      if (x < 4 || x + w > window.innerWidth - 4) s += 1e6;
      if (y < 4 || y + h > window.innerHeight - 4) s += 1e6;
      for (const [a, z] of zones) s += Math.max(0, Math.min(x + w, z) - Math.max(x, a)) * 10;
      s += i * 0.5;
      if (s < bestScore) { bestScore = s; best = [x, y]; }
    });
    tip.style.left = Math.max(4, Math.min(best[0], window.innerWidth - w - 4)) + 'px';
    tip.style.top = Math.max(4, Math.min(best[1], window.innerHeight - h - 4)) + 'px';
  }
  function moveTip(e) { placeTip(e); }
  function hideTip() { tip.classList.remove('on'); }
  function pathTitle(p) { return p.ids.map((id) => (id.slice(2) === '*' ? 'Other' : id.slice(2) || '(controller not in these logs)')).join('  →  '); }
  function topTags(convs, most) {   // the rules behind a band or node, worst first
    const m = new Map();
    for (const c of convs) for (const g of D.J.tags[c.i]) if (g.points >= 10) m.set(g.id, g.points);
    return Array.from(m).sort((a, b) => b[1] - a[1]).slice(0, most || 3).map(([id]) => RULES[id].name);
  }
  function showTip(e, p) {
    const n = p.n, bad = p.fail, says = topTags(p.convs);
    tip.innerHTML = '<div class="t">' + esc(pathTitle(p)) + '</div>' +
      '<div class="r"><span>Sign-ins</span><b>' + fmtInt(n) + '</b></div>' +
      (bad ? '<div class="r"><span>Failed</span><b>' + fmtInt(bad) + '</b></div>' : '') +
      (p.score ? '<div class="r"><span>Score</span><b>' + p.score + '</b></div>' : '') +
      (p.convs.length > 1 ? '<div class="r"><span>Paths</span><b>' + fmtInt(p.convs.length) + '</b></div>' : '') +
      says.map((x) => '<div class="why">' + esc(x) + '</div>').join('');
    tip.classList.add('on');
    placeTip(e);
  }
  function showNodeTip(e, nd) {
    const title = nd.other ? fmtInt(nd.count) + ' other ' + OTHER_OF[nd.col] + '. Click to spread them over more pages' : nd.col === 'd' && !nd.key ? 'The controller that answered isn\'t in these logs' : nd.key + (nd.col === 'v' && svcLabel(nd.key).sub ? '  ' + svcLabel(nd.key).sub : '');
    tip.innerHTML = '<div class="t">' + esc(title) + '</div>' +
      '<div class="r"><span>' + (S.metric === 'failures' ? 'Failed' : 'Sign-ins') + '</span><b>' + fmtInt(nd.raw) + '</b></div>' +
      '<div class="r"><span>Paths</span><b>' + fmtInt(nd.convs.size) + '</b></div>' + (nd.col === 'v' && !nd.other && D.type.get(nd.key) === 1 ? '<div class="r"><span>' + (nd.own ? 'Its own log shows the sign-ins' : 'Asked for. Its own log isn\'t here to confirm it') + '</span></div>' : '') + (nd.score ? '<div class="r"><span>Worst score</span><b>' + nd.score + '</b></div>' : '') +
      (nd.other ? '' : '<div class="r"><span>' + (FE.has(S.query, FIELD_OF[nd.col], valueOf(nd)).shown ? 'Click to take it out of the filter' : 'Click to filter to it; hold Shift to pick several') + '</span></div>');
    tip.classList.add('on');
    placeTip(e);
  }

  // ------------------------------------------------------------ subheader
  function renderSub(view) {
    if (!D) return;
    const L = D.log, st = D.stats, zeek = d3.sum(Object.values(L.zeekCounts));
    const from = Array.from(new Set(st.files.map((f) => f.format))).join(', ');
    const parts = [
      '<span><button class="files" id="files" title="The files that are open: add, remove or save them">' + esc(D.name) + '</button> · ' + (D.demo ? 'synthetic' : esc(from)) + '</span>',
      '<span title="' + esc(Object.entries(L.counts).map(([k, v]) => k + ' ' + EVENT[k] + ': ' + fmtInt(v)).join('\n') + (zeek ? '\nZeek: ' + fmtInt(zeek) : '') + Object.entries(L.cloudCounts).map(([k, v]) => '\nEntra ID, ' + ENTRA.STREAM_NAME[k] + ': ' + fmtInt(v)).join('') + '\nOther events skipped: ' + fmtInt(st.other)) + '">' + fmtInt(L.n) + ' sign-in events</span>',
      '<span title="' + fmtStamp(D.t0) + ' to ' + fmtStamp(D.t1) + '">' + fmtDur(D.t1 - D.t0) + ' from ' + FMT[S.tz].day(at(D.t0)) + ' ' + (isUTC() ? 'UTC' : 'local time') + '</span>',
    ];
    if (view) parts.push('<span>Showing <b>' + fmtInt(view.shown) + '</b> of ' + plural(view.every, 'sign-in') + '</span>');
    const none = !interest().paths, held = S.odd && !none && view && !view.odd;
    parts.push('<button class="chip" id="odd" aria-pressed="' + (S.odd && !none && !held) + '" title="' + (none ? 'No path here scores 40 or more, so everything is shown' : held ? 'Your filter asks for something by name, so everything it matches is shown. Click to keep everything shown when you clear it' : 'Paths that score 40 or more, and what the same account or machine did in the ten minutes around them. Click to show ' + (S.odd ? 'everything' : 'only those')) + '"' + (none ? ' disabled' : '') + '>' + (none ? 'Nothing scores 40: showing everything' : held ? 'Interesting only (paused)' : S.odd ? 'Interesting only' : 'Everything') + '</button>');
    const chip = (id, on, off, shown, n, title) => (n ? '<button class="chip" id="' + id + '" aria-pressed="' + !shown + '" title="' + title + '">' + (shown ? on : off) + ' (' + fmtInt(n) + ')</button>' : '');
    parts.push(chip('machine', 'Hide machinery', 'Machinery hidden', S.machine, D.hidden.machine, 'Computer accounts talking to domain controllers, SYSTEM, desktop window and font sessions, service sign-ins, and managed identities in Azure. Anything that scores 40 or more stays visible.'));
    parts.push(chip('tgt', 'Hide ticket-granting', 'Ticket-granting hidden', S.tgt, D.hidden.tgt, 'Ticket-granting tickets (4768). Drawn, everything would flow to krbtgt. They still count for the rules, and failed ones and those that score 40 or more stay visible.'));
    parts.push(D.ready ? '<button class="chip" id="baseline" aria-pressed="true" title="Compared with ' + esc(D.ready.name) + '. Click to stop">Baseline: ' + fmtDur(D.ready.span) + ' ✕</button>'
      : '<button class="chip" id="baseline" title="Learn what is usual from an older log, for the first-time and sudden-change rules">Add a baseline</button>');
    if (st.bad + st.missing + st.badChunks) parts.push('<span class="err" title="' + esc((st.badChunks ? plural(st.badChunks, 'damaged 64 KB chunk') + ' skipped. ' : '') + (st.missing ? plural(st.missing, 'record') + ' the file says it holds could not be read. ' : '') + (st.bad ? plural(st.bad, 'record') + ' made no sense.' : '')) + '">' + (st.bad + st.missing ? plural(st.bad + st.missing, 'record') + ' unreadable' : plural(st.badChunks, 'damaged chunk')) + '</span>');
    if (st.bareTime) parts.push('<span title="The times in this file name no time zone, so they are read as UTC">times read as UTC</span>');
    $('#sub').innerHTML = parts.join('');
  }
