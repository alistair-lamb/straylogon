  /* straylogon viewer: The graph: one account or machine in the middle and everything it dealt with.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ host graph
  // One account or machine in the middle and everything it dealt with around it, worst first, on a ring that fills the canvas.
  // Accounts are round and machines are square; a link always joins one of each. Keys are a:lgrove and m:FILE01.
  // Clicking a neighbour opens its panel; "Put it in the middle", or a double-click, moves the graph to it, and the
  // breadcrumb (or Backspace) steps back. Only one is ever in the middle. Filters and hide lists apply, and the
  // timeline at the bottom drives it, as it does the Sankey; nothing moves while it plays.
  const HGX = StraylogonHostGraph;
  const HG = { on: false, center: null, trail: [], limit: HGX.LIMIT, g: null, nodes: new Map(), edges: new Map(), view: null, maxB: 1 };
  const hgSvg = d3.select('#hg');
  const hgRoot = hgSvg.append('g'), hgEdges = hgRoot.append('g'), hgLabels = hgRoot.append('g'), hgNodes = hgRoot.append('g'), hgMid = hgRoot.append('g');
  const hgZoom = d3.zoom().scaleExtent([0.3, 4]).on('zoom', (e) => hgRoot.attr('transform', e.transform));
  hgSvg.call(hgZoom).on('dblclick.zoom', null);
  const hgName = (k) => k.slice(2);
  const hgSquare = (k) => k[0] === 'm';
  const hgCtx = document.createElement('canvas').getContext('2d');
  let hgFonts = null;
  function hgMeasure(t, kind) {
    const f = hgFonts || (hgFonts = (() => { const cs = getComputedStyle(document.documentElement); return { sans: cs.getPropertyValue('--sans'), mono: cs.getPropertyValue('--mono') }; })());
    hgCtx.font = kind === 'edge' ? '600 10.5px ' + f.mono : kind === 'center' ? '650 12.5px ' + f.sans : '11.5px ' + f.sans;
    return Math.ceil(hgCtx.measureText(t).width) + 1;
  }

  // from the Sankey: a new trail starting at this host
  function openHostGraph(ip, quiet) {
    if (!D) return;
    stopPlay();
    HG.view = computeView({ allTime: true });
    HG.on = true;
    $('#chart').hidden = true; $('#hgv').hidden = false;
    HG.trail = [ip];
    showHost(ip);
    if (!quiet) syncURL(true);
  }
  function closeHostGraph(quiet) {
    stopPlay();
    HG.on = false; HG.trail = []; HG.g = null;
    $('#hgv').hidden = true; $('#chart').hidden = false;
    if (S.sel && (S.sel.type === 'hnode' || S.sel.type === 'hedge')) S.sel = null;
    hideTip();
    if (!quiet) { render({ anim: 0, timeline: true }); syncURL(true); }
  }
  // put a neighbour in the middle; the breadcrumb remembers the way back
  function recenter(ip, quiet) {
    if (!HG.on || ip === HG.center) return;
    HG.trail.push(ip);
    showHost(ip);
    if (!quiet) syncURL(true);
  }
  function hgStepBack(to) {
    if (!HG.on || HG.trail.length < 2) return;
    HG.trail = to == null ? HG.trail.slice(0, -1) : HG.trail.slice(0, to + 1);
    showHost(HG.trail[HG.trail.length - 1]);
    syncURL(true);
  }
  function showHost(ip) {
    HG.center = ip; HG.limit = HGX.LIMIT;
    S.sel = { type: 'hnode', key: ip };
    hideTip();
    hgLayout(true);
    drawTimeline(hgTimelineView());
    refreshDetail();
    detail.classList.add('open');
  }
  // the filter changed while the graph is open: same host, new neighbours
  function hgRefilter() {
    renderSub(VIEW);
    HG.view = computeView({ allTime: true });
    hgLayout(false);
    drawTimeline(hgTimelineView());
    if (S.sel && S.sel.type !== 'hnode' && S.sel.type !== 'hedge') S.sel = null;
    if (S.sel && S.sel.key !== HG.center && !HG.nodes.has(S.sel.type === 'hedge' ? S.sel.key.slice(2) : S.sel.key)) S.sel = { type: 'hnode', key: HG.center };
    refreshDetail();
  }
  $('#hgback').addEventListener('click', () => closeHostGraph());
  $('#hgprev').addEventListener('click', () => hgStepBack());
  $('#hgtitle').addEventListener('click', (e) => { const b = e.target.closest('[data-i]'); if (b) hgStepBack(+b.dataset.i); });
  $('#hgreset').addEventListener('click', () => { if (HG.on) { HG.limit = HGX.LIMIT; hgLayout(true); } });

  // Lays the graph out to fill the canvas, every time it opens, re-centres, grows or the window changes size.
  // Play and the time window only hide and show what's here: they never move it.
  function hgLayout(anim) {
    const box = $('#hg').getBoundingClientRect();
    const W = Math.max(320, Math.round(box.width)), H = Math.max(260, Math.round(box.height));
    hgSvg.attr('width', W).attr('height', H);
    const all = HGX.neighbours(HG.view.convs, HG.center, hgScore);
    const { shown, more } = HGX.cut(all, HG.limit);
    for (const n of shown) {
      n.name = hgName(n.key);
      const tag = n.score >= 15 ? n.convs.flatMap((c) => D.J.tags[c.i]).sort((a, b) => b.points - a.points)[0] : null;
      n.say = tag ? tag.id : '';
    }
    HG.g = HGX.draw(W, H, { id: HG.center, name: hgName(HG.center) }, shown, more, hgMeasure);
    HG.nodes = new Map(HG.g.nodes.map((n) => [n.id, n]));
    HG.edges = new Map(shown.map((n) => ['e:' + n.key, { id: 'e:' + n.key, to: n.key, convs: n.convs, score: n.score, signins: n.signins, out: n.out, in: n.in }]));
    HG.maxB = d3.max(shown, (n) => n.signins) || 1;
    hgSvg.call(hgZoom.transform, d3.zoomIdentity);
    hgCrumbs();
    hgEdges.selectAll('*').remove(); hgLabels.selectAll('*').remove(); hgNodes.selectAll('*').remove(); hgMid.selectAll('*').remove();
    drawHostGraph();
    if (anim) hgRoot.attr('opacity', 0).transition('in').duration(260).attr('opacity', 1);
  }
  function hgCrumbs() {
    const T = HG.trail;
    $('#hgtitle').innerHTML = T.map((ip, i) => i === T.length - 1 ? '<b title="' + esc(ip) + '">' + esc(hgName(ip)) + '</b>'
      : '<button class="crumb" data-i="' + i + '" title="Put ' + esc(ip) + ' back in the middle">' + esc(hgName(ip)) + '</button>').join('<span class="sep"> › </span>');
    $('#hgprev').hidden = T.length < 2;
    $('#hgnote').textContent = [S.query ? 'filtered: ' + S.query : '', S.machine ? '' : 'machinery hidden', S.tgt ? '' : 'ticket-granting hidden'].filter(Boolean).join(' · ');
  }

  // the timeline's histogram shows its own sign-ins while the graph is open
  function hgTimelineView() {
    const L = D.log, mask = new Uint8Array(D.n), m = HG.view.mask, name = hgName(HG.center), mine = new Uint8Array(D.convs.length);
    for (const c of HG.view.convs) if (hgSquare(HG.center) ? c.src === name || c.svc === name : c.user === name) mine[c.i] = 1;
    for (let i = 0; i < D.n; i++) if (m[i] && mine[L.conv[i]]) mask[i] = 1;
    return { mask };
  }
  // a hidden label shows while its node or edge is hovered
  function hgPeek(id, on) {
    hgNodes.selectAll('g.hgn').filter((d) => d.id === id).select('text').classed('peek', on);
    hgLabels.selectAll('text').filter((d) => d.id === id).classed('peek', on);
  }
  // round for an account, square for a machine or service, the same area either way
  function hgDot(sel, id, r) {
    sel.each(function (d) { const q = hgSquare(id(d)), k = q ? r(d) * 0.9 : r(d); d3.select(this).attr('x', -k).attr('y', -k).attr('width', 2 * k).attr('height', 2 * k).attr('rx', q ? Math.min(3, k * 0.35) : k); });
  }
  // The timeline's window, or the whole log: a connection shows while it overlaps the window. Play slides the
  // window at its own width, so connections arrive and leave; one that leaves fades out (see the .off style).
  function drawHostGraph() {
    if (!HG.on || !HG.g) return;
    const g = HG.g, c = g.center, sel = S.sel || {};
    const win = S.win || [D.t0, D.t1];
    const live = (d) => d.more || HGX.live(HG.edges.get('e:' + d.id).convs, win);
    const at = (d, f) => ({ tx: c.x + (d.x - c.x) * f, ty: c.y + (d.y - c.y) * f });
    hgEdges.selectAll('line').data(g.nodes, (d) => d.id).join((en) => en.append('line').call(hgEdgeEvents))
      .attr('class', (d) => 'hge ' + d.band + (sel.type === 'hedge' && sel.key === 'e:' + d.id ? ' on' : ''))
      .classed('off', (d) => !live(d))
      .attr('x1', c.x).attr('y1', c.y).attr('x2', (d) => d.x).attr('y2', (d) => d.y)
      .attr('stroke-width', (d) => d.more ? 1 : HGX.width(d.signins, HG.maxB) + (d.score >= HGX.HIGH ? 1.5 : 0))
      .sort((a, b) => a.score - b.score);   // the worst on top
    hgLabels.selectAll('text').data(g.nodes.filter((d) => d.edgeText), (d) => d.id).join('text')
      .attr('class', (d) => 'hgl ' + d.band + (d.edgeLabel ? '' : ' hide'))
      .classed('off', (d) => !live(d))
      .attr('x', (d) => (d.edgeLabel || at(d, 0.55)).tx).attr('y', (d) => (d.edgeLabel || at(d, 0.55)).ty).attr('dy', '0.35em')
      .text((d) => d.edgeText);
    const ns = hgNodes.selectAll('g.hgn').data(g.nodes, (d) => d.id).join((en) => { const x = en.append('g').call(hgNodeEvents); x.append('rect').attr('class', 'dot'); x.append('text'); return x; })
      .attr('class', (d) => 'hgn ' + d.band + (sel.type === 'hnode' && sel.key === d.id ? ' on' : ''))
      .classed('off', (d) => !live(d))
      .attr('transform', (d) => 'translate(' + d.x + ',' + d.y + ')');
    ns.select('rect.dot').call(hgDot, (d) => d.id, (d) => d.r);
    ns.select('text').attr('class', (d) => d.label ? null : 'hide').each(function (d) {
      const L = d.label || { tx: d.side === 'r' ? d.r + 5 + d.x : d.x - d.r - 5, ty: d.y, anchor: d.side === 'r' ? 'start' : 'end' };
      d3.select(this).attr('x', L.tx - d.x).attr('y', L.ty - d.y).attr('dy', '0.35em').attr('text-anchor', L.anchor).text(d.text);
    });
    // the middle, on top of everything, its label on a solid background so nothing runs through it
    const m = hgMid.selectAll('g.hgn').data([c], (d) => d.id).join((en) => { const x = en.append('g').call(hgMidEvents); x.append('rect').attr('class', 'dot'); x.append('rect').attr('class', 'bg'); x.append('text'); return x; })
      .attr('class', 'hgn center' + (sel.type === 'hnode' && sel.key === c.id ? ' on' : ''))
      .attr('transform', 'translate(' + c.x + ',' + c.y + ')');
    m.select('rect.dot').call(hgDot, (d) => d.id, () => c.r);
    m.select('rect.bg').attr('x', c.box.x0 - c.x).attr('y', c.box.y0 - c.y).attr('width', c.box.x1 - c.box.x0).attr('height', c.box.y1 - c.box.y0).attr('rx', 4);
    m.select('text').attr('x', 0).attr('y', (c.box.y0 + c.box.y1) / 2 - c.y).attr('dy', '0.35em').attr('text-anchor', 'middle').text(c.text);
    const n = g.nodes.filter((d) => !d.more && live(d)).length;
    $('#hgcount').textContent = hgSquare(HG.center) ? plural(n, 'account') : plural(n, 'machine or service', 'machines and services');
  }
  const hgEdgeEvents = (sel) => sel
    .on('mouseenter', (e, d) => { if (d.more) return; hgPeek(d.id, true); tip.innerHTML = hgEdgeTip(HG.edges.get('e:' + d.id)); tip.classList.add('on'); placeTip(e); })
    .on('mousemove', moveTip)
    .on('mouseleave', (e, d) => { hgPeek(d.id, false); hideTip(); })
    .on('click', (e, d) => { e.stopPropagation(); if (d.more) return; select({ type: 'hedge', key: 'e:' + d.id }); drawHostGraph(); });
  const hgNodeEvents = (sel) => sel
    .on('mouseenter', (e, d) => { hgPeek(d.id, true); tip.innerHTML = hgNodeTip(d); tip.classList.add('on'); placeTip(e); })
    .on('mousemove', moveTip)
    .on('mouseleave', (e, d) => { hgPeek(d.id, false); hideTip(); })
    .on('click', (e, d) => {
      e.stopPropagation(); hideTip();
      if (d.more) { HG.limit += HGX.LIMIT; hgLayout(false); return; }
      select({ type: 'hnode', key: d.id });
      drawHostGraph();
    })
    .on('dblclick', (e, d) => { e.stopPropagation(); if (!d.more) recenter(d.id); });
  const hgMidEvents = (sel) => sel
    .on('mouseenter', (e, d) => { tip.innerHTML = '<div class="t">' + esc(hgName(d.id)) + '</div><div class="r"><span>In the middle</span></div>'; tip.classList.add('on'); placeTip(e); })
    .on('mousemove', moveTip).on('mouseleave', hideTip)
    .on('click', (e, d) => { e.stopPropagation(); select({ type: 'hnode', key: d.id }); drawHostGraph(); });
  function hgEdgeTip(d) {
    const mid = HG.center, says = topTags(d.convs), acct = hgSquare(mid) ? d.to : mid, mach = hgSquare(mid) ? mid : d.to;
    // out: the account reached it, seen from the account; the account used it, seen from the machine
    const from = hgSquare(mid) ? d.out : d.in, to = hgSquare(mid) ? d.in : d.out;
    return '<div class="t">' + esc(hgName(acct)) + (from && to ? ' signed in from and to ' : from ? ' signed in from ' : ' signed in to ') + esc(hgName(mach)) + '</div>' +
      '<div class="r"><span>Sign-ins</span><b>' + fmtInt(d.signins) + '</b></div>' +
      (d.score ? '<div class="r"><span>Score</span><b>' + d.score + '</b></div>' : '') +
      '<div class="r"><span>Paths</span><b>' + fmtInt(d.convs.length) + '</b></div>' + says.map((x) => '<div class="why">' + esc(x) + '</div>').join('');
  }
  function hgNodeTip(d) {
    if (d.more) return '<div class="t">' + fmtInt(d.more) + ' more</div><div class="r"><span>Click for the next ' + HGX.LIMIT + '</span></div>';
    return '<div class="t">' + esc(hgName(d.id)) + '</div>' +
      '<div class="r"><span>Worst score</span><b>' + d.score + '</b></div>' +
      '<div class="r"><span>Sign-ins</span><b>' + fmtInt(d.signins) + '</b></div>' +
      '<div class="r"><span>Click for details, double-click to put it in the middle</span></div>';
  }

  // the panel for an account or machine: its worst score, its tags across everything it did, and its paths, worst first
  function hostHTML(key) {
    const name = hgName(key), sq = hgSquare(key);
    const convs = byScore(HG.view.convs.filter((c) => (sq ? c.src === name || c.svc === name : c.user === name)));
    const tags = new Map();
    for (const c of convs) for (const g of D.J.tags[c.i]) if (!RULES[g.id].context) tags.set(g.id, (tags.get(g.id) || 0) + 1);
    const top = convs.length ? hgScore(convs[0]) : 0, serves = sq && !convs.some((c) => c.src === name);
    let h = '<h2 class="mono">' + esc(name) + '</h2><div class="kicker">' + (sq ? cap(kindOf(name)) : 'Account') + ' · ' + plural(convs.length, 'path') + '</div>';
    if (top) h += '<div>' + pill(top) + Array.from(tags).sort((a, b) => b[1] - a[1]).map(([id, n]) => '<span class="tag w">' + esc(id) + (n > 1 ? ' ×' + n : '') + '</span>').join('') + '</div>';
    else h += '<p class="note">Nothing here scores.</p>';
    h += entityHTML(key);
    h += '<div class="acts">' + (key !== HG.center ? '<button data-act="hg-center" data-v="' + esc(key) + '" title="Or double-click it in the graph">Put it in the middle</button>' : '') +
      '<button data-act="hg-sankey" data-v="' + esc(key) + '"' + (serves ? ' data-f="svc"' : '') + '>Show it in the Sankey</button></div>';
    h += '<h3>Paths</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
    return h;
  }
  function edgeHTML(e) {
    if (!e) return null;
    if (e.convs.length === 1) return convHTML(e.convs[0]);
    return '<h2 class="mono" style="font-size:14px">' + esc(hgName(HG.center)) + ' ⇄ ' + esc(hgName(e.to)) + '</h2>' +
      '<div class="kicker">' + e.convs.length + ' paths between these two</div>' + sums(e.convs) +
      '<h3>Paths</h3>' + byScore(e.convs).slice(0, 200).map((c) => convRow(c)).join('');
  }
  const hgScore = scoreOf;

  hgSvg.on('click', () => { if (S.sel && S.sel.key !== HG.center) { S.sel = { type: 'hnode', key: HG.center }; refreshDetail(); drawHostGraph(); } });
  let hgRoT = 0;
  new ResizeObserver(() => { if (HG.on) { clearTimeout(hgRoT); hgRoT = setTimeout(() => { if (HG.on) { hgLayout(false); drawTimeline(hgTimelineView()); } }, 80); } }).observe($('#hgv'));
