  /* straylogon viewer: The map: machines, and who went from one to another, for the whole view at once.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ map
  // It's laid out over the whole log for the filter and switches in force, before it's drawn, and then stands still: the
  // time window and play only hide and show what's on it.
  const MP = { key: '', g: null, at: null, limit: StraylogonMap.LIMIT, live: null };
  const mpSvg = d3.select('#mp'), mpRoot = mpSvg.append('g'), mpWires = mpRoot.append('g'), mpHits = mpRoot.append('g'), mpLinks = mpRoot.append('g'), mpNodes = mpRoot.append('g'), mpTexts = mpRoot.append('g');
  const mpZoom = d3.zoom().scaleExtent([0.4, 6]).on('zoom', (e) => mpRoot.attr('transform', e.transform));
  mpSvg.call(mpZoom).on('dblclick.zoom', null).on('click', () => { if (S.sel) { S.sel = null; applyFocus(); refreshDetail(); } });
  const mpBand = (score) => StraylogonRules.level(score);
  const mpSize = (n) => (n.dc ? 9 : 3 + Math.min(6, 1.4 * Math.log10(1 + n.n)) + (n.score >= StraylogonRules.HIGH ? 1.5 : 0));
  const mpW = (t) => textW(t, 'mono');
  const mpName = (id) => (id === 'krbtgt' ? 'the domain (krbtgt)' : id === 'NTLM' ? 'NTLM, server not named' : id);
  const mpDiamond = (n) => !n.dc && D.type.get(n.id) >= 2;

  // which of the three pictures is on screen
  function showStage() {
    $('#hgv').hidden = !HG.on;
    $('#chart').hidden = HG.on || S.view === 'map';
    $('#mapv').hidden = HG.on || S.view !== 'map';
    $('#view').querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(!HG.on && x.dataset.v === S.view)));
    if (HG.on || S.view === 'map') $('#empty').classList.remove('on');
  }
  $('#view').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b || !D || (b.dataset.v === S.view && !HG.on)) return;
    S.view = b.dataset.v;
    if (S.sel && ['path', 'node', 'mnode', 'mlink'].includes(S.sel.type)) S.sel = null;
    S.hover = null; hideTip();
    if (HG.on) closeHostGraph(true); else showStage();
    render({ anim: 0, timeline: true });
    syncURL(true);
  });

  function drawMap(view, opt) {
    const box = $('#mapv').getBoundingClientRect(), W = Math.max(280, Math.round(box.width)), H = Math.max(220, Math.round(box.height));
    const key = [D.fp, nonTime(S.query), S.machine, S.tgt, view.odd, S.mapDC, MP.limit, W, H, D.J.info.history].join('|');
    if (key !== MP.key) {
      if (MP.key && MP.key.split('|').slice(0, 5).join() !== key.split('|').slice(0, 5).join()) MP.limit = StraylogonMap.LIMIT;
      const whole = S.win ? computeView({ allTime: true }) : view;
      MP.g = StraylogonMap.build(whole.convs, { scoreOf, limit: MP.limit, dcs: S.mapDC });
      MP.at = MP.g.nodes.length ? StraylogonMap.layout(MP.g, W, H, d3, (id) => mpW(mpName(id))) : new Map();
      MP.key = [D.fp, nonTime(S.query), S.machine, S.tgt, view.odd, S.mapDC, MP.limit, W, H, D.J.info.history].join('|');
      mpSvg.attr('width', W).attr('height', H).call(mpZoom.transform, d3.zoomIdentity);
      paintMap();
    }
    MP.live = new Set(view.convs.map((c) => c.i));
    const on = (l) => l.convs.some((c) => MP.live.has(c.i)), seen = new Set();
    for (const l of MP.g.links) if (on(l)) { seen.add(l.a); seen.add(l.b); }
    for (const w of MP.g.wires) if (seen.has(w.a)) seen.add(w.b);
    mpLinks.selectAll('path.ml').classed('off', (l) => !on(l)); mpHits.selectAll('path.mh').classed('off', (l) => !on(l)); mpTexts.selectAll('text.mt').classed('off', (l) => !on(l));
    mpNodes.selectAll('g.mn').classed('off', (n) => !seen.has(n.id)); mpWires.selectAll('line').classed('off', (w) => !seen.has(w.a));
    const who = new Set(); for (const l of MP.g.links) if (on(l)) for (const c of l.convs) if (MP.live.has(c.i)) who.add(c.user);
    $('#mpcount').textContent = plural(seen.size, 'machine or service', 'machines and services') + ', ' + plural(who.size, 'account');
    $('#mpdc').setAttribute('aria-pressed', String(S.mapDC));
    $('#mpmore').hidden = !MP.g.more; $('#mpmore').textContent = 'Show more: ' + fmtInt(MP.g.more) + ' not on the map';
    $('#empty').classList.toggle('on', seen.size === 0);
    applyFocus();
    if (opt.anim) mpRoot.attr('opacity', 1);
  }
  // everything that only changes when the map is laid out again
  function paintMap() {
    const g = MP.g, at = MP.at, most = d3.max(g.links, (l) => l.n) || 1, wide = (l) => StraylogonHostGraph.width(l.n, most) * 0.8 + (l.score >= StraylogonRules.HIGH ? 1.2 : 0);
    // two machines that sign in to each other get two lines, bowed apart; an arrow says which way
    const both = new Set(g.links.map((l) => l.id)), line = (l) => {
      const a = at.get(l.a), b = at.get(l.b), dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, ra = mpSize(a) + 1, rb = mpSize(b) + 5, bow = both.has(l.b + '\n' + l.a) ? 14 : 0;
      const x1 = a.x + dx / d * ra, y1 = a.y + dy / d * ra, x2 = b.x - dx / d * rb, y2 = b.y - dy / d * rb;
      return bow ? 'M' + x1 + ',' + y1 + 'Q' + ((x1 + x2) / 2 - dy / d * bow) + ',' + ((y1 + y2) / 2 + dx / d * bow) + ' ' + x2 + ',' + y2 : 'M' + x1 + ',' + y1 + 'L' + x2 + ',' + y2;
    };
    let defs = mpSvg.select('defs'); if (defs.empty()) defs = mpSvg.insert('defs', 'g');
    defs.selectAll('marker').data(Object.keys(SHADE)).join('marker').attr('id', (k) => 'mk-' + k).attr('viewBox', '0 0 8 8').attr('refX', 2).attr('refY', 4).attr('markerWidth', 7).attr('markerHeight', 7).attr('markerUnits', 'userSpaceOnUse').attr('orient', 'auto').selectAll('path').data((k) => [k]).join('path').attr('d', 'M0,0L8,4L0,8Z').style('fill', (k) => SHADE[k][0]);
    const links = g.links.slice().reverse();                // the worst last, on top
    mpWires.selectAll('line').data(g.wires, (w) => w.id).join('line').attr('class', 'mw').attr('x1', (w) => at.get(w.a).x).attr('y1', (w) => at.get(w.a).y).attr('x2', (w) => at.get(w.b).x).attr('y2', (w) => at.get(w.b).y);
    const ev = (sel) => sel.on('mouseenter', (e, l) => { S.hover = { type: 'mlink', key: l.id }; applyFocus(); tip.innerHTML = mapLinkTip(l); tip.classList.add('on'); placeTip(e); }).on('mousemove', moveTip).on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); }).on('click', (e, l) => { e.stopPropagation(); select({ type: 'mlink', key: l.id }); });
    mpHits.selectAll('path.mh').data(links, (l) => l.id).join('path').attr('class', 'mh').attr('fill', 'none').attr('d', line).call(ev);
    mpLinks.selectAll('path.ml').data(links, (l) => l.id).join('path').attr('class', 'ml').attr('d', line).attr('stroke-width', wide).attr('marker-end', (l) => (l.score < StraylogonRules.MEDIUM && g.links.length > 150 ? null : 'url(#mk-' + mpBand(l.score) + ')'))
      .style('stroke', (l) => shadeOf(l.score)[0]).style('stroke-opacity', (l) => (l.score >= StraylogonRules.MEDIUM ? shadeOf(l.score)[1] : g.links.length > 150 ? 0.13 : VIEW_ODD ? 0.4 : 0.35)).call(ev).order();
    const placed = StraylogonMap.labels(g.nodes, mpSize, (id) => mpW(mpName(id)));
    const ns = mpNodes.selectAll('g.mn').data(g.nodes, (n) => n.id).join((en) => { const x = en.append('g'); x.append('rect').attr('class', 'dot'); x.append('text').attr('dy', '0.35em'); return x; })
      .attr('class', (n) => 'mn' + (n.dc ? ' dc' : '')).attr('transform', (n) => 'translate(' + n.x + ',' + n.y + ')');
    ns.select('rect').each(function (n) { const r = mpSize(n) * (mpDiamond(n) ? 0.88 : 0.92); d3.select(this).attr('x', -r).attr('y', -r).attr('width', 2 * r).attr('height', 2 * r).attr('rx', Math.min(3, r * 0.35)).attr('transform', mpDiamond(n) ? 'rotate(45)' : null).style('fill', n.dc ? null : shadeOf(n.score)[0]); });
    ns.select('text').each(function (n) { const p = placed.at.get(n.id) || { dx: mpSize(n) + 4, dy: 0, anchor: 'start' }; d3.select(this).attr('class', placed.at.has(n.id) ? null : 'hide').attr('x', p.dx).attr('y', p.dy).attr('text-anchor', p.anchor).text(mpName(n.id)); });
    ns.on('mouseenter', (e, n) => { S.hover = { type: 'mnode', key: n.id }; applyFocus(); tip.innerHTML = mapNodeTip(n); tip.classList.add('on'); placeTip(e); }).on('mousemove', moveTip).on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
      .on('click', (e, n) => { e.stopPropagation(); hideTip(); select({ type: 'mnode', key: n.id }); }).on('dblclick', (e, n) => { e.stopPropagation(); hideTip(); openHostGraph('m:' + n.id); });
    // who, on the lines that stand out, where there's room
    const said = [], told = new Set();                    // once for each account from each machine
    for (const l of g.links) {
      if (l.score < StraylogonRules.MEDIUM) break;
      const a = at.get(l.a), b = at.get(l.b), text = mapWho(l), w = mpW(text) + 4;
      if (told.has(l.a + '\n' + text)) continue;
      for (const f of [0.5, 0.4, 0.6, 0.3, 0.7]) { const x = a.x + (b.x - a.x) * f, y = a.y + (b.y - a.y) * f, q = { x0: x - w / 2, x1: x + w / 2, y0: y - 7, y1: y + 7 }; if (placed.taken.every((t) => q.x1 < t.x0 || q.x0 > t.x1 || q.y1 < t.y0 || q.y0 > t.y1)) { told.add(l.a + '\n' + text); placed.taken.push(q); said.push({ ...l, x, y, text }); break; } }
    }
    mpTexts.selectAll('text.mt').data(said, (l) => l.id).join('text').attr('class', 'mt').attr('x', (l) => l.x).attr('y', (l) => l.y).attr('dy', '0.35em').text((l) => l.text);
  }
  const mapWho = (l) => (l.users.size === 1 ? Array.from(l.users)[0] : fmtInt(l.users.size) + ' accounts');
  const mapNow = (convs) => convs.map((c) => VIEW.convMap.get(c.key)).filter(Boolean);
  function mapLinkTip(l) {
    const convs = mapNow(l.convs), bad = d3.sum(convs, (c) => c.fail);
    return '<div class="t">' + esc(l.a + '  →  ' + mpName(l.b)) + '</div><div class="r"><span>' + esc(mapWho(l)) + '</span><b>' + plural(d3.sum(convs, (c) => c.n), 'sign-in') + '</b></div>' + (bad ? '<div class="r"><span>Failed</span><b>' + fmtInt(bad) + '</b></div>' : '') + (l.score ? '<div class="r"><span>Score</span><b>' + l.score + '</b></div>' : '') + topTags(convs).map((x) => '<div class="why">' + esc(x) + '</div>').join('');
  }
  const mapAt = (id) => VIEW.convs.filter((c) => c.src === id || c.svc === id);
  function mapNodeTip(n) {
    const convs = n.dc ? VIEW.convs.filter((c) => c.legs.some((l) => l.dc === n.id)) : mapAt(n.id);
    return '<div class="t">' + esc(mpName(n.id)) + '</div><div class="r"><span>' + (n.dc ? 'Domain controller: it answered' : 'From here, or to here') + '</span><b>' + plural(d3.sum(convs, (c) => c.n), 'sign-in') + '</b></div>' + (n.score ? '<div class="r"><span>Worst score</span><b>' + n.score + '</b></div>' : '') + '<div class="r"><span>Click for details, double-click for its graph</span></div>';
  }
  function mapNodeHTML(id) {
    const dc = S.mapDC && D.dcs.has(id), from = byScore(VIEW.convs.filter((c) => c.src === id)), to = byScore(VIEW.convs.filter((c) => c.svc === id)), via = dc ? byScore(VIEW.convs.filter((c) => c.legs.some((l) => l.dc === id) && c.src !== id && c.svc !== id)) : [];
    if (!from.length && !to.length && !via.length) return null;
    const list = (title, l) => (l.length ? '<h3>' + title + ' (' + fmtInt(l.length) + ')</h3>' + l.slice(0, 100).map((c) => convRow(c)).join('') + (l.length > 100 ? '<p class="note">First 100, worst first.</p>' : '') : '');
    return '<button class="back" data-act="overview">← Overview</button><h2 class="mono">' + esc(mpName(id)) + '</h2><div class="kicker">' + cap(kindOf(id)) + '</div>' + entityHTML('m:' + id) + sums(from.concat(to.filter((c) => c.src !== id), via)) +
      '<div class="acts">' + graphButton('m:' + id, 'Graph') + partButtons(from.length ? 'src' : to.length ? 'svc' : 'dc', id) + '</div>' + list('Signed in from here', from) + list('Signed in to here', to) + list('Answered by it', via);
  }
  function mapLinkHTML(key) {
    const [a, b] = key.split('\n'), convs = byScore(VIEW.convs.filter((c) => c.src === a && c.svc === b));
    if (!convs.length) return null;
    if (convs.length === 1) return convHTML(convs[0]);
    return '<button class="back" data-act="overview">← Overview</button><h2 class="mono" style="font-size:14px">' + esc(a + ' → ' + mpName(b)) + '</h2><div class="kicker">' + plural(convs.length, 'account') + '</div>' + sums(convs) + '<div class="acts">' + graphButton('m:' + a, 'Graph: source') + graphButton('m:' + b, 'Graph: target') + '</div><h3>Paths</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
  }
  // what's lit: the thing under the pointer, or else the thing the panel is about
  function focusMap() {
    const f = S.hover || S.sel, g = MP.g;
    if (!g) return;
    let hot = null;
    if (f && f.type === 'mnode') hot = g.links.filter((l) => l.a === f.key || l.b === f.key || (D.dcs.has(f.key) && S.mapDC && l.convs.some((c) => c.legs.some((x) => x.dc === f.key))));
    else if (f && f.type === 'mlink') hot = g.links.filter((l) => l.id === f.key);
    else if (f && f.type === 'conv') hot = g.links.filter((l) => l.convs.some((c) => c.key === f.key));
    else if (f && f.type === 'pair') hot = g.links.filter((l) => l.convs.some((c) => c.src + '\n' + c.user === f.key));
    else if (f && f.type === 'finding') { const mine = new Set(D.J.findings[+f.key].convs); hot = g.links.filter((l) => l.convs.some((c) => mine.has(c.i))); }
    if (hot && !hot.length && f.type !== 'mnode') hot = null;
    const L = new Set(hot && hot.map((l) => l.id)), N = new Set(hot && hot.flatMap((l) => [l.a, l.b])); if (hot && f.type === 'mnode') N.add(f.key);
    mpSvg.classed('focus', !!hot);
    mpLinks.selectAll('path.ml').classed('hot', (l) => L.has(l.id)); mpTexts.selectAll('text.mt').classed('hot', (l) => L.has(l.id));
    mpNodes.selectAll('g.mn').classed('hot', (n) => N.has(n.id)).classed('on', (n) => !!S.sel && S.sel.type === 'mnode' && S.sel.key === n.id);
  }
  function mapJSON() {
    return { machines: MP.g.nodes.map((n) => ({ name: n.id, score: n.score, controller: n.dc || undefined })), lines: MP.g.links.map((l) => ({ from: l.a, to: l.b, accounts: Array.from(l.users), sign_ins: l.n, score: l.score })), left_out: MP.g.more };
  }
  const mapAgain = () => { render({ anim: 0 }); syncURL(true); };
  $('#mpdc').addEventListener('click', () => { S.mapDC = !S.mapDC; mapAgain(); });
  $('#mpmore').addEventListener('click', () => { MP.limit += StraylogonMap.LIMIT; mapAgain(); });
  $('#mpfit').addEventListener('click', () => mpSvg.transition().duration(300).call(mpZoom.transform, d3.zoomIdentity));
  let mpRoT = 0;
  new ResizeObserver(() => { if (S.view === 'map' && !HG.on && D) { clearTimeout(mpRoT); mpRoT = setTimeout(() => { if (S.view === 'map' && !HG.on) render({ anim: 0, timeline: true, keepDetail: true }); }, 80); } }).observe($('#mapv'));
