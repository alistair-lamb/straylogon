  /* straylogon viewer: The map: machines, and the accounts that went from one to another. Double-clicking one, or a Graph
   * button, puts it in the middle of the same map with everything it dealt with.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ map
  // It's laid out over the whole log for the filter and switches in force, and then stands still: the time window and play
  // only hide and show what's on it. Dragging moves one thing, and it stays where it was put.
  const MX = StraylogonMap;
  const MP = { key: '', g: null, at: new Map(), limit: MX.LIMIT, open: new Map(), moved: new Map(), W: 0, H: 0, bows: new Map(), said: [], raf: 0 };
  // one machine or account in the middle. Keys are a:lgrove and m:FILE01; trail is how you got there
  const HG = { on: false, center: null, trail: [], view: null };
  const hgName = (k) => k.slice(2), hgSquare = (k) => k[0] === 'm';
  const mpSvg = d3.select('#mp'), mpRoot = mpSvg.append('g');
  const [mpWires, mpGlow, mpHits, mpLines, mpHeads, mpNodes, mpSay] = Array.from({ length: 7 }, () => mpRoot.append('g'));
  const mpZoom = d3.zoom().scaleExtent([0.4, 5]).on('zoom', (e) => mpRoot.attr('transform', e.transform));
  mpSvg.call(mpZoom).on('dblclick.zoom', null).on('click', () => { if (S.sel) { S.sel = HG.on ? { type: 'hnode', key: HG.center } : null; applyFocus(); refreshDetail(); } });

  // ---- what things look like. A tile's shape and picture say what it is, its colour how much it matters.
  const TINT = ['--c1', '--c7', '--c3', '--c5', '--c6', '--c4'];
  const heroOf = (u) => (MP.g && u ? MP.g.heroes.indexOf(u) : -1), tint = (u) => { const i = heroOf(u); return i < 0 ? null : 'var(' + TINT[i % TINT.length] + ')'; };
  const mapped = () => !!D && !!MP.g && (HG.on || S.view === 'map');
  const GLYPH = {
    workstation: 'M-7,-6.5h14v9h-14zM0,2.5v4M-3.5,6.5h7', server: 'M-7,-7h14v6h-14zM-7,1h14v6h-14zM-4,-4h.01M-4,4h.01M0,-4h4M0,4h4', dc: 'M0,-8L7,-5.2V0C7,4.4 4,7 0,8.4C-4,7 -7,4.4 -7,0V-5.2ZM-2.8,0L-.6,2.2L3,-1.8',
    service: 'M3.4,0A3.4,3.4 0 1 1 -3.4,0A3.4,3.4 0 1 1 3.4,0M0,-7.4V-4.8M0,4.8V7.4M-7.4,0H-4.8M4.8,0H7.4M-5.2,-5.2L-3.5,-3.5M3.5,3.5L5.2,5.2M5.2,-5.2L3.5,-3.5M-3.5,3.5L-5.2,5.2',
    address: 'M7,0A7,7 0 1 1 -7,0A7,7 0 1 1 7,0M-7,0H7M0,-7C3.8,-3.4 3.8,3.4 0,7C-3.8,3.4 -3.8,-3.4 0,-7', domain: 'M0,-7.5L8.2,6.5H-8.2Z', app: 'M-3.6,5.6H4.2A3.4,3.4 0 0 0 4.8,-1.1A5,5 0 0 0 -4.6,-2.2A3.9,3.9 0 0 0 -3.6,5.6Z', entra: 'M-3.6,5.6H4.2A3.4,3.4 0 0 0 4.8,-1.1A5,5 0 0 0 -4.6,-2.2A3.9,3.9 0 0 0 -3.6,5.6ZM-2.2,1.4L-.4,3.2L2.6,-.2', ntlm: 'M-3,-3.4A3,3 0 1 1 1.2,-.8C.3,-.3 0,.4 0,1.6M0,5.4h.01', account: 'M3.3,-3.6A3.3,3.3 0 1 1 -3.3,-3.6A3.3,3.3 0 1 1 3.3,-3.6M-6.4,7.4C-6.4,3.6 -3.4,2 0,2S6.4,3.6 6.4,7.4',
  };
  const ROUND = new Set(['service', 'account', 'address', 'app']);
  const circle = (r) => 'M' + r + ',0A' + r + ',' + r + ' 0 1 1 ' + -r + ',0A' + r + ',' + r + ' 0 1 1 ' + r + ',0Z';
  const tile = (kind, r) => { if (ROUND.has(kind)) return circle(r); const c = r * 0.36, s = r - c; return 'M' + -s + ',' + -r + 'H' + s + 'A' + c + ',' + c + ' 0 0 1 ' + r + ',' + -s + 'V' + s + 'A' + c + ',' + c + ' 0 0 1 ' + s + ',' + r + 'H' + -s + 'A' + c + ',' + c + ' 0 0 1 ' + -r + ',' + s + 'V' + -s + 'A' + c + ',' + c + ' 0 0 1 ' + -s + ',' + -r + 'Z'; };
  const kindAt = (id) => (id.startsWith('a:') ? 'account' : D.kinds.get(id) || 'address');
  const countOf = (n, kind) => fmtInt(n) + ' ' + MX.NAMES[kind][n === 1 ? 0 : 1];
  const mpName = (n) => (n.members ? countOf(n.members.length, n.kind) : n.id === 'krbtgt' ? 'the domain' : n.id === 'NTLM' ? 'server not named' : n.id.startsWith('a:') ? n.id.slice(2) : n.id);
  const mpText = (n) => { const s = mpName(n); return s.length > 30 ? s.slice(0, 29) + '…' : s; };
  let mpFont = null;
  function mpW(text, small) { measureCtx.font = mpFont && !small ? mpFont : (small ? '11px ' : (mpFont = '600 12px ' + getComputedStyle(document.documentElement).getPropertyValue('--sans'))) + (small ? getComputedStyle(document.documentElement).getPropertyValue('--sans') : ''); return measureCtx.measureText(text).width; }
  const mpBand = (x) => StraylogonRules.level(x.score);
  const mapWho = (l) => (l.users.size === 1 ? Array.from(l.users)[0] : fmtInt(l.users.size) + ' accounts');
  const mpColour = (l) => (l.who ? tint(l.who) : l.score >= StraylogonRules.HIGH ? 'var(--s3)' : l.score >= StraylogonRules.MEDIUM ? 'var(--s2)' : 'var(--s0)');
  const mpWide = (l) => (l.score >= StraylogonRules.HIGH ? 3.6 : l.score >= StraylogonRules.MEDIUM ? 2.4 : l.core ? 1.7 : 1.1);
  const mpAlpha = (l) => (l.score >= StraylogonRules.MEDIUM ? 0.95 : l.core ? 0.6 : MP.g.links.length > 150 ? 0.16 : 0.38);

  // ---- which picture is on screen
  function showStage() {
    $('#chart').hidden = HG.on || S.view === 'map';
    $('#mapv').hidden = !HG.on && S.view !== 'map';
    $('#mapv').classList.toggle('one', HG.on);
    $('#view').querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(!HG.on && x.dataset.v === S.view)));
    if (HG.on || S.view === 'map') $('#empty').classList.remove('on');
  }
  $('#view').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b || !D || (b.dataset.v === S.view && !HG.on)) return;
    S.view = b.dataset.v;
    if (S.sel && ['path', 'node', 'hnode', 'mlink'].includes(S.sel.type)) S.sel = null;
    S.hover = null; hideTip();
    if (HG.on) closeHostGraph(true); else showStage();
    render({ anim: 0, timeline: true });
    syncURL(true);
  });
  function openHostGraph(key, quiet) {
    if (!D) return;
    stopPlay();
    HG.on = true; HG.trail = [];
    showStage();
    if (key !== undefined) recenter(key, true);
    if (!quiet) syncURL(true);
  }
  function closeHostGraph(quiet) {
    stopPlay();
    HG.on = false; HG.trail = []; HG.center = null; HG.view = null; S.hover = null;
    showStage();
    if (S.sel && (S.sel.type === 'hnode' || S.sel.type === 'mlink')) S.sel = null;
    if (!quiet) { render({ anim: 0, timeline: true }); syncURL(true); }
  }
  function recenter(key, quiet) {
    if (!HG.on || key === HG.center) return;
    HG.trail.push(key); showHost(key);
    if (!quiet) syncURL(true);
  }
  function hgStepBack(to) {
    if (!HG.on || HG.trail.length < 2) return;
    HG.trail = to == null ? HG.trail.slice(0, -1) : HG.trail.slice(0, to + 1);
    showHost(HG.trail[HG.trail.length - 1]); syncURL(true);
  }
  function showHost(key) {
    HG.center = key; S.sel = { type: 'hnode', key }; S.hover = null;
    hgRefilter();
    detail.classList.add('open');
  }
  // the filter or a switch changed while one thing is in the middle: the same thing, looked at again. It shows everything
  // that thing did, ordinary or not, since it was asked for by name
  function hgRefilter() {
    HG.view = computeView({ allTime: true, all: true });
    renderSub(VIEW);
    drawMap(HG.view, {});
    drawTimeline(hgTimelineView());
    refreshDetail();
  }
  function hgTimelineView() {
    const L = D.log, mask = new Uint8Array(D.n), m = HG.view.mask, name = hgName(HG.center), mine = new Uint8Array(D.convs.length);
    for (const c of HG.view.convs) if (hgSquare(HG.center) ? c.src === name || c.svc === name : c.user === name) mine[c.i] = 1;
    for (let i = 0; i < D.n; i++) if (m[i] && mine[L.conv[i]]) mask[i] = 1;
    return { mask };
  }
  const drawHostGraph = () => { if (HG.on) drawMap(HG.view, {}); };

  // ---- laying it out
  // the accounts that matter over the whole log have the same colour in every picture
  function hues() {
    if (!D.hues || D.hues.J !== D.J) { const g = MX.build(D.convs, { scoreOf, kindOf: (id) => D.kinds.get(id), min: StraylogonRules.MEDIUM }); D.hues = { J: D.J, list: g.heroes.filter(Boolean) }; }
    return D.hues.list;
  }
  function drawMap(view, opt) {
    const box = $('#mapv').getBoundingClientRect(), W = Math.max(280, Math.round(box.width)), H = Math.max(220, Math.round(box.height)), mid = HG.on ? HG.center : '';
    const what = [D.fp, mid, nonTime(S.query), S.machine, S.tgt, view.odd].join('|'), key = [what, S.mapDC, MP.limit, W, H, D.J.info.history, Array.from(MP.open).join()].join('|');
    if (key !== MP.key) {
      if (MP.what !== what) { MP.limit = MX.LIMIT; MP.open = new Map(); MP.moved = new Map(); }
      const whole = HG.on ? view : S.win ? computeView({ allTime: true }) : view, old = MP.at, same = MP.file === D.fp && MP.W === W && MP.H === H;
      const ask = { scoreOf, kindOf: (id) => D.kinds.get(id), limit: MP.limit, center: mid, min: StraylogonRules.MEDIUM, first: hues() }, wide = (n) => mpW(mpText(n));
      const g = MX.build(whole.convs, { ...ask, dcs: S.mapDC && !mid, open: MP.open }), more = !mid && (S.mapDC || MP.open.size);
      // opened bubbles and controllers go into the picture there was, not a new one
      let was = null; if (more) { const plain = MX.build(whole.convs, ask); was = plain.nodes.length ? MX.layout(plain, W, H, d3, wide, null) : null; }
      const at = g.nodes.length ? MX.layout(g, W, H, d3, wide, MP.moved, was) : new Map();
      Object.assign(MP, { g, at, W, H, bows: MX.bows(g.links), what, file: D.fp, key: [what, S.mapDC, MP.limit, W, H, D.J.info.history, Array.from(MP.open).join()].join('|') });
      mpSvg.attr('width', W).attr('height', H);
      if (!same || opt.anim === 0) mpSvg.call(mpZoom.transform, d3.zoomIdentity); else mpSvg.transition().duration(300).call(mpZoom.transform, d3.zoomIdentity);
      paintMap();
      settle(same ? old : new Map());
    }
    // the time window: what's outside it fades out where it stands
    const win = S.win, live = HG.on ? (l) => !win || l.convs.some((c) => c.first <= win[1] && c.last >= win[0]) : ((s) => (l) => l.convs.some((c) => s.has(c.i)))(new Set(view.convs.map((c) => c.i)));
    const on = new Set(MP.g.links.filter(live).map((l) => l.id)), seen = new Set(MP.g.center ? [MP.g.center] : []), who = new Set();
    for (const l of MP.g.links) if (on.has(l.id)) { seen.add(l.a); seen.add(l.b); for (const u of l.users) who.add(u); }
    for (const w of MP.g.wires) if (seen.has(w.a)) seen.add(w.b);
    for (const g of [mpGlow, mpHits, mpLines, mpHeads]) g.selectAll('path').classed('off', (l) => !on.has(l.id));
    mpSay.selectAll('g').classed('off', (l) => !on.has(l.id)); mpNodes.selectAll('g.mn').classed('off', (n) => !seen.has(n.id)); mpWires.selectAll('line').classed('off', (w) => !seen.has(w.a));
    const places = d3.sum(MP.g.nodes, (n) => (seen.has(n.id) && n.kind !== 'account' ? (n.members ? n.members.length : 1) : 0));
    $('#mpcount').textContent = plural(places, 'machine or service', 'machines and services') + (HG.on && !hgSquare(HG.center) ? '' : ', ' + plural(who.size, 'account'));
    $('#mpdc').hidden = HG.on; $('#mpdc').setAttribute('aria-pressed', String(S.mapDC));
    $('#mpmore').hidden = !MP.g.more; $('#mpmore').textContent = 'Show more: ' + fmtInt(MP.g.more) + ' not on the map';
    $('#mpfold').hidden = !MP.g.opened.length;
    $('#hgback').hidden = !HG.on; $('#hgprev').hidden = !HG.on || HG.trail.length < 2;
    $('#hgtitle').innerHTML = HG.on ? HG.trail.map((k, i) => (i === HG.trail.length - 1 ? '<b>' + esc(hgName(k)) + '</b>' : '<button class="crumb" data-i="' + i + '">' + esc(hgName(k)) + '</button>')).join('<span class="sep"> › </span>') : '';
    // whose colour is whose
    $('#mpkey').innerHTML = MP.g.heroes.filter((u) => u && who.has(u)).map((u) => '<button data-u="' + esc(u) + '"><i style="background:' + tint(u) + '"></i>' + esc(u) + '</button>').join('');
    $('#empty').classList.toggle('on', on.size === 0 && !HG.on);
    applyFocus();
  }

  // everything that only changes when the map is laid out again
  function paintMap() {
    const g = MP.g, links = g.links.slice().reverse(), hot = links.filter((l) => l.score >= StraylogonRules.HIGH);   // the worst last, on top
    const ev = (sel) => sel.on('mouseenter', (e, l) => { S.hover = { type: 'mlink', key: l.id }; applyFocus(); }).on('mouseleave', () => { S.hover = null; applyFocus(); }).on('click', (e, l) => { e.stopPropagation(); select({ type: 'mlink', key: l.id }); });
    mpWires.selectAll('line').data(g.wires, (w) => w.id).join('line').attr('class', 'mw');
    mpGlow.selectAll('path').data(hot, (l) => l.id).join('path').attr('class', 'mg').attr('fill', 'none').style('stroke', mpColour).attr('stroke-width', 13);
    mpHits.selectAll('path').data(links, (l) => l.id).join('path').attr('class', 'mh').attr('fill', 'none').call(ev);
    mpLines.selectAll('path').data(links, (l) => l.id).join('path').attr('class', 'ml').attr('fill', 'none').attr('stroke-width', mpWide).style('stroke', mpColour).style('--o', mpAlpha).call(ev).order();
    mpHeads.selectAll('path').data(links.filter((l) => l.core || links.length < 80), (l) => l.id).join('path').attr('class', 'mv').attr('d', (l) => { const k = l.score >= StraylogonRules.MEDIUM ? 1.25 : l.core ? 1 : 0.75; return 'M' + -3 * k + ',' + -4.5 * k + 'L' + 6 * k + ',0L' + -3 * k + ',' + 4.5 * k + 'Z'; }).style('fill', mpColour).style('--o', mpAlpha);
    const ns = mpNodes.selectAll('g.mn').data(g.nodes, (n) => n.id).join((en) => {
      const x = en.append('g'); x.append('circle').attr('class', 'halo'); x.append('path').attr('class', 'stack'); x.append('path').attr('class', 'tile'); x.append('path').attr('class', 'pic'); x.append('text').attr('class', 'cnt'); x.append('text').attr('class', 'nm'); x.append('circle').attr('class', 'grab'); return x;
    }).attr('class', (n) => 'mn ' + mpBand(n) + (n.core ? '' : ' side') + (n.kind === 'dc' || n.kind === 'entra' ? ' dc' : '') + (n.members ? ' many' : '') + (n.id === g.center ? ' mid' : ''));
    ns.select('.halo').attr('r', (n) => MX.size(n) + 9).style('display', (n) => (n.core && n.score >= StraylogonRules.HIGH ? null : 'none'));
    ns.select('.stack').attr('d', (n) => tile(n.kind, MX.size(n))).attr('transform', 'translate(4,-4)').style('display', (n) => (n.members ? null : 'none'));
    ns.select('.tile').attr('d', (n) => tile(n.kind, MX.size(n)));
    ns.select('.pic').attr('d', (n) => GLYPH[n.kind]).attr('transform', (n) => (n.members ? 'translate(0,-7) scale(.95)' : n.core ? 'scale(1.12)' : 'scale(.52)'));
    ns.select('.cnt').attr('y', 13).attr('text-anchor', 'middle').text((n) => (n.members ? fmtInt(n.members.length) : ''));
    ns.select('.nm').attr('y', (n) => MX.size(n) + (n.core ? 14 : 11)).attr('text-anchor', 'middle').text((n) => (n.members ? MX.NAMES[n.kind][1] : mpText(n)));
    ns.select('.grab').attr('r', (n) => Math.max(17, MX.size(n) + 5));
    const crowd = g.nodes.length > 60; ns.select('.nm').classed('hide', (n) => crowd && !n.core);
    ns.on('mouseenter', (e, n) => { if (MP.dragging) return; S.hover = { type: 'mnode', key: n.id }; applyFocus(); }).on('mouseleave', () => { if (MP.dragging) return; S.hover = null; applyFocus(); })
      .on('click', (e, n) => { e.stopPropagation(); if (n.members) { MP.open.set(n.id, (MP.open.get(n.id) || 0) + MX.OPEN); redrawMap(); return; } select({ type: 'hnode', key: n.id.startsWith('a:') ? n.id : 'm:' + n.id }); })
      .on('dblclick', (e, n) => { e.stopPropagation(); if (n.members) return; const k = n.id.startsWith('a:') ? n.id : 'm:' + n.id; if (HG.on) recenter(k); else openHostGraph(k); })
      .call(d3.drag().clickDistance(4).on('start', (e, n) => { MP.dragging = n.id; cancelAnimationFrame(MP.raf); }).on('drag', (e, n) => { n.x += e.dx; n.y += e.dy; MP.moved.set(n.id, [n.x / MP.W, n.y / MP.H]); placeMap(n); }).on('end', () => { MP.dragging = null; sayMap(); placeMap(); }));
    mpGlow.selectAll('path').order(); ns.order();
    sayMap();
  }
  // names on the lines that matter, once for each account from each place, where there's room
  function sayMap() {
    const g = MP.g, taken = g.nodes.filter((n) => n.core || g.nodes.length < 60).map((n) => { const s = MX.size(n), w = Math.max(s, mpW(mpText(n)) / 2); return { x0: n.x - w, x1: n.x + w, y0: n.y - s - 4, y1: n.y + s + 18 }; }), told = new Set(), said = [];
    if (!(HG.on && !hgSquare(HG.center))) for (const l of g.links) {
      if (l.score < StraylogonRules.MEDIUM && !(HG.on && l.who)) continue;
      const text = mapWho(l), k = l.a + '\n' + text, w = mpW(text) / 2 + 7;
      if (told.has(k)) continue;
      const p = MX.line(MP.at.get(l.a), MP.at.get(l.b), MP.bows.get(l.id));
      for (const f of [0.5, 0.42, 0.58, 0.34, 0.66, 0.26]) { const [x, y] = p.at(f), q = { x0: x - w, x1: x + w, y0: y - 10, y1: y + 10 }; if (taken.every((t) => q.x1 < t.x0 || q.x0 > t.x1 || q.y1 < t.y0 || q.y0 > t.y1)) { taken.push(q); told.add(k); said.push({ ...l, f, text, w }); break; } }
    }
    const s = mpSay.selectAll('g').data(said, (l) => l.id).join((en) => { const x = en.append('g').attr('class', 'mt'); x.append('rect').attr('y', -9).attr('height', 18).attr('rx', 9); x.append('text').attr('dy', '0.35em').attr('text-anchor', 'middle'); return x; });
    s.select('rect').attr('x', (l) => -l.w).attr('width', (l) => 2 * l.w).style('stroke', mpColour); s.select('text').text((l) => l.text).style('fill', mpColour);
  }
  // puts everything where its machines are now; only: just what hangs on one of them, while it's dragged
  function placeMap(only) {
    const at = MP.at, near = only ? (l) => l.a === only.id || l.b === only.id : () => true, where = new Map(), path = (l) => { let p = where.get(l.id); if (!p) where.set(l.id, p = MX.line(at.get(l.a), at.get(l.b), MP.bows.get(l.id))); return p; };
    for (const g of [mpGlow, mpHits, mpLines]) g.selectAll('path').filter(near).attr('d', (l) => path(l).d);
    mpHeads.selectAll('path').filter(near).attr('transform', (l) => { const p = path(l); return 'translate(' + p.x.toFixed(1) + ',' + p.y.toFixed(1) + ') rotate(' + p.angle.toFixed(1) + ')'; });
    mpSay.selectAll('g').filter(near).attr('transform', (l) => 'translate(' + path(l).at(l.f).map((v) => v.toFixed(1)).join() + ')');
    mpWires.selectAll('line').filter(near).attr('x1', (w) => at.get(w.a).x).attr('y1', (w) => at.get(w.a).y).attr('x2', (w) => at.get(w.b).x).attr('y2', (w) => at.get(w.b).y);
    mpNodes.selectAll('g.mn').filter((n) => !only || n === only).attr('transform', (n) => 'translate(' + n.x.toFixed(1) + ',' + n.y.toFixed(1) + ')');
  }
  // from where things were to where they are now, so opening a bubble or a machine can be followed by eye
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)');
  function settle(old) {
    cancelAnimationFrame(MP.raf);
    const ends = MP.g.nodes.map((n) => { const from = old.get(n.id) || Array.from(old.values()).find((o) => o.members && o.members.includes(n.id)) || (n.members && old.get(n.members[0])); return { n, x: n.x, y: n.y, fx: from ? from.x : n.x, fy: from ? from.y : n.y }; });
    if (calm.matches || !ends.some((e) => e.fx !== e.x || e.fy !== e.y)) { placeMap(); return; }
    const t0 = performance.now(), step = (now) => {
      const t = Math.min(1, (now - t0) / 420), k = d3.easeCubicInOut(t);
      for (const e of ends) { e.n.x = e.fx + (e.x - e.fx) * k; e.n.y = e.fy + (e.y - e.fy) * k; }
      placeMap();
      if (t < 1) MP.raf = requestAnimationFrame(step);
    };
    MP.finish = () => { cancelAnimationFrame(MP.raf); for (const e of ends) { e.n.x = e.x; e.n.y = e.y; } placeMap(); };
    step(t0);
  }
  function redrawMap() { if (HG.on) drawMap(HG.view, {}); else render({}); }

  // ---- what's lit: the thing under the pointer, or else the thing the panel is about. The rest fades.
  function focusMap() {
    const f = S.hover || S.sel, g = MP.g, has = (l, t) => l.convs.some(t);
    if (!g) return;
    let hot = null, own = null;
    const id = f && (f.type === 'mnode' ? f.key : f.type === 'hnode' ? (f.key[0] === 'a' ? f.key : f.key.slice(2)) : null);
    if (id !== null && id !== undefined && id !== false && !(f.type === 'hnode' && f.key === HG.center)) { own = MP.at.has(id) ? id : (g.nodes.find((n) => n.members && n.members.includes(id)) || {}).id; hot = g.links.filter((l) => l.a === own || l.b === own || (f.type === 'hnode' && f.key[0] === 'a' && l.users.has(f.key.slice(2)))); if (S.mapDC && D.dcs.has(id)) hot = hot.concat(g.links.filter((l) => has(l, (c) => c.legs.some((x) => x.dc === id)))); } else if (f && f.type === 'mlink') hot = g.links.filter((l) => l.id === f.key);
    else if (f && f.type === 'who') hot = g.links.filter((l) => l.users.has(f.key) && (l.who === f.key || heroOf(f.key) < 0));
    else if (f && f.type === 'conv') hot = g.links.filter((l) => has(l, (c) => c.key === f.key));
    else if (f && f.type === 'pair') hot = g.links.filter((l) => has(l, (c) => c.src + '\n' + c.user === f.key));
    else if (f && f.type === 'story') { const s = storyOf(f.key), mine = new Set(s ? s.convs.map((c) => c.i) : []); hot = g.links.filter((l) => has(l, (c) => mine.has(c.i))); }
    else if (f && f.type === 'finding') { const mine = new Set(D.J.findings[+f.key].convs); hot = g.links.filter((l) => has(l, (c) => mine.has(c.i))); }
    if (hot && !hot.length && !own) hot = null;
    const L = new Set(hot && hot.map((l) => l.id)), N = new Set(hot && hot.flatMap((l) => [l.a, l.b])); if (own) N.add(own);
    mpSvg.classed('focus', !!hot);
    for (const x of [mpGlow, mpLines, mpHeads]) x.selectAll('path').classed('hot', (l) => L.has(l.id));
    mpSay.selectAll('g').classed('hot', (l) => L.has(l.id));
    mpNodes.selectAll('g.mn').classed('hot', (n) => N.has(n.id)).classed('on', (n) => !!S.sel && S.sel.type === 'hnode' && (S.sel.key === 'm:' + n.id || S.sel.key === n.id));
    // what it is, in the corner and never over the map
    const say = S.hover && (S.hover.type === 'mnode' ? mapNodeSay(MP.at.get(S.hover.key)) : S.hover.type === 'mlink' ? mapLinkSay(g.links.find((l) => l.id === S.hover.key)) : null);
    if (!say) { $('#mpinfo').classList.remove('on'); return; }
    $('#mpinfo').innerHTML = say;
    // in the corner that hides least of what it's about
    const T = d3.zoomTransform(mpSvg.node()), box = $('#mpinfo'), w = box.offsetWidth + 40, h = box.offsetHeight + 40, inLeft = g.nodes.filter((n) => N.has(n.id) && T.applyX(n.x) < w && T.applyY(n.y) > MP.H - h).length, inRight = g.nodes.filter((n) => N.has(n.id) && T.applyX(n.x) > MP.W - w && T.applyY(n.y) > MP.H - h).length;
    box.classList.toggle('right', inLeft > inRight); box.classList.add('on');
  }
  const mapNow = (convs) => { const v = HG.on ? HG.view : VIEW; return convs.map((c) => v.convMap.get(c.key)).filter(Boolean); };
  const sayRow = (a, b) => '<div class="r"><span>' + a + '</span><b>' + b + '</b></div>';
  function mapLinkSay(l) {
    if (!l) return '';
    const convs = Array.from(new Set(mapNow(l.convs))), bad = d3.sum(convs, (c) => c.fail), nm = (id) => mpName(MP.at.get(id));
    return '<div class="t">' + esc(nm(l.a) + ' → ' + nm(l.b)) + '</div>' + sayRow(esc(mapWho(l)), plural(d3.sum(convs, (c) => c.n), 'sign-in')) + (bad ? sayRow('Failed', fmtInt(bad)) : '') + (l.score ? sayRow('Score', l.score) : '') + topTags(convs).map((x) => '<div class="why">' + esc(x) + '</div>').join('');
  }
  function mapNodeSay(n) {
    if (!n) return '';
    const convs = Array.from(new Set(mapNow(MP.g.links.filter((l) => l.a === n.id || l.b === n.id).flatMap((l) => l.convs))));
    return '<div class="t">' + esc(mpName(n)) + '</div>' + (n.members ? '<div class="who">' + esc(n.members.slice(0, 12).join(', ') + (n.members.length > 12 ? ' and ' + (n.members.length - 12) + ' more' : '')) + '</div>' : '<div class="who">' + esc(cap(kindWord(n.id))) + '</div>') +
      sayRow('Sign-ins', fmtInt(d3.sum(convs, (c) => c.n))) + (n.score ? sayRow('Worst score', n.score) : '') + topTags(convs).map((x) => '<div class="why">' + esc(x) + '</div>').join('') + '<div class="hint">' + (n.members ? 'Click to open it' : n.id === MP.g.center ? 'In the middle' : 'Click for details, double-click to put it in the middle') + '</div>';
  }
  const kindWord = (id) => ({ workstation: 'workstation, going by who signs in to it', server: 'server, going by who signs in to it', dc: 'domain controller', service: 'service account', address: 'address with no known name', domain: 'signing in to the domain itself', app: 'app or API in the cloud', entra: 'Microsoft\'s cloud sign-in service', ntlm: 'an NTLM check that doesn\'t name the server', account: 'account' }[kindAt(id)]);

  // ---- the panel for a machine or account: its worst score, its tags across everything it did, and its paths
  function hostHTML(key) {
    const name = hgName(key), sq = hgSquare(key), v = HG.on ? HG.view : VIEW, mine = byScore(v.convs.filter((c) => (sq ? c.src === name || c.svc === name : c.user === name)));
    const via = sq && S.mapDC && !HG.on && D.dcs.has(name) ? byScore(v.convs.filter((c) => c.legs.some((l) => l.dc === name) && c.src !== name && c.svc !== name)) : [], convs = mine.concat(via);
    if (!convs.length && !HG.on) return null;
    const tags = new Map(), from = mine.filter((c) => c.src === name), to = mine.filter((c) => c.svc === name && c.src !== name), top = mine.length ? scoreOf(mine[0]) : 0;
    for (const c of mine) for (const g of D.J.tags[c.i]) if (!RULES[g.id].context) tags.set(g.id, (tags.get(g.id) || 0) + 1);
    const list = (title, l) => (l.length ? '<h3>' + title + ' (' + fmtInt(l.length) + ')</h3>' + l.slice(0, 150).map((c) => convRow(c)).join('') + (l.length > 150 ? '<p class="note">First 150, worst first.</p>' : '') : '');
    return (HG.on ? '' : '<button class="back" data-act="overview">← Overview</button>') + '<h2 class="mono">' + esc(name) + '</h2><div class="kicker">' + (sq ? esc(cap(kindWord(name))) : 'Account') + ' · ' + plural(convs.length, 'path') + '</div>' +
      (top ? '<div>' + pill(top) + Array.from(tags).sort((a, b) => b[1] - a[1]).map(([id, n]) => '<span class="tag w">' + esc(id) + (n > 1 ? ' ×' + n : '') + '</span>').join('') + '</div>' : '<p class="note">Nothing here scores.</p>') + entityHTML(key) +
      '<div class="acts">' + (key !== HG.center ? '<button data-act="hg-center" data-v="' + esc(key) + '" title="Or double-click it on the map">Put it in the middle</button>' : '') + '<button data-act="hg-sankey" data-v="' + esc(key) + '"' + (sq && !from.length ? ' data-f="svc"' : '') + '>Show it in the Sankey</button>' + (HG.on ? '' : partButtons(sq ? (from.length ? 'src' : 'svc') : 'user', name)) + '</div>' +
      (sq ? list('Signed in from here', from) + list('Signed in to here', to) + list('Answered by it', via) : list('Paths', mine));
  }
  function mapLinkHTML(key) {
    const l = MP.g && MP.g.links.find((x) => x.id === key), convs = l ? byScore(Array.from(new Set(mapNow(l.convs)))) : [];
    if (!convs.length) return null;
    if (convs.length === 1) return convHTML(convs[0]);
    const a = MP.at.get(l.a), b = MP.at.get(l.b);
    return '<button class="back" data-act="overview">← Overview</button><h2 style="font-size:15px">' + esc(mpName(a) + ' → ' + mpName(b)) + '</h2><div class="kicker">' + esc(mapWho(l)) + '</div>' + sums(convs) + '<div class="acts">' + (a.members || l.a.startsWith('a:') ? '' : graphButton('m:' + l.a, 'Graph: source')) + (b.members || l.b.startsWith('a:') ? '' : graphButton('m:' + l.b, 'Graph: target')) + (l.who ? graphButton('a:' + l.who, 'Graph: account') : '') + '</div><h3>Paths</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
  }
  function mapJSON() {
    return { nodes: MP.g.nodes.map((n) => ({ name: mpName(n), kind: n.kind, score: n.score, holds: n.members || undefined })), lines: MP.g.links.map((l) => ({ from: mpName(MP.at.get(l.a)), to: mpName(MP.at.get(l.b)), accounts: Array.from(l.users), sign_ins: l.n, score: l.score })), left_out: MP.g.more };
  }

  $('#hgback').addEventListener('click', () => closeHostGraph());
  $('#hgprev').addEventListener('click', () => hgStepBack());
  $('#hgtitle').addEventListener('click', (e) => { const b = e.target.closest('[data-i]'); if (b) hgStepBack(+b.dataset.i); });
  $('#mpdc').addEventListener('click', () => { S.mapDC = !S.mapDC; redrawMap(); syncURL(true); });
  $('#mpmore').addEventListener('click', () => { MP.limit += MX.LIMIT; redrawMap(); });
  $('#mpfold').addEventListener('click', () => { MP.open = new Map(); redrawMap(); });
  $('#mpfit').addEventListener('click', () => { if (MP.moved.size) { MP.moved = new Map(); MP.key = ''; redrawMap(); } mpSvg.transition().duration(300).call(mpZoom.transform, d3.zoomIdentity); });
  $('#mpkey').addEventListener('mouseover', (e) => { const b = e.target.closest('[data-u]'); if (b) { S.hover = { type: 'who', key: b.dataset.u }; applyFocus(); } });
  $('#mpkey').addEventListener('mouseout', () => { S.hover = null; applyFocus(); });
  $('#mpkey').addEventListener('click', (e) => { const b = e.target.closest('[data-u]'); if (b) select({ type: 'hnode', key: 'a:' + b.dataset.u }); });
  let mpRoT = 0;
  new ResizeObserver(() => { if (D && mapped()) { clearTimeout(mpRoT); mpRoT = setTimeout(() => { if (!mapped()) return; if (HG.on) { drawMap(HG.view, {}); drawTimeline(hgTimelineView()); } else render({ anim: 0, timeline: true, keepDetail: true }); }, 80); } }).observe($('#mapv'));
