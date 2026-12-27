  /* straylogon viewer: From the filter to a view: the paths to draw, and the Sankey's graph.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ query language (src/query.js)
  const FE = StraylogonFilterEdit;
  const ALIAS = FE.ALIAS;
  const FIELDS = StraylogonQuery.FIELDS;
  const queryCtx = () => (D ? { log: D.log, domain: D.log.domain, domains: D.log.domains, tags: (i) => D.J.tags[i], score: (i) => D.J.score[i], t0: D.t0, t1: D.t1, utc: isUTC() } : {});
  const compileQuery = (q) => StraylogonQuery.compile(q, queryCtx());

  // ------------------------------------------------------------ compute a view
  function lowerBound(t) {
    const ts = D.log.t;
    let lo = 0, hi = D.n;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (ts[mid] < t) lo = mid + 1; else hi = mid; }
    return lo;
  }
  const metricOf = (c) => (S.metric === 'failures' ? c.fail : c.n);
  const fmtMetric = (v) => (S.metric === 'failures' ? fmtInt(v) + ' failed' : plural(v, 'sign-in'));

  // Which events the filter and the two "hidden" switches keep. It doesn't depend on the time, so a drag or play reuses
  // it (never change it in place). A path that scores medium or more is never hidden, whatever kind it is.
  // "Interesting only" keeps the paths that stand out and what happened around them. It steps aside when nothing stands
  // out, and when the filter asks for something by name.
  function interest() { return D.J.near || (D.J.near = StraylogonInterest.around(D.log, D.J, StraylogonRules.MEDIUM, undefined, followUps())); }
  const oddOn = (Q) => S.odd && interest().paths > 0 && !Q.wants.all;
  function eventMask(Q, all) {
    const odd = !all && oddOn(Q), key = nonTime(S.query) + '|' + S.machine + '|' + S.tgt + '|' + odd, had = all ? D.maskAll : D.mask;
    if (had && had.key === key) return had;
    const L = D.log, n = D.n, bits = new Uint8Array(n), { conv, hide, flags } = L, score = D.J.score;
    const show = new Uint8Array(L.convSrc.length).fill(1);
    if (Q.path) for (let c = 0; c < show.length; c++) show[c] = Q.path(c) ? 1 : 0;
    const machine = S.machine || Q.wants.machine, tgt = S.tgt || Q.wants.tgt;
    const total = new Uint8Array(show.length), near = odd ? interest().mask : null;
    let every = 0;
    for (let i = 0; i < n; i++) {
      if (flags[i] & FLAG.ABSORBED) continue;
      const h = hide[i], c = conv[i];
      if (h && (h === HIDE.NEVER || !((h === HIDE.TGT ? tgt : machine) || score[c] >= StraylogonRules.MEDIUM))) continue;
      total[c] = 1; every++;
      if (near && !near[i]) continue;
      if (show[c] && (!Q.row || Q.row(i))) bits[i] = 1;
    }
    D.convTotal = d3.sum(total);
    return (D[all ? 'maskAll' : 'mask'] = { key, bits, every, odd });
  }

  // when the filter leaves nothing: how much it matches once everything hidden is shown
  function hiddenMatches() {
    if (!nonTime(S.query).trim()) return 0;
    const was = [S.machine, S.tgt]; S.machine = S.tgt = true;
    const n = computeView({ all: true }).shown; [S.machine, S.tgt] = was; return n;
  }

  function computeView(opt) {
    const win = opt && opt.allTime ? null : S.win;
    const Q = compileQuery(S.query);
    $('#qbox').classList.toggle('bad', Q.errors.length > 0);
    $('#qbox').title = Q.errors.join('\n');
    const M = eventMask(Q, opt && opt.all), L = D.log, mask = M.bits, nC = D.convs.length;
    const nL = L.legConv.length, okL = new Uint32Array(nL), badL = new Uint32Array(nL), legsOf = new Map();
    const ok = new Uint32Array(nC), bad = new Uint32Array(nC);
    const a = win ? lowerBound(win[0]) : 0, z = win ? lowerBound(win[1]) : D.n;
    for (let i = a; i < z; i++) if (mask[i]) { if (L.flags[i] & FLAG.FAIL) badL[L.leg[i]]++; else okL[L.leg[i]]++; }
    for (let l = 0; l < nL; l++) { const n = okL[l] + badL[l], c = L.legConv[l]; if (!n) continue; ok[c] += okL[l]; bad[c] += badL[l]; const x = { i: c, dc: L.legVia[l] < 0 ? '' : L.places[L.legVia[l]], n, fail: badL[l] }; x.v = metricOf(x); const a = legsOf.get(c); if (a) a.push(x); else legsOf.set(c, [x]); }
    const convMap = new Map(), convs = [];
    for (let i = 0; i < nC; i++) {
      const n = ok[i] + bad[i];
      if (!n) continue;
      const c = { ...D.convs[i], n, fail: bad[i], v: 0, legs: legsOf.get(i) };
      c.v = metricOf(c);
      if (c.v <= 0 || (Q.conv && !Q.conv(c))) continue;
      convs.push(c);
      convMap.set(c.key, c);
    }
    convs.sort((x, y) => y.v - x.v);
    return { convs, convMap, mask, total: D.convTotal, every: M.every, odd: M.odd, shown: d3.sum(convs, (c) => c.n) };
  }

  // ------------------------------------------------------------ graph
  function scaleFn() {
    if (S.scale === 'sqrt') return Math.sqrt;
    if (S.scale === 'log') return (v) => Math.log1p(v) + 0.2;
    return (v) => v;
  }

  const COLS = [
    { k: 's', keys: (c) => [c.src] },
    { k: 'u', keys: (c) => [c.user] },
    { k: 'd', keys: (c) => c.legs.map((l) => l.dc) },     // the controllers that answered, '' when their log isn't here
    { k: 'v', keys: (c) => [c.svc] },
  ];
  const scoreOf = (c) => D.J.score[c.i];
  const OTHER_OF = { s: 'sources', u: 'accounts', d: 'controllers', v: 'targets' };

  // Everything on one screen: each column's top N, the rest folded into Other. If anything has to be folded, the chart
  // goes to pages instead (see render).
  function buildGraph(view, H, trim) {
    const auto = Math.max(5, Math.floor(H / 21));
    const keep = {}, counts = {};
    for (const col of COLS) {
      const tot = new Map();
      for (const c of view.convs) col.keys(c).forEach((k, j) => tot.set(k, (tot.get(k) || 0) + (col.k === 'd' ? c.legs[j].v : c.v)));
      const ranked = Array.from(tot).sort((a, b) => b[1] - a[1]);
      let lim = auto;
      if (ranked.length <= lim + 1) lim = ranked.length;
      if (trim && trim[col.k]) lim = Math.max(1, lim - trim[col.k]);   // labels didn't fit: fold the smallest into Other
      keep[col.k] = new Set(ranked.slice(0, lim).map((r) => r[0]));
      counts[col.k] = { all: ranked.length, shown: Math.min(lim, ranked.length), other: ranked.length - lim };
    }
    return assemble(view.convs, keep, counts, 900);
  }

  // One page: all of its sources, accounts and services, unless it has more of them than fit.
  function buildPage(page, cap) {
    const keep = {}, counts = {};
    for (const col of COLS) {
      const dc = col.k === 'd', k = page.fold || dc ? StraylogonPager.keepTop(dc ? page.convs.flatMap((c) => c.legs) : page.convs, cap, dc ? (l) => l.dc : (c) => col.keys(c)[0], scoreOf) : null;
      const all = new Set(page.convs.flatMap(col.keys)).size;
      keep[col.k] = k;
      counts[col.k] = { all, shown: k ? k.size : all, other: k ? all - k.size : 0 };
    }
    return assemble(page.convs, keep, counts, 6000);
  }

  // A band is a source, an account, the controller that answered and a target. The score belongs to the source, account
  // and target, so it's the same on every controller's share.
  // keep[col]: the keys that get their own node, or null for all of them. The rest share that column's Other node.
  let VIEW_ODD = false;   // is the view being drawn "interesting only"?
  function assemble(convs, keep, counts, maxPaths) {
    const sc = scaleFn();
    const paths = new Map();
    for (const c of convs) for (const l of c.legs) {
      if (l.v <= 0) continue;
      const ids = [['s', c.src], ['u', c.user], ['d', l.dc], ['v', c.svc]].map(([col, k]) => col + ':' + (!keep[col] || keep[col].has(k) ? k : '*'));
      const pk = ids.join('>');
      let p = paths.get(pk);
      if (!p) { p = { key: pk, ids, v: 0, n: 0, fail: 0, convs: [], score: 0 }; paths.set(pk, p); }
      p.v += l.v; p.n += l.n; p.fail += l.fail;
      if (p.convs[p.convs.length - 1] !== c) p.convs.push(c);
      p.score = Math.max(p.score, scoreOf(c));
    }
    // guard against pathological fan-out
    let plist = Array.from(paths.values()).sort((a, b) => b.v - a.v);
    if (plist.length > maxPaths) plist = plist.sort((a, b) => b.score - a.score || b.v - a.v).slice(0, maxPaths);
    const nodes = new Map();
    const node = (id) => {
      let nd = nodes.get(id);
      if (!nd) {
        const col = id[0], key = id.slice(2), other = key === '*';
        nd = { id, col, key, other, raw: 0, paths: [], convs: new Set(), score: 0, own: false };
        if (other) nd.count = counts[col].other;
        nodes.set(id, nd);
      }
      return nd;
    };
    const links = [];
    for (const p of plist) {
      const all = p.ids.map(node), [a, b, d, z] = all;
      const w = sc(p.v);
      for (const nd of all) { nd.raw += p.v; nd.paths.push(p.key); for (const c of p.convs) nd.convs.add(c.i); nd.score = Math.max(nd.score, p.score); }
      if (p.convs.some((c) => c.own)) z.own = true;
      if (S.colorBy === 'score') [p.color, p.opacity] = shadeOf(p.score);
      else { p.color = 'var(--c' + (S.colorBy === 'src' ? (a.other ? 0 : D.colSrc.get(a.key) || 0) : (b.other ? 0 : D.colUser.get(b.key) || 0)) + ')'; p.opacity = 0.45; }
      if (VIEW_ODD && p.score < StraylogonRules.MEDIUM) p.opacity = 0.22;   // there for context
      links.push({ key: p.key + '#1', path: p, source: a.id, target: b.id, value: w });
      links.push({ key: p.key + '#2', path: p, source: b.id, target: d.id, value: w });
      links.push({ key: p.key + '#3', path: p, source: d.id, target: z.id, value: w });
    }
    return { nodes: Array.from(nodes.values()), links, counts, paths: new Map(plist.map((p) => [p.key, p])) };
  }
