/* straylogon map — the whole domain as machines and the accounts that move between them: what goes on it, worst first, and
 * where it sits. Every sign-in goes through a controller, so controllers are left off unless asked for; with them on, all
 * lines run to the middle and the rest is hard to see. No DOM; d3's forces are passed in, so it runs under Node too.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const LIMIT = 150;

  // convs need i, src, user, svc, n, legs. opt: { scoreOf, limit, dcs: draw the controllers, most: links at most }
  // -> { nodes: [{ id, score, n, dc }], links: [{ id, a, b, convs, users, score, n }], wires: [{ a, b, n }], more: machines left out }
  function build(convs, opt) {
    const { scoreOf } = opt, limit = opt.limit || LIMIT, by = new Map(), own = new Map();
    for (const c of convs) {
      if (c.src === c.svc) { own.set(c.src, (own.get(c.src) || 0) + c.n); continue; }   // signed in at the machine itself: nothing moved
      const id = c.src + '\n' + c.svc;
      let l = by.get(id);
      if (!l) by.set(id, l = { id, a: c.src, b: c.svc, convs: [], users: new Set(), score: 0, n: 0 });
      l.convs.push(c); l.users.add(c.user); l.n += c.n; l.score = Math.max(l.score, scoreOf(c));
    }
    const all = Array.from(by.values()).sort((x, y) => y.score - x.score || y.n - x.n || (x.id < y.id ? -1 : 1));
    const nodes = new Map(), links = [], left = new Set();
    const node = (id) => { let x = nodes.get(id); if (!x) nodes.set(id, x = { id, score: 0, n: 0, dc: false }); return x; };
    for (const l of all) {
      const fresh = (nodes.has(l.a) ? 0 : 1) + (nodes.has(l.b) ? 0 : 1);
      if (nodes.size + fresh > limit) { for (const k of [l.a, l.b]) if (!nodes.has(k)) left.add(k); continue; }
      const a = node(l.a), b = node(l.b); links.push(l);
      for (const x of [a, b]) { x.score = Math.max(x.score, l.score); x.n += l.n; }
    }
    for (const k of nodes.keys()) left.delete(k);
    // who asked which controller, as thin lines of their own
    const wires = new Map();
    if (opt.dcs) for (const l of links) for (const c of l.convs) for (const g of c.legs || []) if (g.dc) {
      const d = node(g.dc); d.dc = true;
      if (g.dc === l.a) continue;
      const id = l.a + '\n' + g.dc; let w = wires.get(id); if (!w) wires.set(id, w = { id, a: l.a, b: g.dc, n: 0 }); w.n += g.n;
    }
    return { nodes: Array.from(nodes.values()), links, wires: Array.from(wires.values()), more: left.size };
  }

  // Settles the forces before anything is drawn, then fits the result to the canvas. d3's forces start from fixed places
  // and use their own fixed random numbers, so the same log always gives the same picture.
  function layout(g, W, H, d3, width) {
    const n = g.nodes.length, at = new Map(g.nodes.map((x) => [x.id, x])), degree = new Map();
    for (const l of g.links) for (const k of [l.a, l.b]) degree.set(k, (degree.get(k) || 0) + 1);
    const links = g.links.map((l) => ({ source: l.a, target: l.b })), dcs = g.nodes.filter((x) => x.dc);
    dcs.forEach((x, i) => { const r = dcs.length > 1 ? Math.min(W, H) * 0.09 : 0, a = i / dcs.length * 2 * Math.PI; x.fx = Math.cos(a) * r; x.fy = Math.sin(a) * r; });
    const ratio = Math.max(0.6, Math.min(2.6, W / H)), room = Math.sqrt(W * H / Math.max(6, n));
    const sim = d3.forceSimulation(g.nodes)
      .force('link', d3.forceLink(links).id((x) => x.id).distance(room * 0.8).strength((l) => 0.5 / Math.min(degree.get(l.source.id), degree.get(l.target.id))))
      .force('charge', d3.forceManyBody().strength(-room * 3.2).distanceMax(room * 8))
      .force('x', d3.forceX(0).strength(0.045 / ratio)).force('y', d3.forceY(0).strength(0.045 * ratio))
      .force('collide', d3.forceCollide((x) => 11 + Math.min(28, (width ? width(x.id) : 0) / 4)).iterations(2)).stop();
    sim.tick(n > 300 ? 200 : 320);
    const pad = { l: 26, r: 26, t: 50, b: 26 }, xs = g.nodes.map((x) => x.x), ys = g.nodes.map((x) => x.y);
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
    const wide = width ? Math.max(0, ...g.nodes.map((x) => width(x.id))) + 14 : 0, iw = Math.max(60, W - pad.l - pad.r - wide), ih = Math.max(60, H - pad.t - pad.b);
    const kx = Math.min(iw / Math.max(1, x1 - x0), 2.2), ky = Math.min(ih / Math.max(1, y1 - y0), 2.2);
    const ox = pad.l + (iw - (x1 - x0) * kx) / 2, oy = pad.t + (ih - (y1 - y0) * ky) / 2;
    for (const x of g.nodes) { x.x = ox + (x.x - x0) * kx; x.y = oy + (x.y - y0) * ky; delete x.fx; delete x.fy; }
    return at;
  }

  // Which labels fit, worst machines first: to the right of the dot, or left, above or below it. boxes: what's already taken.
  // On a crowded map only the machines that matter are named; the rest say who they are when pointed at.
  const CROWD = 80, NAMED = 45;
  function labels(nodes, size, width) {
    const taken = nodes.map((x) => ({ x0: x.x - size(x), x1: x.x + size(x), y0: x.y - size(x), y1: x.y + size(x), id: x.id })), out = new Map();
    const clear = (b, id) => taken.every((t) => t.id === id || b.x1 < t.x0 || b.x0 > t.x1 || b.y1 < t.y0 || b.y0 > t.y1);
    const order = nodes.slice().sort((a, b) => b.score - a.score || b.dc - a.dc || b.n - a.n);
    for (const x of nodes.length > CROWD ? order.filter((y, i) => i < NAMED || y.score >= 40 || y.dc) : order) {
      const w = width(x.id), r = size(x) + 4, h = 6;
      for (const [dx, dy, anchor] of [[r, 0, 'start'], [-r, 0, 'end'], [0, -r - 5, 'middle'], [0, r + 6, 'middle']]) {
        const px = x.x + dx, a = anchor === 'start' ? px : anchor === 'end' ? px - w : px - w / 2, b = { x0: a - 1, x1: a + w + 1, y0: x.y + dy - h, y1: x.y + dy + h };
        if (b.x0 < 2 || !clear(b, x.id)) continue;
        taken.push(b); out.set(x.id, { dx, dy, anchor }); break;
      }
    }
    return { at: out, taken };
  }

  const api = { LIMIT, CROWD, build, layout, labels };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonMap = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
