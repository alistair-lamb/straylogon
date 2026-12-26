/* straylogon map — who went where, as machines joined by the accounts that moved between them. What matters is laid out in
 * the middle, what happened around it is small and at the edge, and a fan of alike things is one bubble until it's opened.
 * Works out what is on the map and where it sits. No DOM; d3's forces are passed in, so it runs under Node too.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const LIMIT = 150, FOLD = 5, FOLD_PLAIN = 10, COLOURS = 6, OPEN = 40;
  const NAMES = { workstation: ['workstation', 'workstations'], server: ['server', 'servers'], dc: ['controller', 'controllers'], service: ['service account', 'service accounts'], address: ['address', 'addresses'], domain: ['domain', 'domains'], ntlm: ['unnamed server', 'unnamed servers'], app: ['cloud app', 'cloud apps'], entra: ['Entra ID', 'Entra ID'], account: ['account', 'accounts'] };

  // What each place in a log is. Nothing in a sign-in log says "workstation", so a machine that several different people
  // sign in to over the network is taken for a server, and one that people only sign in from for a workstation. One with a
  // single account that goes round many others from it, as backup and monitoring do, is a server too. desks: the machines
  // the rules took for one person's computer, which stay that however many accounts an intruder brings.
  function kinds(L, desks) {
    const mine = new Set(desks || []), out = new Map(), dcs = new Set(L.dcs), into = new Map(), from = new Map(), round = new Map();
    for (let c = 0; c < L.convSrc.length; c++) {
      const u = L.convUser[c], s = L.convSrc[c], v = L.convSvc[c];
      if (L.svcType[v] === 5) { if (!from.has(s)) from.set(s, -1); continue; }
      if (L.isMachine[u] || L.isSystem[u]) continue;
      if (!from.has(s)) from.set(s, u); else if (from.get(s) !== u) from.set(s, -1);
      if (s !== v && L.svcType[v] === 1) { round.set(s, (round.get(s) || 0) + 1); let x = into.get(v); if (!x) into.set(v, x = new Set()); if (x.size < 4) x.add(u); }
    }
    L.places.forEach((p, i) => {
      const t = L.svcType[i], reached = into.has(i) ? into.get(i).size : 0;
      out.set(p, i === L.entra ? 'entra' : t === 5 ? 'app' : dcs.has(i) ? 'dc' : t === 3 ? 'domain' : t === 4 ? 'ntlm' : t === 2 ? 'service' : /^[\d.]+$|:/.test(p) ? 'address' : (reached >= 4 && !mine.has(p)) || !from.has(i) || (reached >= 2 && from.get(i) >= 0 && round.get(i) >= 10) ? 'server' : 'workstation');
    });
    return out;
  }

  // convs need i, src, user, svc, n, legs. opt: { scoreOf, kindOf(id), min: the score that matters, limit, dcs: draw the
  // controllers, open: Map of bubble id -> how many to show, first: accounts that have a colour already, in order, center: 'm:WS1' or 'a:lgrove' for one machine or account }
  // -> { nodes: [{ id, kind, score, n, core, members }], links: [{ id, a, b, who, users, convs, score, n, core }],
  //      wires: [{ id, a, b }], heroes: [accounts, by which colour is theirs], more: how many were left out, plain }
  function build(convs, opt) {
    const { scoreOf, kindOf } = opt, min = opt.min === undefined ? 40 : opt.min, open = opt.open || new Map(), mid = opt.center || '', me = mid.slice(2);
    if (mid) convs = convs.filter((c) => (mid[0] === 'a' ? c.user === me : c.src === me || c.svc === me));
    // the accounts worth a colour: the ones that did something worth a look to a named target; around one machine, anyone
    const rank = new Map();
    for (const c of convs) {
      const s = scoreOf(c), k = kindOf(c.svc);
      if (!mid && (s < min || k === 'domain')) continue;
      const r = rank.get(c.user) || [0, 0]; rank.set(c.user, [Math.max(r[0], k === 'domain' ? Math.min(s, min - 1) : s), r[1] + (mid ? c.n : 1)]);
    }
    const top = mid[0] === 'a' ? [me] : Array.from(rank).sort((x, y) => y[1][0] - x[1][0] || y[1][1] - x[1][1] || (x[0] < y[0] ? -1 : 1)).slice(0, COLOURS).map(([u]) => u), hero = new Set(top), heroes = Array(COLOURS).fill('');
    // an account keeps its colour from one picture to the next
    const first = (opt.first || []).slice(0, COLOURS); first.forEach((u, i) => { if (hero.has(u)) heroes[i] = u; });
    for (const u of top) if (!heroes.includes(u)) { let i = heroes.findIndex((x, k) => !x && !first[k]); if (i < 0) i = heroes.indexOf(''); heroes[i] = u; }

    const by = new Map(), add = (a, b, c, score) => {
      const who = hero.has(c.user) ? c.user : '', id = a + '\n' + b + '\n' + who;
      let l = by.get(id);
      if (!l) by.set(id, l = { id, a, b, who, users: new Set(), convs: [], score: 0, n: 0, core: false });
      l.convs.push(c); l.users.add(c.user); l.n += c.n; if (score > l.score) l.score = score;
    };
    for (const c of convs) {
      const s = scoreOf(c);
      if (mid[0] === 'a') { add(c.src, mid, c, s); if (c.src !== c.svc) add(mid, c.svc, c, s); } else if (c.src !== c.svc) add(c.src, c.svc, c, s);   // signed in at the machine itself: nothing moved
    }
    let links = Array.from(by.values()).sort((x, y) => y.score - x.score || y.n - x.n || (x.id < y.id ? -1 : 1));
    const plain = !links.some((l) => l.score >= min) && !mid;
    for (const l of links) l.core = plain || !!mid || l.score >= min;

    // ---- fans: one end the same, the other ends alike, and nothing else that matters about them
    const center = mid[0] === 'm' ? me : mid, ends = new Map(), end = (k, l) => { let x = ends.get(k); if (!x) ends.set(k, x = []); x.push(l); };
    for (const l of links) if (l.core) { end(l.a, l); end(l.b, l); }
    const groups = new Map(), kind = (id) => (id.startsWith('a:') ? 'account' : kindOf(id));
    for (const [k, l] of ends) {
      if (l.length !== 1 || k === center || kind(k) === 'domain') continue;
      const out = l[0].b === k, hub = out ? l[0].a : l[0].b, level = l[0].score >= min ? 1 : 0, id = '+' + (out ? '>' : '<') + '|' + hub + '|' + l[0].who + '|' + kind(k) + '|' + level;
      let g = groups.get(id); if (!g) groups.set(id, g = { id, hub, kind: kind(k), members: [], score: 0 }); g.members.push([k, l[0]]); if (l[0].score > g.score) g.score = l[0].score;
    }
    const inside = new Map(), bubbles = new Map(), opened = [];
    for (const g of groups.values()) {
      if (g.members.length < (plain || (mid && g.score < min) ? FOLD_PLAIN : FOLD)) continue;
      g.members.sort((x, y) => y[1].score - x[1].score || y[1].n - x[1].n || (x[0] < y[0] ? -1 : 1));
      const show = open.get(g.id) || 0; if (show) opened.push(g.id);
      const rest = g.members.slice(show); if (rest.length < 2) continue;
      for (const [k] of rest) inside.set(k, g.id);
      bubbles.set(g.id, { id: g.id, kind: g.kind, members: rest.map(([k]) => k) });
    }
    if (inside.size) {
      const merged = new Map();
      for (const l of links) {
        const a = inside.get(l.a) || l.a, b = inside.get(l.b) || l.b, id = a + '\n' + b + '\n' + l.who, m = merged.get(id);
        if (a === b) continue;
        if (!m) { merged.set(id, a === l.a && b === l.b ? l : { ...l, id, a, b, users: new Set(l.users), convs: l.convs.slice() }); continue; }
        for (const u of l.users) m.users.add(u); for (const c of l.convs) m.convs.push(c); m.n += l.n; m.score = Math.max(m.score, l.score); m.core = m.core || l.core;
      }
      links = Array.from(merged.values()).sort((x, y) => y.score - x.score || y.n - x.n || (x.id < y.id ? -1 : 1));
    }

    const nodes = new Map(), kept = [], left = new Set(), limit = opt.limit || LIMIT;
    const node = (id) => { let x = nodes.get(id); if (!x) { const b = bubbles.get(id); nodes.set(id, x = { id, kind: b ? b.kind : kind(id), score: 0, n: 0, core: false, members: b ? b.members : null }); } return x; };
    if (mid && links.length) node(center).core = true;
    for (const l of links) {
      const fresh = (nodes.has(l.a) ? 0 : 1) + (nodes.has(l.b) ? 0 : 1);
      if (nodes.size + fresh > limit) { for (const k of [l.a, l.b]) if (!nodes.has(k)) left.add(k); continue; }
      const a = node(l.a), b = node(l.b); kept.push(l);
      for (const x of [a, b]) { x.score = Math.max(x.score, l.score); x.n += l.n; x.core = x.core || l.core; }
    }
    for (const k of nodes.keys()) left.delete(k);
    // who asked which controller, as faint lines of their own
    const wires = new Map();
    if (opt.dcs) for (const l of kept) if (!l.a.startsWith('a:')) for (const c of l.convs) for (const g of c.legs || []) if (g.dc) {
      const d = node(g.dc); d.core = true;
      const id = l.a + '\n' + g.dc; if (g.dc !== l.a && !wires.has(id)) wires.set(id, { id, a: l.a, b: g.dc });
    }
    return { nodes: Array.from(nodes.values()), links: kept, wires: Array.from(wires.values()), heroes, more: left.size, plain, opened, center };
  }

  const size = (x) => (x.members ? 22 : x.core ? 15 : 7);    // half an icon's height

  // Pushes boxes (icon and name together) apart until none touch. fixed ones stay; the rest stay in the window.
  function separate(nodes, box, B, rounds) {
    for (let r = 0; r < (rounds || 120); r++) {
      let moved = false;
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        if (a.pin && b.pin) continue;
        const p = box(a), q = box(b), ox = p.w + q.w - Math.abs(a.x - b.x), oy = p.h + q.h - Math.abs(a.y + p.dy - b.y - q.dy);
        if (ox <= 0 || oy <= 0) continue;
        moved = true;
        const both = a.pin || b.pin ? 1 : 0.5;
        if (ox < oy) { const d = (a.x < b.x || (a.x === b.x && i < j) ? -1 : 1) * (ox * both + 0.5); if (!a.pin) a.x += d; if (!b.pin) b.x -= d; } else { const d = (a.y < b.y || (a.y === b.y && i < j) ? -1 : 1) * (oy * both + 0.5); if (!a.pin) a.y += d; if (!b.pin) b.y -= d; }
      }
      for (const a of nodes) if (!a.pin) { const p = box(a); a.x = Math.max(B.x0 + p.w, Math.min(B.x1 - p.w, a.x)); a.y = Math.max(B.y0 + p.h - p.dy, Math.min(B.y1 - p.h - p.dy, a.y)); }
      if (!moved) return;
    }
  }

  // Where everything sits, in a W x H window. width(node) -> the width of its name in pixels. moved: Map of id -> [x, y] for
  // what the person dragged, as shares of the window. was: where things were before a bubble was opened, to stay close to it. The same log always gives the same picture: d3's forces start from
  // fixed places and use their own fixed random numbers.
  function layout(g, W, H, d3, width, moved, was) {
    const B = { x0: 10, x1: W - 10, y0: 52, y1: H - 12 }, core = g.nodes.filter((x) => x.core), rest = g.nodes.filter((x) => !x.core), many = rest.length > 45;
    const box = (x) => { const s = size(x), named = x.core || !many; return { w: Math.max(s, named ? Math.min(200, width(x)) / 2 : 0) + 5, h: s + (named ? 8 : 0) + 4, dy: named ? 7 : 0 }; };
    const cx = W / 2, cy = (B.y0 + B.y1) / 2;
    if (g.center) sides(g, B, box, cx, cy);
    else {
      const at = new Map(core.map((x) => [x.id, x])), links = g.links.concat(g.wires).filter((l) => at.has(l.a) && at.has(l.b)).map((l) => ({ source: l.a, target: l.b }));
      const reach = Math.max(120, Math.min(210, Math.sqrt(W * H / Math.max(4, core.length)) * 0.75));
      let near = 0;
      if (was) for (const x of core) {
        const old = was.get(x.id), hub = old || Array.from(was.values()).find((o) => o.members && o.members.includes(x.id)) || (x.members && was.get(x.members[0]));
        if (!hub) continue;
        const a = near++ * 2.4, r = old ? 0 : 18 + 4 * Math.sqrt(near); x.x = hub.x - cx + Math.cos(a) * r; x.y = hub.y - cy + Math.sin(a) * r;
      }
      d3.forceSimulation(core).alpha(near ? 0.5 : 1).force('link', d3.forceLink(links).id((x) => x.id).distance(reach).strength(0.35)).force('charge', d3.forceManyBody().strength(-reach * 7)).force('x', d3.forceX(0).strength(0.05 * Math.min(1, H / W))).force('y', d3.forceY(0).strength(0.05 * Math.max(1, W / H)))
        .force('collide', d3.forceCollide((x) => box(x).w * 0.7 + 14)).stop().tick(320);
      // what matters gets the middle; the edge is kept for the rest
      const mx = rest.length ? W * 0.13 : 46, my = rest.length ? H * 0.12 : 26, I = { x0: B.x0 + mx, x1: B.x1 - mx, y0: B.y0 + my, y1: B.y1 - my };
      if (core.length) {
        const xs = core.map((x) => x.x), ys = core.map((x) => x.y), x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
        const kx = Math.min(1.9, (I.x1 - I.x0 - 90) / Math.max(1, x1 - x0)), ky = Math.min(1.9, (I.y1 - I.y0 - 50) / Math.max(1, y1 - y0));
        for (const x of core) { x.x = cx + (x.x - (x0 + x1) / 2) * kx; x.y = cy - 6 + (x.y - (y0 + y1) / 2) * ky; }
        separate(core, box, I);
      }
      around(g, core, rest, B, box, cx, cy, many, d3);
    }
    if (moved) for (const x of g.nodes) { const m = moved.get(x.id); if (m) { x.x = m[0] * W; x.y = m[1] * H; } }
    for (const x of g.nodes) { delete x.pin; delete x.vx; delete x.vy; delete x.index; }
    return new Map(g.nodes.map((x) => [x.id, x]));
  }
  // what isn't part of it, round the edge on the side of whatever it touched
  function around(g, core, rest, B, box, cx, cy, many, d3) {
    if (!rest.length) return;
    const at = new Map(core.map((x) => [x.id, x])), lean = new Map(), all = new Map(rest.map((x) => [x.id, x]));
    for (const l of g.links) for (const [k, o] of [[l.a, l.b], [l.b, l.a]]) if (all.has(k) && at.has(o) && !lean.has(k)) lean.set(k, Math.atan2(at.get(o).y - cy, at.get(o).x - cx));
    for (const l of g.links) for (const [k, o] of [[l.a, l.b], [l.b, l.a]]) if (all.has(k) && !lean.has(k) && lean.has(o)) lean.set(k, lean.get(o) + 0.12);
    let stray = 0; for (const l of g.links) for (const k of [l.a, l.b]) if (all.has(k) && !lean.has(k)) { const o = k === l.a ? l.b : l.a; lean.set(k, lean.has(o) ? lean.get(o) + 0.16 : 2.4 + 1.9 * stray++); }
    const rx = (B.x1 - B.x0) / 2 - 34, ry = (B.y1 - B.y0) / 2 - 16;
    rest.sort((x, y) => lean.get(x.id) - lean.get(y.id) || (x.id < y.id ? -1 : 1));
    rest.forEach((x, i) => { const a = lean.get(x.id) + (i % 5 - 2) * 0.05; const k = 1 / Math.max(Math.abs(Math.cos(a)), Math.abs(Math.sin(a))); x.x = cx + Math.cos(a) * rx * Math.min(k, 1.25); x.y = cy + Math.sin(a) * ry * Math.min(k, 1.25); });
    for (const x of core) x.pin = true;
    if (many) {
      for (const x of core) { x.fx = x.x; x.fy = x.y; }
      d3.forceSimulation(core.concat(rest)).force('charge', d3.forceManyBody().strength((x) => (x.pin ? -500 : -70)).distanceMax(260)).force('x', d3.forceX(cx).strength(0.02)).force('y', d3.forceY(cy).strength(0.05)).force('collide', d3.forceCollide((x) => (x.pin ? 44 : 13))).stop().tick(160);
      for (const x of core) { delete x.fx; delete x.fy; }
    }
    separate(core.concat(rest), box, B, many ? 40 : 160);
  }
  // one machine or account in the middle: what it was signed in to from on the left, what it reached on the right
  function sides(g, B, box, cx, cy) {
    const mid = g.nodes.find((x) => x.id === g.center), left = [], right = [], to = new Set(g.links.filter((l) => l.a === g.center).map((l) => l.b));
    for (const x of g.nodes) if (x !== mid) (to.has(x.id) ? right : left).push(x);
    if (mid) { mid.x = left.length && right.length ? cx : left.length ? cx + (B.x1 - B.x0) * 0.2 : cx - (B.x1 - B.x0) * 0.2; mid.y = cy; }
    const H = B.y1 - B.y0, put = (l, dir) => {
      l.sort((a, b) => b.score - a.score || !!a.members - !!b.members || b.n - a.n || (a.id < b.id ? -1 : 1));
      const rows = Math.max(3, Math.floor(H / 58)), cols = Math.ceil(l.length / rows), room = (dir > 0 ? B.x1 - mid.x : mid.x - B.x0) - 70, first = Math.min(room, cols > 1 ? room * 0.45 : Math.max(190, room * 0.8)), step = cols > 1 ? (room - first) / (cols - 1) : 0;
      l.forEach((x, i) => {
        const c = Math.floor(i / rows), n = Math.min(rows, l.length - c * rows), k = i % rows, f = n === 1 ? 0 : k / (n - 1) * 2 - 1, tall = Math.min(H - 60, (n - 1) * 116);
        x.y = cy - 6 + f * tall / 2; x.x = mid.x + dir * (first + c * step - (cols === 1 ? 46 * f * f : 0));
      });
    };
    put(left, -1); put(right, 1);
    if (mid) mid.pin = true;
    separate(g.nodes, box, B, 60);
  }

  // A line from one icon to another, stopping short of the name under it, bowed when several run side by side. -> { d, x, y, angle (at the far end), at(f) }
  function line(a, b, bow) {
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, ux = dx / d, uy = dy / d, mx = (a.x + b.x) / 2 - uy * bow, my = (a.y + b.y) / 2 + ux * bow;
    const trim = (p, r) => { const ex = mx - p.x, ey = my - p.y, e = Math.hypot(ex, ey) || 1, down = ey / e, k = Math.min(r + (down > 0.35 ? (p.core ? 19 : 14) * Math.min(1, (down - 0.35) * 3.4) : 0), e * 0.8); return [p.x + ex / e * k, p.y + ey / e * k]; };
    const [x1, y1] = trim(a, size(a) + 5), [x2, y2] = trim(b, size(b) + (b.core ? 10 : 8)), at = (f) => [(1 - f) * (1 - f) * x1 + 2 * f * (1 - f) * mx + f * f * x2, (1 - f) * (1 - f) * y1 + 2 * f * (1 - f) * my + f * f * y2];
    return { d: 'M' + x1.toFixed(1) + ',' + y1.toFixed(1) + 'Q' + mx.toFixed(1) + ',' + my.toFixed(1) + ' ' + x2.toFixed(1) + ',' + y2.toFixed(1), x: x2, y: y2, angle: Math.atan2(y2 - my, x2 - mx) * 180 / Math.PI, at };
  }
  // how far each line bows: lines between the same two sit side by side
  function bows(links) {
    const by = new Map(), out = new Map();
    for (const l of links) { const k = l.a < l.b ? l.a + '\n' + l.b : l.b + '\n' + l.a; if (!by.has(k)) by.set(k, []); by.get(k).push(l); }
    for (const l of by.values()) l.forEach((x, i) => out.set(x.id, (i - (l.length - 1) / 2) * 34 * (x.a < x.b ? 1 : -1)));
    return out;
  }

  // ---- play: the window slides through time at its own width
  function playStep(a, w, t0, t1, elapsed, sweep) {
    const next = a + (t1 - t0 - w) * (elapsed / sweep);
    return next + w >= t1 ? { a: t1 - w, done: true } : { a: next, done: false };
  }

  const api = { LIMIT, FOLD, OPEN, NAMES, kinds, build, layout, size, separate, line, bows, playStep };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonMap = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
