/* straylogon interest — which sign-ins the page shows first: every path that scores 40 or more, what the same account or
 * machine did in the ten minutes around whatever gave it its score, and the steps that came after a lead (next.js).
 * No DOM, runs under Node too.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const AROUND = 600;
  // -> { mask: per event, 1 on a path that stands out, 2 beside one, 0 the rest; paths: how many stand out }
  // steps: [[path, time]], shown for ten minutes either side as well
  function around(log, J, min, span, steps) {
    const near = span === undefined ? AROUND : span, { n, t, conv, src, user, convSrc, convUser } = log, mask = new Uint8Array(n);
    const bySrc = new Map(), byUser = new Map(), byPath = new Map(), put = (m, k, at) => { let l = m.get(k); if (!l) m.set(k, l = []); for (const x of at) l.push(x); };
    let paths = 0;
    for (let c = 0; c < convSrc.length; c++) {
      if (J.score[c] < min) continue;
      paths++;
      for (const g of J.tags[c]) if (g.points >= 10 && g.at) { put(bySrc, convSrc[c], g.at); put(byUser, convUser[c], g.at); }
    }
    if (!paths) return { mask, paths };
    const spans = (m) => { for (const [k, l] of m) { l.sort((a, b) => a - b); const o = []; for (const x of l) { const z = o[o.length - 1]; if (z && x - near <= z[1]) z[1] = x + near; else o.push([x - near, x + near]); } m.set(k, { o, p: 0 }); } };
    for (const [c, at] of steps || []) put(byPath, c, [at]);
    spans(bySrc); spans(byUser); spans(byPath);
    // events come in time order, so each list is walked once
    const inside = (w, at) => { if (!w) return false; while (w.p < w.o.length && w.o[w.p][1] < at) w.p++; return w.p < w.o.length && w.o[w.p][0] <= at; };
    for (let i = 0; i < n; i++) mask[i] = J.score[conv[i]] >= min ? 1 : inside(bySrc.get(src[i]), t[i]) || inside(byUser.get(user[i]), t[i]) || inside(byPath.get(conv[i]), t[i]) ? 2 : 0;
    return { mask, paths };
  }
  const api = { AROUND, around };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonInterest = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
