// What the page shows first, and the map: what is kept, what is left out, and that the same log always gives the same picture.
const test = require('node:test'), assert = require('node:assert');
const { load, build, tgt, ticket, badPassword, HOUR } = require('./help.js');

test('what stands out is kept, with ten minutes of the same account or machine around it', async () => {
  const { Collect, Rules, Interest } = await load(), ev = [];
  for (let i = 0; i < 12; i++) ev.push(badPassword('victim' + i, '10.0.0.66', 5 * HOUR + i));
  ev.push(tgt('other', '10.0.0.66', 5 * HOUR + 300), tgt('other', '10.0.0.66', 5 * HOUR + 2000));   // the same machine, soon after and later
  ev.push(ticket('victim3', '10.0.0.9', 'FILE01$', 5 * HOUR + 500), ticket('victim3', '10.0.0.9', 'FILE02$', HOUR), ticket('someone', '10.0.0.8', 'FILE01$', 5 * HOUR + 60));
  const L = build(Collect, ev), J = Rules.judge(L, {}), { mask, paths } = Interest.around(L, J, 40), by = {};
  for (let i = 0; i < L.n; i++) by[L.accounts[L.user[i]] + ' ' + Math.round(L.t[i] - L.t[0])] = mask[i];
  assert.strictEqual(paths, 12); const at = (u, s) => by[u + ' ' + (s - HOUR)];
  assert.strictEqual(at('victim0', 5 * HOUR), 1); assert.strictEqual(at('other', 5 * HOUR + 300), 2); assert.strictEqual(at('other', 5 * HOUR + 2000), 0);
  assert.strictEqual(at('victim3', 5 * HOUR + 500), 2); assert.strictEqual(at('victim3', HOUR), 0); assert.strictEqual(at('someone', 5 * HOUR + 60), 0);
});
test('when nothing stands out there is nothing to keep, and the page can tell', async () => {
  const { Collect, Rules, Interest } = await load(), L = build(Collect, [tgt('a', '10.0.0.1', 0), ticket('a', '10.0.0.1', 'FILE01$', 5)]), r = Interest.around(L, Rules.judge(L, {}), 40);
  assert.strictEqual(r.paths, 0); assert.ok(r.mask.every((x) => x === 0));
});
test('a filter that asks for something by name shows all of it; one that only leaves things out doesn\'t', async () => {
  const { Collect, Query } = await load(), L = build(Collect, [ticket('a', '10.0.0.1', 'FILE01$', 5)]), all = (q) => Query.compile(q, { log: L, tags: () => [], score: () => 0, t0: L.t0, t1: L.t1 }).wants.all;
  for (const q of ['user:a', 'src:10.0.0.1', 'svc:FILE01', 'enc:rc4', 'tag:spray', 'score<40', 'file']) assert.strictEqual(all(q), true, q);
  for (const q of ['', '!user:a', '!tag:spray', 'dc:DC01', 'log:DC01']) assert.strictEqual(all(q), false, q);
});

const conv = (i, src, user, svc, n, dc) => ({ i, src, user, svc, n, legs: [{ dc: dc || 'DC01', n }] });
const like = (id) => (id === 'krbtgt' ? 'domain' : /^DC/.test(id) ? 'dc' : /^svc_/.test(id) ? 'service' : /^WS/.test(id) ? 'workstation' : /^\d/.test(id) ? 'address' : 'server');
const shape = (g) => g.links.map((l) => [l.a, l.b, l.who, l.users.size, l.score, l.n]);
test('the map: a line for each account that matters, one for everybody else, worst first', async () => {
  const { DomainMap } = await load(), score = [60, 0, 0, 10, 0, 45], cs = [conv(0, 'WS1', 'a', 'FILE01', 5), conv(1, 'WS1', 'b', 'FILE01', 1), conv(2, 'FILE01', 'c', 'FILE01', 9), conv(3, 'WS2', 'a', 'FILE02', 3, 'DC02'), conv(4, 'WS1', 'c', 'FILE01', 2), conv(5, 'WS1', 'd', 'krbtgt', 1)], opt = { scoreOf: (c) => score[c.i], kindOf: like };
  const g = DomainMap.build(cs, opt);
  assert.deepStrictEqual(shape(g), [['WS1', 'FILE01', 'a', 1, 60, 5], ['WS1', 'krbtgt', '', 1, 45, 1], ['WS2', 'FILE02', 'a', 1, 10, 3], ['WS1', 'FILE01', '', 2, 0, 3]]);
  assert.deepStrictEqual(g.heroes.filter(Boolean), ['a'], 'only asking the domain earns no colour'); assert.ok(!g.nodes.some((n) => n.kind === 'dc') && !g.wires.length, 'controllers are left off');
  assert.deepStrictEqual(g.nodes.filter((n) => n.core).map((n) => n.id).sort(), ['FILE01', 'WS1', 'krbtgt'], 'what matters is told from what was around it');
  const d = DomainMap.build(cs, { ...opt, dcs: true }); assert.deepStrictEqual(d.nodes.filter((n) => n.kind === 'dc').map((n) => n.id).sort(), ['DC01', 'DC02']); assert.strictEqual(d.links.length, g.links.length);
  const few = DomainMap.build(cs, { ...opt, limit: 2 }); assert.deepStrictEqual(few.nodes.map((n) => n.id), ['WS1', 'FILE01']); assert.strictEqual(few.more, 3);
  assert.strictEqual(DomainMap.build(cs, { ...opt, first: ['z', 'a'] }).heroes.indexOf('a'), 1, 'and an account keeps its colour');
});
test('a fan of alike things is one bubble that opens, and nothing that matters elsewhere hides in it', async () => {
  const { DomainMap } = await load(), cs = Array.from({ length: 8 }, (_, i) => conv(i, '10.0.0.6', 'bad', 'svc_' + i, 1)).concat([conv(8, 'WS1', 'bad', 'svc_0', 1), conv(9, 'WS2', 'x', 'svc_3', 4)]), opt = { scoreOf: (c) => (c.i < 9 ? 70 : 0), kindOf: like };
  const g = DomainMap.build(cs, opt), b = g.nodes.find((n) => n.members); assert.deepStrictEqual([b.kind, b.score, b.members.length, b.members.includes('svc_0')], ['service', 70, 7, false]);
  assert.ok(g.links.some((l) => l.a === 'WS2' && l.b === b.id), 'what else touched one of them points at the bubble'); assert.strictEqual(g.links.reduce((n, l) => n + l.n, 0), 13, 'no sign-in is lost');
  const o = DomainMap.build(cs, { ...opt, open: new Map([[b.id, 40]]) }); assert.ok(!o.nodes.some((n) => n.members)); assert.deepStrictEqual(o.opened, [b.id]); assert.strictEqual(o.nodes.length, g.nodes.length + 6);
});
test('one machine in the middle: where people came from on the left, what was reached on the right', async () => {
  const { DomainMap, d3 } = await load(), cs = [conv(0, 'WS1', 'a', 'FILE01', 5), conv(1, 'WS2', 'b', 'WS1', 1), conv(2, 'WS3', 'c', 'FILE01', 9), conv(3, 'WS1', 'c', 'FILE02', 1)], opt = { scoreOf: () => 0, kindOf: like, center: 'm:WS1' };
  const g = DomainMap.build(cs, opt), at = DomainMap.layout(g, 900, 600, d3, () => 40); assert.deepStrictEqual(g.nodes.map((n) => n.id).sort(), ['FILE01', 'FILE02', 'WS1', 'WS2']);
  assert.ok(at.get('WS2').x < at.get('WS1').x && at.get('WS1').x < at.get('FILE01').x && at.get('WS1').x < at.get('FILE02').x);
  const u = DomainMap.build(cs, { ...opt, center: 'a:c' }); assert.deepStrictEqual(shape(u).map((l) => l.slice(0, 2)).sort(), [['WS1', 'a:c'], ['WS3', 'a:c'], ['a:c', 'FILE01'], ['a:c', 'FILE02']]);
});
test('the same log gives the same map, inside the window, with nothing on top of anything', async () => {
  const { DomainMap, d3 } = await load(), cs = Array.from({ length: 60 }, (_, i) => conv(i, 'WS' + (i * 7) % 30, 'u' + i % 9, 'SRV' + (i * 3) % 12, 1 + i % 5)), wide = (n) => (n.members ? 60 : n.id.length * 7);
  const once = (dcs) => { const g = DomainMap.build(cs, { scoreOf: (c) => (c.i % 10 === 0 ? 60 : 0), kindOf: like, dcs }); DomainMap.layout(g, 1000, 700, d3, wide); return g; }, a = once(true), b = once(true);
  assert.deepStrictEqual(a.nodes.map((n) => [n.id, n.x, n.y]), b.nodes.map((n) => [n.id, n.x, n.y]));
  for (const n of a.nodes) assert.ok(n.x > 0 && n.x < 1000 && n.y > 0 && n.y < 700, n.id);
  for (const n of a.nodes) for (const m of a.nodes) if (n.id < m.id) assert.ok(Math.abs(n.x - m.x) >= DomainMap.size(n) + DomainMap.size(m) || Math.abs(n.y - m.y) >= DomainMap.size(n) + DomainMap.size(m), n.id + ' ' + m.id);
  const g = once(false), id = g.nodes[0].id; assert.strictEqual(DomainMap.layout(g, 1000, 700, d3, wide, new Map([[id, [0.25, 0.5]]])).get(id).x, 250, 'and what was dragged stays there');
});
test('workstations, servers and the rest are told apart by who signs in to them', async () => {
  const { DomainMap, Session, Rules } = await load(), S = await import('../tools/synth.mjs'), { events } = S.domain({ seed: 7 }), s = Session.create(); await s.add([new File([events.map(S.toXML).join('\n')], 'a.xml')]);
  const L = s.merge().log, desks = Rules.judge(L, {}).info.desks;
  for (const d of [undefined, desks]) { let n = 0; const wrong = []; for (const [p, k] of DomainMap.kinds(L, d)) { const real = /^WS-/.test(p) ? 'workstation' : /^DC\d/.test(p) ? 'dc' : /^svc_/.test(p) ? 'service' : /^[\d.]+$/.test(p) ? 'address' : p === 'krbtgt' ? 'domain' : p === 'NTLM' ? 'ntlm' : 'server'; n++; if (k !== real) wrong.push(p + ' ' + k); }
  assert.ok(n > 200 && wrong.length <= 2, wrong.join()); }
});
