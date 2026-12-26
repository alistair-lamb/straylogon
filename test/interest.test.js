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
test('the map: one line from machine to machine, however many accounts, worst first', async () => {
  const { DomainMap } = await load(), score = [0, 60, 0, 10, 0], cs = [conv(0, 'WS1', 'a', 'FILE01', 5), conv(1, 'WS1', 'b', 'FILE01', 1), conv(2, 'FILE01', 'c', 'FILE01', 9), conv(3, 'WS2', 'a', 'FILE02', 3, 'DC02'), conv(4, 'FILE01', 'a', 'WS1', 2)];
  const g = DomainMap.build(cs, { scoreOf: (c) => score[c.i] });
  assert.deepStrictEqual(g.links.map((l) => [l.a, l.b, l.users.size, l.score, l.n]), [['WS1', 'FILE01', 2, 60, 6], ['WS2', 'FILE02', 1, 10, 3], ['FILE01', 'WS1', 1, 0, 2]]);
  assert.ok(!g.nodes.some((n) => n.dc) && !g.wires.length, 'controllers are left off');
  const d = DomainMap.build(cs, { scoreOf: (c) => score[c.i], dcs: true }); assert.deepStrictEqual(d.nodes.filter((n) => n.dc).map((n) => n.id).sort(), ['DC01', 'DC02']); assert.deepStrictEqual(d.links.length, g.links.length);
  const few = DomainMap.build(cs, { scoreOf: (c) => score[c.i], limit: 2 }); assert.deepStrictEqual(few.nodes.map((n) => n.id), ['WS1', 'FILE01']); assert.strictEqual(few.more, 2);
});
test('the same log gives the same map, inside the window, with no two labels on top of each other', async () => {
  const { DomainMap, d3 } = await load(), cs = Array.from({ length: 160 }, (_, i) => conv(i, 'WS' + (i * 7) % 60, 'u' + i % 9, 'SRV' + (i * 3) % 25, 1 + i % 5)), width = (t) => t.length * 6.6;
  const once = () => { const g = DomainMap.build(cs, { scoreOf: (c) => (c.i % 40 === 0 ? 60 : 0), dcs: true }); DomainMap.layout(g, 900, 600, d3, width); return g; }, a = once(), b = once();
  assert.deepStrictEqual(a.nodes.map((n) => [n.id, n.x, n.y]), b.nodes.map((n) => [n.id, n.x, n.y]));
  for (const n of a.nodes) assert.ok(n.x > 0 && n.x < 900 && n.y > 0 && n.y < 600, n.id);
  const { taken } = DomainMap.labels(a.nodes, () => 6, width), l = taken.filter((t) => !t.id); assert.ok(l.length > 10);
  for (let i = 0; i < l.length; i++) for (let j = i + 1; j < l.length; j++) assert.ok(l[i].x1 < l[j].x0 || l[j].x1 < l[i].x0 || l[i].y1 < l[j].y0 || l[j].y1 < l[i].y0);
});
