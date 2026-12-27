// What happened next: which later steps are followed from a lead, which aren't, and why each is listed.
const test = require('node:test'), assert = require('node:assert');
const { load, build, tgt, ticket, logon, badPassword, HOUR, DAY } = require('./help.js');
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i));
const spray = (ip, t) => many(12, (i) => badPassword('user' + i, ip, t + i * 3));
const from = (u, machine, host, t) => logon(u, '-', host + '.corp.example.local', t, { WorkstationName: machine });
async function next(events, pick) {
  const m = await load(), L = build(m.Collect, events), J = m.Rules.judge(L, {}), convs = Array.from(L.convSrc, (_, i) => ({ i, src: L.places[L.convSrc[i]], user: L.accounts[L.convUser[i]], svc: L.places[L.convSvc[i]], key: String(i), first: L.t[L.rows[L.start[i]]] }));
  const leads = m.Story.leads(convs, J).filter((l) => l.score >= 40), ix = m.Next.index(L, J), r = m.Next.after(ix, pick ? leads.filter(pick) : leads);
  return { m, L, J, ix, leads, ...r, says: r.steps.map((s) => s.x.src + ' ' + s.x.user + ' ' + s.x.svc), why: Object.fromEntries(r.steps.map((s) => [s.x.src + ' ' + s.x.user + ' ' + s.x.svc, s.why])) };
}
const got = [badPassword('mira', '10.0.0.66', 40), tgt('mira', '10.0.0.66', 50)];        // the spray gets in as mira

test('a lead\'s machine and the account that got in are followed, and the accounts it only tried are not', async () => {
  const r = await next([...spray('10.0.0.66', 0), ...got, ticket('mira', '10.0.0.66', 'FILE01$', HOUR), ticket('mira', '10.0.0.77', 'FILE02$', 2 * HOUR), ticket('user3', '10.0.0.88', 'FILE02$', 2 * HOUR), ticket('zoe', '10.0.0.99', 'FILE02$', 2 * HOUR), from('root', 'FILE02', 'DB01', 3 * HOUR)]);         // a step that is only new is followed no further
  assert.deepStrictEqual(r.says, ['10.0.0.66 mira FILE01', '10.0.0.77 mira FILE02']); assert.deepStrictEqual(Object.values(r.why), ['the same machine', 'the same account']); assert.strictEqual(r.more, false);
});
test('only what came after, and only for three days', async () => {
  const at = async (t) => (await next([ticket('zoe', '10.0.0.99', 'FILE09$', -9 * DAY), ...spray('10.0.0.66', 0), ...got, ticket('mira', '10.0.0.77', 'FILE02$', t)])).says;
  assert.deepStrictEqual(await at(3 * DAY - HOUR), ['10.0.0.77 mira FILE02']); assert.deepStrictEqual(await at(3 * DAY + HOUR), []); assert.deepStrictEqual(await at(-HOUR), []);
});
test('a machine the lead reached is followed from when it was reached', async () => {
  const days = many(10, (d) => [tgt('ana', '10.0.0.5', d * DAY), ticket('ana', '10.0.0.5', 'MAIL01$', d * DAY + 9)]).flat(), t = 10 * DAY;
  const r = await next([...days, from('ana', 'WS09', 'FILE01', t), from('root', 'FILE01', 'DB01', t + HOUR), from('bob', 'FILE01', 'DB02', t - 60)]), c = r.ix.bySrc.get('WS09')[0];
  const conv = { i: c.c, src: c.src, user: c.user, svc: c.svc, key: '', first: c.first }, a = r.m.Next.after(r.ix, [{ f: -1, score: 40, top: conv, convs: [conv] }]);      // that one path as a lead
  assert.deepStrictEqual(a.steps.map((s) => [s.x.src, s.x.user, s.x.svc, s.why, s.hop]), [['FILE01', 'root', 'DB01', 'FILE01 had been reached from WS09', 1]]);
});
test('the way on goes through what was odd, and says which machine it went through', async () => {
  // ten ordinary days, then a spray gets in as mira, who has never been on WS21 or asked for FILE01 before
  const days = many(10, (d) => ['mira', 'root', 'sam', 'tom'].flatMap((u, i) => [tgt(u, '10.0.0.' + (5 + i), d * DAY + i * 20), ticket(u, '10.0.0.' + (5 + i), 'MAIL01$', d * DAY + i * 20 + 9)])).flat(), t = 10 * DAY;
  const r = await next([...days, ...spray('10.0.0.66', t), badPassword('mira', '10.0.0.66', t + 40), tgt('mira', '10.0.0.66', t + 50), from('mira', 'WS30', 'APP01', 5 * DAY), from('mira', 'WS21', 'FILE01', t + HOUR), from('root', 'FILE01', 'DB01', t + 2 * HOUR), from('sam', 'DB01', 'DB02', t + 3 * HOUR), from('tom', 'DB02', 'DB03', t + 4 * HOUR)]);
  assert.deepStrictEqual(r.says, ['WS21 mira FILE01', 'FILE01 root DB01', 'DB01 sam DB02']);
  assert.strictEqual(r.why['FILE01 root DB01'], 'FILE01 had been reached from WS21'); assert.deepStrictEqual(r.steps.map((s) => s.hop), [1, 2, 3]);
});
test('a machine many people share is followed only for the lead\'s own account', async () => {
  const crowd = many(8, (d) => many(9, (i) => [tgt('p' + i, '10.0.0.66', d * DAY + i * 60), ticket('p' + i, '10.0.0.66', 'MAIL01$', d * DAY + i * 60 + 1)])).flat(2), t = 8 * DAY;
  const r = await next([...crowd, ...many(12, (i) => ticket('p1', '10.0.0.66', 'svc_' + i, t + i)), ticket('p2', '10.0.0.66', 'FILE01$', t + HOUR), ticket('p1', '10.0.0.66', 'FILE02$', t + HOUR)]);
  assert.ok(r.ix.usual.source('10.0.0.66')); assert.ok(r.says.includes('10.0.0.66 p1 FILE02')); assert.ok(!r.says.includes('10.0.0.66 p2 FILE01'));
});
test('a later lead starts the three days again', async () => {
  const r = await next([ticket('zoe', '10.0.0.99', 'FILE09$', -9 * DAY), ...many(12, (i) => ticket('ana', '10.0.0.66', 'svc_' + i, i)), ...many(12, (i) => ticket('ana', '10.0.0.77', 'svc_' + i, 2 * DAY + i)), ticket('ana', '10.0.0.88', 'FILE01$', 4 * DAY)]);
  assert.ok(r.leads.length >= 2); assert.ok(r.says.includes('10.0.0.88 ana FILE01'));
});
test('machine accounts and the password check behind a lead are never steps, and a score never moves', async () => {
  const ev = [...many(12, (i) => ticket('ana', '10.0.0.66', 'svc_' + i, HOUR + i)), tgt('ana', '10.0.0.66', HOUR + 40), ticket('WS09$', '10.0.0.66', 'FILE01$', 2 * HOUR), ticket('ana', '10.0.0.66', 'FILE01$', 2 * HOUR)];
  const r = await next(ev), was = Array.from(r.J.score); assert.deepStrictEqual(r.says, ['WS09 ana FILE01'], 'the address goes by its machine\'s name');
  r.m.Next.after(r.ix, r.leads); assert.deepStrictEqual(Array.from(r.J.score), was);
});
test('rows: one for each account on each machine, in order, the oddest first when only a few fit', async () => {
  const r = await next([...spray('10.0.0.66', 0), ...got, ...many(3, (i) => ticket('mira', '10.0.0.66', 'FILE0' + i + '$', HOUR + i)), ...many(12, (i) => ticket('mira', '10.0.1.' + i, 'MAIL01$', 2 * HOUR + i))], (l) => l.convs.some((c) => c.src === '10.0.0.66'));
  const rows = r.m.Next.rows(r.ix, r.steps.slice().reverse(), 5); assert.strictEqual(rows.length, 13); assert.deepStrictEqual(rows[0].svcs.sort(), ['FILE00', 'FILE01', 'FILE02']); assert.strictEqual(rows.filter((x) => !x.late).length, 5);
  assert.ok(rows.every((x, i) => !i || x.at >= rows[i - 1].at)); assert.ok(rows.every((x) => !x.failed));
});
test('no more than sixty steps, and it says so', async () => {
  const r = await next([...spray('10.0.0.66', 0), ...got, ...many(80, (i) => ticket('mira', '10.0.' + (1 + i % 2) + '.' + i, 'FILE01$', HOUR + i * 400))]);
  assert.strictEqual(r.steps.length, r.m.Next.MOST); assert.strictEqual(r.more, true);
});
