// Leads put together: what makes two of them one story, and what doesn't.
const test = require('node:test'), assert = require('node:assert');
const { load, build, tgt, ticket, logon, badPassword, HOUR, DAY } = require('./help.js');
const judged = async (events) => { const m = await load(), L = build(m.Collect, events); return told(m, L); };
function told(m, L) {
  const J = m.Rules.judge(L, {}), convs = Array.from(L.convSrc, (_, i) => ({ i, src: L.places[L.convSrc[i]], user: L.accounts[L.convUser[i]], svc: L.places[L.convSvc[i]], key: String(i), first: L.t[L.rows[L.start[i]]] }));
  const leads = m.Story.leads(convs, J); return { L, J, leads, ...m.Story.stories(leads, L, J) };
}
const many = (n, f) => Array.from({ length: n }, (_, i) => f(i));
const spray = (ip, t, who) => many(12, (i) => badPassword((who || 'user') + i, ip, t + i * 3));
const roast = (u, ip, t) => many(12, (i) => ticket(u, ip, 'svc_' + i, t + i));
const sweep = (u, ip, t, name) => many(12, (i) => ticket(u, ip, (name || 'SRV') + String(i).padStart(2, '0') + '$', t + i * 0.5));

test('the made-up intrusion is one story in the right order, and an ordinary week is none', async () => {
  const m = await load(), S = await import('../tools/synth.mjs');
  const open = async (o) => { const f = new Blob([S.toCSV(S.domain(o).events)]); f.name = 'x.csv'; return told(m, (await m.Readers.open([f], {})).log); };
  const r = await open({ seed: 7, attack: true });
  assert.strictEqual(r.stories.length, 1); assert.deepStrictEqual(r.rest.filter((l) => l.score >= 40), []);
  const s = r.stories[0];
  assert.deepStrictEqual([s.from, s.score, s.steps.map((x) => r.J.findings[x.lead.f] ? r.J.findings[x.lead.f].rule : x.lead.top.user)], [['10.20.41.77', 'WS-147'], 100, ['user-enum', 'spray', 'kerberoast', 'fan-out', 'adm-ocampo']]);
  assert.match(s.steps[1].says, /^tried passwords on \d+ accounts, then got in as jbrandt/); assert.match(s.steps[3].why, /svc_report is one of the service accounts whose tickets were taken/);
  assert.ok(s.steps.every((x, i) => i === 0 ? x.why === '' : x.why && x.t0 >= s.steps[i - 1].t0));
  for (const seed of [7, 41]) assert.deepStrictEqual((await open({ seed, attack: false })).stories, []);
});
test('what ties two leads: a source, an account that got in, a server that was reached, a ticket that was taken', async () => {
  const why = async (...e) => { const r = await judged(e.flat()); return r.stories.map((s) => s.steps.map((x) => x.why)); };
  assert.deepStrictEqual(await why(spray('10.0.0.66', 0), sweep('ana', '10.0.0.66', HOUR)), [['', 'from 10.0.0.66 as well']]);
  assert.deepStrictEqual(await why(spray('10.0.0.66', 0), [tgt('mira', '10.0.0.66', 50), badPassword('mira', '10.0.0.66', 40)], roast('mira', '10.0.0.77', 5 * HOUR)), [['', 'mira had just been got into']]);
  assert.deepStrictEqual(await why(roast('ana', '10.0.0.66', 0), sweep('svc_3', '10.0.0.77', 5 * HOUR)), [['', 'svc_3 is one of the service accounts whose tickets were taken']]);
  assert.deepStrictEqual(await why(sweep('ana', '10.0.0.66', 0), many(12, (i) => logon('bob', '-', 'x' + String(i).padStart(2, '0') + '.corp.example.local', HOUR + i * 0.5, { WorkstationName: 'SRV03' }))), [['', 'SRV03 had just been reached']]);
});
test('what doesn\'t: nothing in common, too long ago, an account that was only aimed at', async () => {
  let r = await judged(spray('10.0.0.66', 0).concat(sweep('ana', '10.0.0.77', HOUR)));
  assert.deepStrictEqual([r.stories, r.rest.length], [[], 2]);
  r = await judged(spray('10.0.0.66', 0).concat(sweep('ana', '10.0.0.66', 9 * DAY))); assert.deepStrictEqual(r.stories, [], 'nine days apart');
  r = await judged(spray('10.0.0.66', 0).concat(sweep('user3', '10.0.0.77', HOUR))); assert.deepStrictEqual(r.stories, [], 'user3 was tried and didn\'t open');
});
test('two intruders stay two stories, and a story adds nothing to a score', async () => {
  const r = await judged(spray('10.0.0.66', 0).concat(sweep('ana', '10.0.0.66', HOUR), spray('10.0.9.9', 600, 'other'), sweep('bob', '10.0.9.9', 2 * HOUR, 'APP')));
  assert.deepStrictEqual(r.stories.map((s) => [s.from, s.steps.length]).sort(), [[['10.0.0.66'], 2], [['10.0.9.9'], 2]]);
  for (const s of r.stories) assert.strictEqual(s.score, Math.max(...s.steps.map((x) => x.lead.score)));
});

test('a machine or an account that everyone shares ties nothing together', async () => {
  const office = (ip) => Array.from({ length: 4 }, (_, d) => many(8, (i) => ticket('clerk' + i, ip, 'FILE01$', d * DAY + i * 60))).flat(), at = 4 * DAY;
  const two = (ip) => sweep('ana', ip, at).concat(sweep('bob', ip, at + HOUR, 'APP'));
  assert.strictEqual((await judged(two('10.0.0.66'))).stories.length, 1, 'one machine nobody else uses');
  assert.deepStrictEqual((await judged(office('10.0.0.66').concat(two('10.0.0.66')))).stories, [], 'a terminal server');
  const everywhere = Array.from({ length: 4 }, (_, d) => many(8, (i) => ticket('svc_all', '10.0.1.' + i, 'FILE01$', d * DAY + i * 60))).flat(), pair = sweep('svc_all', '10.0.0.66', at).concat(sweep('svc_all', '10.0.0.77', at + 3 * HOUR, 'APP'));
  assert.strictEqual((await judged(pair)).stories.length, 1); assert.deepStrictEqual((await judged(everywhere.concat(pair))).stories, []);
});
