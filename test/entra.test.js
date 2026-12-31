// Entra ID's sign-in logs: every export read alike, one sign-in counted once, the rules for tokens, and Windows left alone.
const test = require('node:test'), assert = require('node:assert');
const { load } = require('./help.js');
let made;
const setup = () => made || (made = (async () => {
  const M = await load(), E = await import('../tools/synth_entra.mjs'), W = await import('../tools/synth.mjs'), F = (n, s) => new File([s], n);
  const open = async (files, opt) => { const s = M.Session.create(), bad = await s.add(files); assert.deepStrictEqual(bad, []); return { s, ...s.merge(opt) }; };
  const sum = (L, only) => { const J = M.Rules.judge(L, {}), out = {}; for (let c = 0; c < L.convSrc.length; c++) { if (only !== undefined && (L.svcType[L.convSvc[c]] === 5) !== only) continue; let n = 0, bad = 0; for (let q = L.start[c]; q < L.start[c + 1]; q++) { const i = L.rows[q]; if (L.hide[i] === 3) continue; n++; if (L.flags[i] & 128) bad++; } out[[L.places[L.convSrc[c]], L.accounts[L.convUser[c]], L.places[L.convSvc[c]]].join(' > ')] = [n, bad, J.score[c], J.tags[c].map((g) => g.id + g.points).sort().join()]; } return out; };
  return { M, E, W, F, open, sum, attack: E.entra({ seed: 7 }), quiet: E.entra({ seed: 41, attack: false }) };
})());
const one = (o) => ({ id: '11111111-2222-4333-8444-555555555555', createdDateTime: '2026-12-01T10:00:00Z', userPrincipalName: 'ana@corp.example', userId: 'u1', appDisplayName: 'Azure Portal', resourceDisplayName: 'Azure Resource Manager', ipAddress: '203.0.113.5', clientAppUsed: 'Browser', status: { errorCode: 0 }, isInteractive: true, ...o });

test('the portal, diagnostic settings and Sentinel give the same sign-ins, scores and reasons', async () => {
  const { E, F, open, sum, attack } = await setup(), rows = attack.rows.filter((_, i) => i > attack.rows.length * 0.8), a = sum((await open([F('a.json', E.toPortal(rows))])).log);
  assert.ok(Object.keys(a).length > 500);
  assert.deepStrictEqual(sum((await open([F('b.json', E.toDiagnostic(rows))])).log), a, 'diagnostic settings');
  assert.deepStrictEqual(sum((await open([F('c.csv', E.toSentinelCSV(rows))])).log), a, 'Sentinel');
  assert.deepStrictEqual(sum((await open([F('d.json', JSON.stringify({ '@odata.context': 'https://graph/$metadata#auditLogs/signIns', value: rows }, null, 2))])).log), a, 'Graph, spread over lines');
  const twice = await open([F('a.json', E.toPortal(rows)), F('c.csv', E.toSentinelCSV(rows))]); assert.deepStrictEqual(sum(twice.log), a, 'and two of them at once count once'); assert.strictEqual(twice.log.notes.duplicates, rows.length);
});
test('a portal export on one long line is read a piece at a time', async () => {
  const { E, F, open, sum, attack } = await setup(), rows = attack.rows.slice(-12000), line = E.toPortal(rows); assert.ok(line.length > 9e6 && !line.includes('\n'));
  const a = sum((await open([F('a.json', line)])).log), b = sum((await open([F('b.json', rows.map((r) => JSON.stringify(r)).join('\n'))])).log); assert.deepStrictEqual(a, b);
  const cut = await open([F('c.json', line.slice(0, -500))]); assert.strictEqual(cut.log.cloud.n, rows.length - 1); assert.strictEqual(cut.stats.bad, 1);
});
test('the portal\'s CSV, one log a file', async () => {
  const { E, F, open, attack } = await setup(), of = (k) => attack.rows.filter((r, i) => i > attack.rows.length * 0.9 && r.signInEventTypes[0] === k), u = of('interactiveUser'), b = of('nonInteractiveUser');
  const { log: L } = await open([F('InteractiveSignIns_x.csv', E.toPortalCSV(u)), F('NonInteractiveSignIns_x.csv', E.toPortalCSV(b))]);
  assert.deepStrictEqual(L.cloud.by, { 1: u.length, 2: b.length }); assert.ok(L.cloud.sessions > 0 && L.cloud.asn > 0 && L.t0 > 1.79e9);
});
test('a sign-in written several times as it goes on is one sign-in, as it ended', async () => {
  const { E, F, open } = await setup(), code = (c) => ({ errorCode: c }), at = (r, time) => JSON.stringify({ time, category: 'SignInLogs', properties: r });
  const L = (await open([F('a.json', [at(one({ status: code(50074) }), '2026-12-01T10:00:20Z'), at(one({ status: code(50074) }), '2026-12-01T10:00:40Z'), at(one({ createdDateTime: '2026-12-01T10:00:09Z' }), '2026-12-01T10:01:00Z')].join('\n'))])).log;
  assert.strictEqual(L.n, 1); assert.strictEqual(L.status[0], 0); assert.strictEqual(L.cloud.steps, 2); assert.strictEqual(L.notes.duplicates, 0);
  // Entra's IDs begin with the server that answered: two that share their first half are two
  const two = (await open([F('a.json', JSON.stringify([one({}), one({ id: '11111111-2222-4333-8444-000000000001' })]))])).log; assert.strictEqual(two.n, 2);
});
test('stopped at MFA is a failure only if it went no further', async () => {
  const { F, open } = await setup(), ask = (id, corr, ip) => one({ id, correlationId: corr, ipAddress: ip, status: { errorCode: 50074 } });
  const { log: L } = await open([F('a.json', JSON.stringify([ask('a0000000-0000-4000-a000-000000000001', 'c0000000-0000-4000-a000-000000000001', '203.0.113.5'), one({ id: 'a0000000-0000-4000-a000-000000000002', createdDateTime: '2026-12-01T10:00:30Z', correlationId: 'c0000000-0000-4000-a000-000000000001' }), ask('a0000000-0000-4000-a000-000000000003', 'c0000000-0000-4000-a000-000000000009', '198.18.0.9')]))]);
  const by = (ip) => Array.from({ length: L.n }, (_, i) => i).filter((i) => L.places[L.src[i]] === ip).map((i) => [L.status[i], L.hide[i], (L.flags[i] & 128) !== 0]);
  assert.deepStrictEqual(by('203.0.113.5'), [[50074, 3, false], [0, 0, false]]); assert.deepStrictEqual(by('198.18.0.9'), [[50074, 0, true]]);
});
test('every planted step is found, and nothing ordinary scores 40', async () => {
  const { M, E, F, open, attack, quiet } = await setup();
  const { log: L } = await open([F('a.json', E.toPortal(attack.rows))]), J = M.Rules.judge(L, {});
  for (const [id, who] of attack.planted) assert.ok(J.tags.some((l, c) => (who === '*' || L.accounts[L.convUser[c]] === who) && l.some((g) => g.id === id)), id + ' ' + who);
  const names = new Set(attack.planted.map(([, u]) => u)); for (let c = 0; c < J.score.length; c++) if (J.score[c] >= 40) assert.ok(names.has(L.accounts[L.convUser[c]]) || J.tags[c].some((g) => g.id === 'spray-wide'), L.accounts[L.convUser[c]]);
  const q = (await open([F('q.json', E.toPortal(quiet.rows))])).log; assert.ok(Math.max(...M.Rules.judge(q, {}).score) < 40);
});
test('a month of Entra changes no Windows score, and the same people are joined', async () => {
  const { E, W, F, open, sum, attack } = await setup(), dc = F('dc.xml', W.domain({ seed: 7 }).events.filter((e) => /^dc0/i.test(e.host)).map(W.toXML).join('\n')), cloud = F('e.json', E.toPortal(attack.rows));
  const alone = (await open([dc])).log, both = (await open([dc, cloud])).log; assert.deepStrictEqual(sum(both, false), sum(alone)); assert.deepStrictEqual(sum(both, true), sum((await open([cloud])).log));
  assert.strictEqual(both.domain, alone.domain); assert.ok(!both.accounts.some((a) => a.includes('@')), 'tallow.example is the same name in both');
});
test('people under another name stay apart until you say they\'re the same', async () => {
  const { E, W, F, open } = await setup(), dc = F('dc.xml', W.domain({ seed: 7 }).events.filter((e) => /^dc01/i.test(e.host)).map(W.toXML).join('\n')), cloud = F('e.json', E.toPortal(E.entra({ seed: 7, suffix: 'tallowgroup.com', days: 5, attack: false }).rows));
  const { s, log: L } = await open([dc, cloud]), pair = L.notes.alike.find(([a]) => a === '@tallowgroup.com'); assert.ok(pair && /of/.test(pair[2])); assert.ok(L.accounts.filter((a) => a.endsWith('@tallowgroup.com')).length > 50);
  const M = s.merge({ alias: { [pair[0]]: pair[1] } }).log; assert.ok(!M.accounts.some((a) => a.includes('@'))); assert.strictEqual(M.domain, L.domain);
});
test('what an export hides stays hidden, guests go by their own address, and other Entra logs are passed over', async () => {
  const { F, open } = await setup(), r = await open([F('a.json', JSON.stringify([one({ deviceDetail: { deviceId: '{PII Removed}', displayName: '{PII Removed}', operatingSystem: 'Windows10' } }), one({ id: 'b0000000-0000-4000-a000-000000000002', userPrincipalName: 'bo_partner.example#EXT#@corp.onmicrosoft.com' }), { category: 'AuditLogs', time: '2026-12-01T10:00:00Z', operationName: 'Add user', properties: { id: 'x' } }]))]), L = r.log;
  assert.deepStrictEqual(Array.from(new Set(Array.from(L.src, (x) => L.places[x]))), ['203.0.113.5']); assert.ok(L.accounts.some((a) => a.startsWith('bo') && !/ext/i.test(a))); assert.strictEqual(r.stats.other, 1);
  assert.strictEqual(L.places[L.via[0]], 'Entra ID');
});
test('saved and opened again, Entra\'s sign-ins are the same', async () => {
  const { E, F, open, sum, attack } = await setup(), rows = attack.rows.slice(-8000), a = await open([F('a.json', E.toDiagnostic(rows))]), out = []; a.s.save((t) => out.push(t));
  const b = await open([F('b.jsonl', out.join(''))]); assert.deepStrictEqual(sum(b.log), sum(a.log)); assert.deepStrictEqual(b.log.cloud, a.log.cloud);
});
test('the filter knows apps, countries and Entra\'s own failures', async () => {
  const { M, E, F, open, attack } = await setup(), { log: L } = await open([F('a.json', E.toPortal(attack.rows.slice(-6000)))]), ctx = { log: L, domain: L.domain, domains: L.domains, tags: () => [], score: () => 0, t0: L.t0, t1: L.t1 };
  const count = (q) => { const x = M.Query.compile(q, ctx); assert.deepStrictEqual(x.errors, [], q); let n = 0; for (let i = 0; i < L.n; i++) if ((!x.row || x.row(i)) && (!x.path || x.path(L.conv[i]))) n++; return n; };
  assert.strictEqual(count('auth:entra'), L.n); assert.strictEqual(count('country:NL'), 40 + 3 + 9 + 6 + 6); assert.ok(count('app:"Azure Active Directory PowerShell"') === 40); assert.ok(count('logon:noninteractive') + count('logon:interactive') + count('logon:app') + count('logon:managed') === L.n); assert.ok(count('status:mfa country:NL') === 12); assert.strictEqual(count('event:1'), 0);
});
test('an Entra account that comes back after weeks', async () => {
  const { M, F, open } = await setup(), on = (u, d, x) => one({ id: '11111111-2222-4333-8444-' + String(d * 10 + u.length).padStart(12, '0'), createdDateTime: new Date(Date.UTC(2026, 10, 1 + d, 10)).toISOString(), userPrincipalName: u, userId: u, ...x }), rows = Array.from({ length: 28 }, (_, d) => on('ana@corp.example', d));
  const tags = async (more) => { const { log } = await open([F('a.json', JSON.stringify({ value: rows.concat(more) }))]), J = M.Rules.judge(log, {}); return J.tags.flat().filter((g) => g.id === 'woke-up').length; };
  assert.strictEqual(await tags([on('bob.b@corp.example', 1), on('bob.b@corp.example', 24)]), 1); assert.strictEqual(await tags([on('bob.b@corp.example', 1), on('bob.b@corp.example', 9)]), 0);
});
