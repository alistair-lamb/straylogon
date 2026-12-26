// The filter language, editing it with clicks, links that carry no names, pages, and the graph's data.
const test = require('node:test'), assert = require('node:assert'), { spawnSync } = require('node:child_process'), path = require('node:path');
const { load, build, tgt, ticket, logon, badPassword, T0, DAY } = require('./help.js');
let L, J, M, ctx;
test.before(async () => {
  M = await load();
  L = build(M.Collect, [tgt('ana', '10.0.0.5', 0), ticket('ana', '10.0.0.5', 'FILE01$', 1), ticket('ana', '10.0.0.5', 'svc_sql', 2, { TicketEncryptionType: '0x17' }), ticket('svc_web', '10.0.1.8', 'svc_sql', 3), badPassword('bob', '10.0.0.6', 4), badPassword('nobody', '10.0.0.6', 5, { Status: '0x6' }), logon('ana', '10.0.0.5', 'FILE02', 6, { AuthenticationPackageName: 'NTLM', LogonType: 10 }),
    [4624, 7, { TargetUserName: 'ana', TargetDomainName: 'EU.OTHER.TEST', TargetUserSid: 'S-1-5-21-8-8-8-1', LogonType: 3, IpAddress: '10.9.0.1' }, 'file02.corp.example.local'], ticket('WS7$', '10.0.0.7', 'DC01$', 8)]);
  J = M.Rules.judge(L, {});
  ctx = { log: L, domain: L.domain, domains: L.domains, tags: (i) => J.tags[i], score: (i) => J.score[i], t0: L.t0, t1: L.t1, utc: true };
});
// which rows a filter keeps, as their event times
const keeps = (q) => { const Q = M.Query.compile(q, ctx); assert.deepStrictEqual(Q.errors, [], q); const out = []; for (let i = 0; i < L.n; i++) { const c = L.conv[i], n = { i: c, n: L.start[c + 1] - L.start[c], fail: 0 }; if ((!Q.path || Q.path(c)) && (!Q.row || Q.row(i)) && (!Q.conv || Q.conv(n))) out.push(Math.round(L.t[i] - T0)); } return out; };

test('every field', () => {
  assert.deepStrictEqual(keeps('user:ana'), [0, 1, 2, 6], 'this domain\'s ana and no other\'s');
  assert.deepStrictEqual(keeps('user:CORP\\ana'), [0, 1, 2, 6]); assert.deepStrictEqual(keeps('user:ANA@corp.example.local'), [0, 1, 2, 6]);
  assert.deepStrictEqual(keeps('user:EU\\ana'), [7]); assert.deepStrictEqual(keeps('user:*\\ana'), [0, 1, 2, 6, 7]); assert.deepStrictEqual(keeps('user:svc_*'), [3]);
  assert.deepStrictEqual(keeps('src:10.0.0.0/24 svc:krbtgt'), [0, 4, 5]); assert.deepStrictEqual(keeps('src:10.0.0.'), [0, 1, 2, 4, 5, 6]); assert.deepStrictEqual(keeps('svc:file01,FILE02'), [1, 6, 7]);
  assert.deepStrictEqual(keeps('event:4769'), [1, 2, 3, 8]); assert.deepStrictEqual(keeps('event:4768,4771'), [0, 4, 5]);
  assert.deepStrictEqual(keeps('enc:rc4'), [2]); assert.deepStrictEqual(keeps('enc:0x12'), keeps('enc:aes256')); assert.deepStrictEqual(keeps('logon:rdp'), [6]); assert.deepStrictEqual(keeps('logon:3'), [7]);
  assert.deepStrictEqual(keeps('status:fail'), [4, 5]); assert.deepStrictEqual(keeps('status:password'), [4]); assert.deepStrictEqual(keeps('status:nouser'), [5]); assert.deepStrictEqual(keeps('status:0x18'), [4]); assert.strictEqual(keeps('status:ok').length, 7);
  assert.deepStrictEqual(keeps('auth:ntlm'), [6]); assert.deepStrictEqual(keeps('log:FILE02'), [6, 7]);
  assert.deepStrictEqual(keeps('tag:explicit-creds'), []); assert.deepStrictEqual(keeps('score:none').length, 9); assert.deepStrictEqual(keeps('score>=10'), []); assert.deepStrictEqual(keeps('signins>=1').length, 9);
});
test('and, or, not, and bare words', () => {
  assert.deepStrictEqual(keeps('user:ana svc:svc_sql'), [2]); assert.deepStrictEqual(keeps('user:ana user:bob'), [0, 1, 2, 4, 6]); assert.deepStrictEqual(keeps('user:ana !svc:krbtgt !enc:rc4'), [1, 6]); assert.deepStrictEqual(keeps('sql'), [2, 3]); assert.deepStrictEqual(keeps('-sql -file'), [0, 4, 5, 8]);
  assert.deepStrictEqual(keeps('account:ana server:FILE01'), [1], 'other names for the fields');
});
test('mistakes are said, not swallowed', () => {
  for (const [q, re] of [['tag:nope', /Unknown tag/], ['foo:1', /Unknown field/], ['enc:purple', /Bad value/], ['event:x', /Bad value/], ['logon:walk', /Bad value/], ['time:25:00-26:00', /Bad time/], ['time:2020-01-01T00:00Z-2020-01-01T01:00Z', /Outside the log/]]) assert.match(M.Query.compile(q, ctx).errors.join(), re, q);
});
test('naming something hidden shows it', () => { const w = (q) => M.Query.compile(q, ctx).wants; assert.ok(w('event:4768').tgt && w('svc:krbtgt').tgt && w('user:WS7$').machine); assert.ok(!w('user:ana').machine && !w('!event:4768').tgt); });

test('clicks edit the filter', () => {
  const E = M.FilterEdit;
  assert.strictEqual(E.click('enc:rc4', 'user', 'ana'), 'enc:rc4 user:ana'); assert.strictEqual(E.click('enc:rc4 user:ana', 'user', 'bob'), 'enc:rc4 user:bob'); assert.strictEqual(E.click('enc:rc4 user:bob', 'user', 'bob'), 'enc:rc4');
  assert.strictEqual(E.click('user:ana', 'user', 'bob', true), 'user:ana,bob'); assert.strictEqual(E.hide('user:ana', 'user', 'ana'), '!user:ana'); assert.strictEqual(E.clear('!user:ana enc:rc4', 'user', 'ana'), 'enc:rc4');
  assert.strictEqual(E.click('', 'user', 'EU\\ana'), 'user:EU\\ana');
  const v = E.formatTime([T0 + 60, T0 + 3 * DAY], T0, T0 + 5 * DAY, true); assert.deepStrictEqual(E.parseTime(v, T0, T0 + 5 * DAY, true), [T0 + 60, T0 + 3 * DAY]);
});

test('a link carries typed names and no clicked ones', () => {
  const V = M.ViewLink, names = { accounts: L.accounts.slice().sort(), places: L.places.slice().sort() };
  const q = 'user:ana svc:FILE01,FILE02 !src:10.0.0.6 enc:rc4', clicked = new Set(['user:ana', 'svc:FILE01', 'src:10.0.0.6']);
  const h = V.hideNames(q, names, clicked);
  assert.ok(!/ana|FILE01|10\.0\.0\.6/.test(h.q), h.q); assert.deepStrictEqual(h.typed, ['FILE02']);
  const link = V.encode({ query: h.q, trail: ['a1', 'm2'], fp: V.fingerprint(L), metric: 'signins', tgt: true, page: 3 }), back = V.decode('#' + link);
  assert.deepStrictEqual(V.showNames(back.query, names).q, q); assert.deepStrictEqual([back.trail, back.tgt, back.page], [['a1', 'm2'], true, 3]);
  assert.deepStrictEqual(V.hideNames('user:bob secret score>=40', names, new Set()).typed, ['bob', 'secret']);
  const other = V.showNames(back.query, { accounts: [], places: [] }); assert.ok(other.lost); assert.strictEqual(other.q, 'svc:FILE02 enc:rc4', 'without its log a number means nothing');
  assert.strictEqual(V.decode('#graph=lgrove,<script>&fp=zz&metric=evil&page=0'), null);
});
test('the fingerprint changes with the log and says nothing about names', () => {
  const V = M.ViewLink, a = V.fingerprint(L);
  assert.match(a, /^[0-9a-f]{8}$/);
  assert.notStrictEqual(a, V.fingerprint({ ...L, n: L.n + 1 })); assert.strictEqual(a, V.fingerprint({ ...L, accounts: L.accounts.map(() => 'x'), places: L.places.map(() => 'y') }));
});
test('links hold the moment in any time zone', () => {
  const code = `import('${path.join(__dirname, '../tools/node.mjs').replace(/\\/g, '/')}').then((m) => { const E = m.FilterEdit, t0 = ${T0}, t1 = t0 + 5 * 86400, w = [t0 + 90061, t0 + 180000]; const back = E.parseTime(E.formatTime(w, t0, t1, false), t0, t1, false), z = E.parseTime(E.formatTime(w, t0, t1, true), t0, t1, false); console.log(back[0] - w[0], back[1] - w[1], z[0] - w[0], z[1] - w[1]); })`;
  for (const TZ of ['America/Los_Angeles', 'Asia/Kolkata', 'Pacific/Kiritimati', 'UTC']) assert.strictEqual(spawnSync(process.execPath, ['-e', code], { env: { ...process.env, TZ } }).stdout.toString().trim(), '0 0 0 0', TZ);
});

test('pages: both ends of every band, worst first, and one page for what stands out', () => {
  const P = M.Pager, convs = []; for (let s = 0; s < 60; s++) for (let u = 0; u < 5; u++) convs.push({ src: 'W' + ((s * 5 + u) % 90), user: 'u' + ((s * 5 + u) % 90), svc: 'S' + s, v: s + u + 1, score: s === 7 || s === 40 ? 70 : 0 });
  const score = (c) => c.score, pages = P.paginate(convs, 20, { scoreOf: score });
  assert.ok(pages.length > 1); assert.strictEqual(new Set(pages.flatMap((p) => p.convs)).size, convs.length);
  for (const p of pages) if (!p.fold) for (const k of ['src', 'user', 'svc']) assert.ok(new Set(p.convs.map((c) => c[k])).size <= 20);
  assert.ok(['S7', 'S40'].includes(pages[0].dests[0]));
  const odd = P.standOut(convs, 40, score); assert.deepStrictEqual(odd.dests.sort(), ['S40', 'S7']); assert.strictEqual(odd.convs.length, 10); assert.strictEqual(P.standOut(convs, 90, score), null);
});
test('the graph joins accounts to machines, both ways', () => {
  const H = M.HostGraph, convs = [{ src: 'WS1', user: 'ana', svc: 'FILE01', n: 5, first: 0, s: 0 }, { src: 'WS1', user: 'bob', svc: 'WS1', n: 2, first: 1, s: 50 }, { src: 'WS2', user: 'ana', svc: 'WS1', n: 1, first: 2, s: 0 }], score = (c) => c.s;
  const a = H.neighbours(convs, 'a:ana', score); assert.deepStrictEqual(a.map((x) => x.key).sort(), ['m:FILE01', 'm:WS1', 'm:WS2']); assert.deepStrictEqual([a.find((x) => x.key === 'm:WS1').in, a.find((x) => x.key === 'm:WS1').out], [true, true]);
  const m = H.neighbours(convs, 'm:WS1', score); assert.deepStrictEqual(m.map((x) => x.key), ['a:bob', 'a:ana']); assert.strictEqual(m[0].signins, 2, 'a sign-in from and to the same machine counts once');
  const ns = Array.from({ length: 24 }, (_, i) => ({ key: 'm:SERVER' + i, name: 'SERVER' + i, score: i % 5 ? 0 : 50, signins: i + 1, say: i % 5 ? '' : 'fan-out' })), g = H.draw(1000, 640, { id: 'a:ana', name: 'ana' }, ns, 3, (t) => t.length * 7);
  const boxes = g.nodes.flatMap((n) => [n.label, n.edgeLabel]).filter(Boolean); assert.strictEqual(H.overlaps(boxes), 0); for (const b of boxes) assert.ok(b.x0 >= 0 && b.x1 <= 1000 && b.y0 >= 0 && b.y1 <= 640);
});
