// Several files as one log: duplicates, zones, clocks, the order they came in, and the file everything is saved to.
const test = require('node:test'), assert = require('node:assert');
const { load } = require('./help.js');
const F = (name, s) => new File([s], name);
let made;
const setup = async () => made || (made = (async () => {
  const M = await load(), S = await import('../tools/synth.mjs'), { events } = S.domain({ seed: 7 });
  const on = (re) => events.filter((e) => re.test(e.host)), xml = (l) => l.map(S.toXML).join('\n'), change = (l, f) => l.map((e) => ({ ...e, f: { ...e.f }, ...f(e) }));
  // every path with its score, tags and rows, and how many sign-ins are drawn
  const sum = ({ log: L }) => { const J = M.Rules.judge(L, {}), paths = {}; let drawn = 0; for (let i = 0; i < L.n; i++) if (!(L.flags[i] & 32) && !L.hide[i]) drawn++; for (let c = 0; c < L.convSrc.length; c++) paths[[L.places[L.convSrc[c]], L.accounts[L.convUser[c]], L.places[L.convSvc[c]]].join(' > ')] = [J.score[c], J.tags[c].map((g) => g.id).sort().join(), L.start[c + 1] - L.start[c]]; return { drawn, paths, n: L.n, dup: L.notes.duplicates, L }; };
  const open = async (...files) => { const s = M.Session.create(); assert.deepStrictEqual(await s.add(files), []); return s; };
  return { M, S, events, dc1: on(/^dc01/i), dc2: on(/^dc02/i), rest: events.filter((e) => !/^dc0/i.test(e.host)), xml, change, sum, open };
})());
const noZone = (csv) => csv.replace(/(T[\d:.]+)Z/g, '$1');

test('a second copy of a controller\'s log changes nothing, however it was exported', async () => {
  const { S, dc1, xml, change, sum, open } = await setup(), first = F('a.xml', xml(dc1)), alone = sum((await open(first)).merge());
  for (const [what, copy] of [['identical', dc1], ['whole seconds', change(dc1, (e) => ({ t: Math.floor(e.t) }))], ['rounded seconds', change(dc1, (e) => ({ t: Math.round(e.t) }))], ['a short machine name', change(dc1, () => ({ host: 'DC01' }))], ['no record numbers', change(dc1, () => ({ rec: '' }))], ['no record numbers or ports', change(dc1, (e) => ({ rec: '', f: { ...e.f, IpPort: '' } }))]]) {
    const r = sum((await open(first, F('b.csv', S.toCSV(copy)))).merge());
    assert.strictEqual(r.drawn, alone.drawn, what); assert.strictEqual(r.dup, dc1.length - dc1.filter((e) => e.id === 4672).length, what); assert.deepStrictEqual(r.paths, alone.paths, what);
  }
});
test('two sign-ins that look alike in the same second are two, and stay two when the log is opened twice', async () => {
  const { S, dc1, sum, open } = await setup(), e = dc1.find((x) => x.id === 4769), twins = S.toCSV([{ ...e, rec: '' }, { ...e, rec: '' }]);
  assert.strictEqual(sum((await open(F('a', twins))).merge()).n, 2);
  assert.strictEqual(sum((await open(F('a', twins), F('b', twins))).merge()).n, 2);
  assert.strictEqual(sum((await open(F('a', twins), F('b', twins), F('c', twins))).merge()).n, 2);
  assert.strictEqual(sum((await open(F('a', S.toXML(e) + S.toXML({ ...e, rec: e.rec + 1 })), F('b', twins))).merge()).n, 2);
});
test('the same moment on two controllers, or from two ports, isn\'t a duplicate', async () => {
  const { S, dc1, sum, open } = await setup(), e = dc1.find((x) => x.id === 4769), row = (x, f) => S.toCSV([{ ...e, rec: '', ...x, f: { ...e.f, ...f } }]);
  assert.strictEqual(sum((await open(F('a', row({})), F('b', row({ host: 'DC02.tallow.example' })))).merge()).n, 2);
  assert.strictEqual(sum((await open(F('a', row({}, { IpPort: '50001' })), F('b', row({}, { IpPort: '50002' })))).merge()).n, 2);
  assert.strictEqual(sum((await open(F('a', S.toCSV([e])), F('b', S.toCSV([{ ...e, t: e.t + 9 * 86400 }])))).merge()).n, 2, 'a machine built again counts its records from the start');
  assert.strictEqual(sum((await open(F('a', S.toCSV([e])), F('b', S.toCSV([{ ...e, f: { ...e.f, TargetUserName: 'someone.else@TALLOW.EXAMPLE' } }])))).merge()).n, 2, 'nor is another account under the same number');
});
test('of two copies, the fuller one is kept', async () => {
  const { S, dc1, sum, open } = await setup(), e = dc1.find((x) => x.id === 4768 && x.f.PreAuthType === '2'), thin = S.toCSV([{ ...e, f: { ...e.f, PreAuthType: '', TicketEncryptionType: '' } }]);
  for (const files of [[F('a', thin), F('b', S.toXML(e))], [F('a', S.toXML(e)), F('b', thin)]]) { const r = sum((await open(...files)).merge()); assert.strictEqual(r.n, 1); assert.strictEqual(r.L.pre[0], 2); }
});
test('one at a time, in any order, gives what opening them together gives', async () => {
  const { M, dc1, dc2, rest, xml, sum, open } = await setup(), files = [F('1', xml(dc1)), F('2', xml(dc2)), F('3', xml(rest))], all = sum((await open(...files)).merge());
  const s = M.Session.create(); for (const f of [files[1], files[2], files[0]]) { await s.add([f]); s.merge(); }
  assert.deepStrictEqual(sum(s.merge()).paths, all.paths);
  s.remove(3); assert.deepStrictEqual(sum(s.merge()).paths, sum((await open(files[1], files[2])).merge()).paths, 'and taking one away leaves no trace of it');
});
test('a file with no zone: found from records another file shares, daylight saving included', async () => {
  const { M, S, dc1, xml, change, sum, open } = await setup();
  const s = await open(F('a', xml(dc1)), F('b', noZone(S.toCSV(change(dc1, (e) => ({ t: e.t - 8 * 3600 }))))));
  const [a, b] = s.files('Europe/Paris'); assert.strictEqual(a.bare, false); assert.strictEqual(b.bare, true); assert.strictEqual(b.guess.zone, 'America/Los_Angeles');
  s.setZone(b.id, b.guess.zone); assert.strictEqual(sum(s.merge()).drawn, sum((await open(F('a', xml(dc1)))).merge()).drawn);
  const at = (zone, t) => new Date(M.Fields.zoneShift(zone)(M.Fields.time(t).t) * 1000).toISOString().slice(0, 16);
  assert.strictEqual(at('America/Los_Angeles', '2026-07-01T00:00:00'), '2026-07-01T07:00'); assert.strictEqual(at('America/Los_Angeles', '2026-12-01T00:00:00'), '2026-12-01T08:00');
  assert.strictEqual(at('America/Los_Angeles', '2026-11-01T01:30:00'), '2026-11-01T08:30'); assert.strictEqual(at('America/Los_Angeles', '2026-11-01T03:30:00'), '2026-11-01T11:30'); assert.strictEqual(at('UTC+05:30', '2026-07-01T00:00:00'), '2026-06-30T18:30');
  assert.strictEqual(M.Fields.time('12/25/2026, 6:00:00.000 PM').bare, true); assert.strictEqual(M.Fields.time('12/25/2026, 6:00:00.000 PM UTC').bare, false);
});
test('a server\'s slow clock is measured, and no time is moved', async () => {
  const { dc1, dc2, rest, xml, change, open } = await setup(), files = (s) => [F('1', xml(dc1)), F('2', xml(dc2)), F('3', xml(change(rest, (e) => ({ t: e.t + s }))))];
  assert.deepStrictEqual((await open(...files(0))).merge().log.notes.clocks, []);
  const { log } = (await open(...files(4))).merge(), file01 = log.notes.clocks.find((x) => log.places[x.host] === 'FILE01'); assert.ok(Math.abs(file01.gap - 4) < 0.5);
});
test('saved as one file and opened again: the same paths, scores and tags, and nothing new beside the originals', async () => {
  const { M, dc1, dc2, rest, xml, sum, open } = await setup(), s = await open(F('1', xml(dc1)), F('2', xml(dc2)), F('3', xml(rest))), was = sum(s.merge());
  let out = ''; const n = s.save((t) => { out += t; }); assert.strictEqual(out.trim().split('\n').length, n);
  const line = JSON.parse(out.slice(0, out.indexOf('\n'))); assert.match(line.TimeCreated, /^2026-11-30T.*Z$/); assert.ok(['1', '2', '3'].includes(line.straylogon.file));
  assert.deepStrictEqual(sum((await open(F('m', out))).merge()).paths, was.paths);
  await s.add([F('m', out)]); const beside = sum(s.merge()); assert.deepStrictEqual(beside.paths, was.paths); assert.strictEqual(beside.n, was.n);
  const v = require('node:fs').readFileSync(require('./help.js').data('string-ids.evtx.gz')), e = await open(new File([v], 'x.evtx.gz')), a = sum(e.merge()); out = ''; e.save((t) => { out += t; });
  assert.deepStrictEqual(sum((await open(F('m', out))).merge()).paths, a.paths, 'a real log too');
  assert.ok(M);
});
test('Zeek survives being saved: still Zeek\'s, with its failures and its used tickets', async () => {
  const { sum, open } = await setup(), h = 'a'.repeat(64), krb = [{ ts: 1796000000, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50000, 'id.resp_h': '10.0.0.1', 'id.resp_p': 88, request_type: 'TGS', client: 'lgrove/CORP', service: 'MSSQLSvc/sql01', success: true, cipher: 'rc4-hmac', new_ticket_sha256: h }, { ts: 1796000001, 'id.orig_h': '10.0.0.5', 'id.resp_h': '10.0.0.9', request_type: 'AP', auth_ticket_sha256: h }, { ts: 1796000002, 'id.orig_h': '10.0.0.5', 'id.resp_h': '10.0.0.1', request_type: 'AS', client: 'nobody/CORP', service: 'krbtgt/CORP', success: false, error_msg: 'KDC_ERR_C_PRINCIPAL_UNKNOWN' }];
  const ntlm = [{ ts: 1796000003, 'id.orig_h': '10.0.0.5', 'id.resp_h': '10.0.0.9', username: 'lgrove', hostname: 'WS1', domainname: 'CORP', success: false, server_nb_computer_name: 'FILE09' }], j = (l) => l.map((x) => JSON.stringify(x)).join('\n');
  const s = await open(F('k', j(krb)), F('n', j(ntlm))), a = sum(s.merge()); let out = ''; s.save((t) => { out += t; }); const b = sum((await open(F('m', out))).merge());
  assert.deepStrictEqual(b.paths, a.paths); assert.deepStrictEqual(Array.from(b.L.flags), Array.from(a.L.flags)); assert.deepStrictEqual(b.L.zeekCounts, a.L.zeekCounts);
  assert.strictEqual(a.L.places[a.L.via[0]], '10.0.0.1', 'and the controller is the address Zeek saw answer');
});
test('each sign-in knows which controller answered, the ones the server logged too', async () => {
  const { dc1, dc2, rest, xml, open } = await setup(), all = (await open(F('1', xml(dc1)), F('2', xml(dc2)), F('3', xml(rest)))).merge().log, alone = (await open(F('3', xml(rest)))).merge().log;
  const by = (L) => { const o = {}; for (let i = 0; i < L.n; i++) if (!(L.flags[i] & 32) && !L.hide[i]) { const k = L.via[i] < 0 ? 'none' : L.places[L.via[i]]; o[k] = (o[k] || 0) + 1; } return o; };
  assert.deepStrictEqual(Object.keys(by(all)).sort(), ['DC01', 'DC02']); assert.deepStrictEqual(Object.keys(by(alone)), ['none']);
  let n = 0; for (let l = 0; l < all.legConv.length; l++) n++; assert.ok(n > all.convSrc.length); assert.ok(all.places.includes('NTLM') && !all.places.some((p) => p.startsWith('NTLM@')));
});

// what a sensor beside a controller writes for the same requests: the service that was asked for, never the account behind it
const SPN = { svc_sql01: 'MSSQLSvc/sql01.tallow.example:1433', svc_web: 'HTTP/intranet.tallow.example' };
const zeek = (events, dc) => events.filter((e) => [4768, 4769, 4771].includes(e.id)).map((e) => {
  const tgs = e.id === 4769, st = parseInt(e.f.Status || '0'), s = e.f.ServiceName || '';
  return JSON.stringify({ ts: e.t, uid: 'C', 'id.orig_h': String(e.f.IpAddress || '').replace('::ffff:', ''), 'id.orig_p': +e.f.IpPort || 50000, 'id.resp_h': dc, 'id.resp_p': 88, request_type: tgs ? 'TGS' : 'AS', client: (e.f.TargetUserName || '').split('@')[0] + '/TALLOW.EXAMPLE', service: tgs ? SPN[s] || (s.endsWith('$') ? 'cifs/' + s.slice(0, -1).toLowerCase() + '.tallow.example' : s) : 'krbtgt/TALLOW.EXAMPLE', success: !st, error_msg: st === 24 ? 'KDC_ERR_PREAUTH_FAILED' : st ? 'KRB_ERR_GENERIC' : undefined, cipher: st ? undefined : { '0x12': 'aes256-cts-hmac-sha1-96', '0x17': 'rc4-hmac' }[e.f.TicketEncryptionType] });
}).join('\n');
test('Zeek beside a controller\'s own log: every request counts once, by the controller\'s name and the account\'s', async () => {
  const { S, dc1, dc2, xml, sum, open } = await setup(), windows = F('dc1.xml', xml(dc1)), alone = sum((await open(windows)).merge()), dc1ip = '10.99.0.10';
  const both = sum((await open(windows, F('kerberos.log', zeek(dc1, dc1ip)))).merge());
  assert.ok(Math.abs(both.drawn - alone.drawn) <= alone.drawn * 0.01, both.drawn + ' and ' + alone.drawn); assert.ok(both.L.notes.zeekTwice > 1000);
  assert.ok(!both.L.places.includes('mssqlsvc/SQL01'), 'what Zeek calls MSSQLSvc/sql01 is known to be svc_sql01');
  // the other controller seen only by the sensor: its requests are added, under its name if it ever asks for a ticket itself
  const mixed = sum((await open(windows, F('kerberos.log', zeek(dc1, dc1ip) + '\n' + zeek(dc2, '10.99.0.11')))).merge()), other = sum((await open(F('k.log', zeek(dc2, '10.99.0.11')))).merge());
  assert.ok(Math.abs(mixed.drawn - alone.drawn - other.drawn) <= mixed.drawn * 0.01, [mixed.drawn, alone.drawn, other.drawn].join()); assert.ok(!mixed.L.dcs.some((x) => mixed.L.places[x] === dc1ip));
});
test('two names for one service can be said to be one', async () => {
  const { dc1, dc2, xml, open } = await setup(), s = await open(F('dc1.xml', xml(dc1)), F('kerberos.log', zeek(dc2, '10.99.0.11'))), L = s.merge().log, spn = L.places.find((p) => /sql01/i.test(p) && p.includes('/'));
  assert.ok(spn, 'on its own, Zeek\'s name is all there is'); assert.ok(L.notes.alike.some(([a, b]) => a === spn && b === 'svc_sql01'), JSON.stringify(L.notes.alike));
  const M = s.merge({ alias: { [spn]: 'svc_sql01' } }).log; assert.ok(!M.places.includes(spn) && M.places.includes('svc_sql01'));
});
