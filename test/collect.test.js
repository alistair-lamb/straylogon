// Who, from where and to what: accounts, machines, joins, and what is hidden.
const test = require('node:test'), assert = require('node:assert');
const { load, build, tgt, ticket, logon, badPassword, paths, DC, SID, HOUR } = require('./help.js');
const G = (n) => '{' + String(n).padStart(8, '0') + '-1111-2222-3333-444444444444}';

test('one account, however it is written, and never across domains', async () => {
  const { Collect } = await load();
  const L = build(Collect, [
    tgt('lgrove', '10.0.0.5', 0), ticket('lgrove', '10.0.0.5', 'FILE01$', 1), logon('LGrove', '10.0.0.5', 'FILE01', 1000),
    [4624, 2000, { TargetUserName: 'CORP\\lgrove', LogonType: 3, IpAddress: '10.0.0.5' }, 'file01.corp.example.local'], [4776, 3000, { TargetUserName: 'lgrove', Workstation: '\\\\WS9', Status: '0x0' }],
    [4624, 4000, { TargetUserName: 'lgrove', TargetDomainName: 'EU.EXAMPLE.LOCAL', TargetUserSid: 'S-1-5-21-9-9-9-1104', LogonType: 3, IpAddress: '10.9.0.5' }, 'file01.corp.example.local'],
    [4624, 5000, { TargetUserName: 'lgrove', TargetDomainName: 'FILE01', TargetUserSid: 'S-1-5-21-7-7-7-1001', LogonType: 2, IpAddress: '127.0.0.1' }, 'file01.corp.example.local']]);
  assert.deepStrictEqual(L.accounts.filter((x) => /lgrove/.test(x)).sort(), ['EU\\lgrove', 'FILE01\\lgrove', 'lgrove']);
  assert.strictEqual(L.domain, 'CORP');
});
test('a domain whose short name is nothing like its DNS name is matched by SID', async () => {
  const { Collect } = await load();
  const L = build(Collect, [tgt('ana', '10.0.0.5', 0, { TargetDomainName: 'OLDNAME' }), ticket('ana', '10.0.0.5', 'FILE01$', 1)]);
  assert.deepStrictEqual(L.accounts, ['ana']);
});
test('two domains that start alike stay apart when their SIDs differ', async () => {
  const { Collect } = await load();
  const L = build(Collect, [tgt('ana', '10.0.0.5', 0), [4624, 5, { TargetUserName: 'ana', TargetDomainName: 'CORP.OTHER.TEST', TargetUserSid: 'S-1-5-21-5-5-5-1104', LogonType: 3, IpAddress: '10.0.0.6' }, 'x1.corp.example.local']]);
  assert.strictEqual(L.accounts.length, 2);
});
test('addresses: ::ffff:, loopback and "-"', async () => {
  const { Collect } = await load();
  assert.strictEqual(Collect.cleanIP('::ffff:10.0.0.5'), '10.0.0.5'); for (const x of ['-', '', '::1', '127.0.0.1', '::ffff:127.0.0.1', null]) assert.strictEqual(Collect.cleanIP(x), '');
  const L = build(Collect, [tgt('ana', '::1', 0, { IpAddress: '::1' }), logon('bob', '-', 'FILE01', 1)]);
  assert.deepStrictEqual(paths(L), { 'DC01 > ana > krbtgt': 1, 'FILE01 > bob > FILE01': 1 });
});
test('a machine\'s name comes from its own ticket requests, by time', async () => {
  const { Collect } = await load();
  const at = (events) => { const L = build(Collect, events), o = {}; for (let i = 0; i < L.n; i++) if (L.accounts[L.user[i]] === 'ana') o[Math.round((L.t[i] - L.t0) / 60)] = L.places[L.src[i]]; return o; };
  // the same machine before and after; then the address moves
  assert.deepStrictEqual(at([tgt('WS1$', '10.0.0.5', 0), ticket('ana', '10.0.0.5', 'FILE01$', 600), tgt('WS1$', '10.0.0.5', 9 * HOUR), ticket('ana', '10.0.0.5', 'FILE01$', 14 * HOUR), tgt('WS2$', '10.0.0.5', 20 * HOUR), ticket('ana', '10.0.0.5', 'FILE01$', 20 * HOUR + 60), ticket('ana', '10.0.0.5', 'FILE01$', 60 * HOUR)]),
    { 10: 'WS1', 840: '10.0.0.5', 1201: 'WS2', 3600: '10.0.0.5' });
  // three machines behind one address at once (NAT): nobody can say
  assert.deepStrictEqual(at([tgt('WS1$', '10.0.0.5', 0), ticket('ana', '10.0.0.5', 'FILE01$', 30), tgt('WS2$', '10.0.0.5', 60)]), { 1: '10.0.0.5' });
});
test('a ticket and its sign-in are one, joined by GUID, and a zero GUID joins nothing', async () => {
  const { Collect } = await load(), F = Collect.FLAG;
  let L = build(Collect, [ticket('ana', '10.0.0.5', 'FILE01$', 0, { LogonGuid: G(1) }), logon('ana', '10.0.0.5', 'FILE01', 2, { LogonGuid: G(1) }), logon('ana', '10.0.0.5', 'FILE01', 500, { LogonGuid: G(1) }), ticket('ana', '10.0.0.5', 'FILE02$', 3, { LogonGuid: G(2) })]);
  assert.deepStrictEqual(paths(L), { '10.0.0.5 > ana > FILE01': 2, '10.0.0.5 > ana > FILE02': 1 });
  assert.strictEqual(L.joins.ticket, 1);
  assert.ok(L.flags[L.svc.indexOf(L.places.indexOf('FILE02'))] & F.USED ? false : true, 'FILE02\'s ticket isn\'t called used');
  L = build(Collect, [ticket('ana', '10.0.0.5', 'FILE01$', 0), logon('ana', '10.0.0.5', 'FILE01', 2)]);
  assert.strictEqual(L.joins.ticket, 0);
});
test('NTLM, failures and explicit credentials logged twice count once', async () => {
  const { Collect } = await load();
  let L = build(Collect, [[4776, 0, { TargetUserName: 'ana', Workstation: 'WS1', Status: '0x0' }], logon('ana', '10.0.0.5', 'FILE01', 0.4, { AuthenticationPackageName: 'NTLM', WorkstationName: 'WS1' }), [4776, 50, { TargetUserName: 'ana', Workstation: 'WS1', Status: '0x0' }]]);
  assert.deepStrictEqual(paths(L), { 'WS1 > ana > FILE01': 1, 'WS1 > ana > DC01': 1 });
  L = build(Collect, [badPassword('ana', '10.0.0.5', 0), [4625, 0.2, { TargetUserName: 'ana', TargetDomainName: 'CORP', Status: '0xc000006d', SubStatus: '0xc000006a', LogonType: 2, WorkstationName: 'WS1', IpAddress: '127.0.0.1' }, 'ws1.corp.example.local']]);
  assert.strictEqual(L.joins.fail, 1);
  assert.strictEqual(L.status[L.id.indexOf(4625)], 0xc000006a, 'the sub-status is the useful one');
  L = build(Collect, [[4648, 0, { SubjectUserName: 'bob', TargetUserName: 'adm', TargetDomainName: 'CORP', TargetServerName: 'FILE01', LogonGuid: G(0), TargetLogonGuid: G(7), ProcessName: 'C:\\x\\runas.exe' }, 'ws1.corp.example.local'], ticket('adm', '10.0.0.5', 'FILE01$', 0.2, { LogonGuid: G(7) })]);
  assert.strictEqual(L.joins.explicit, 1);
});
test('4672 marks the sign-in with the same logon ID on the same machine', async () => {
  const { Collect } = await load(), F = Collect.FLAG, p = (host) => [4672, 1.1, { SubjectUserName: 'adm', SubjectLogonId: '0xabc' }, host];
  const L = build(Collect, [logon('adm', '10.0.0.5', 'FILE01', 1, { TargetLogonId: '0xabc' }), logon('adm', '10.0.0.5', 'FILE02', 1, { TargetLogonId: '0xabc' }), p('file01.corp.example.local')]);
  const got = {}; for (let i = 0; i < L.n; i++) got[L.places[L.svc[i]]] = !!(L.flags[i] & F.PRIV);
  assert.deepStrictEqual(got, { FILE01: true, FILE02: false });
});
test('0xffffffff on a failed request is no encryption, and krbtgt takes ticket-granting', async () => {
  const { Collect } = await load(), L = build(Collect, [ticket('ana', '10.0.0.5', 'svc_sql', 0, { Status: '0x20', TicketEncryptionType: '0xffffffff' }), tgt('ana', '10.0.0.5', 1), tgt('nobody', '10.0.0.5', 2, { Status: '0x6', TicketEncryptionType: '0xffffffff', PreAuthType: '-' })]);
  assert.deepStrictEqual(Array.from(L.enc), [255, 18, 255]);
  assert.deepStrictEqual(Array.from(L.hide), [0, Collect.HIDE.TGT, 0], 'ticket-granting tickets are hidden, failed ones aren\'t');
});
test('machinery is hidden, and people aren\'t', async () => {
  const { Collect } = await load(), H = Collect.HIDE.MACHINE, on = 'file01.corp.example.local';
  const L = build(Collect, [ticket('WS1$', '10.0.0.5', 'DC01$', 0), ticket('WS1$', '10.0.0.5', 'WS1$', 1), ticket('WS1$', '10.0.0.5', 'FILE01$', 2), [4624, 3, { TargetUserName: 'SYSTEM', TargetDomainName: 'NT AUTHORITY', TargetUserSid: 'S-1-5-18', LogonType: 5 }, on],
    [4624, 4, { TargetUserName: 'DWM-3', TargetDomainName: 'Window Manager', TargetUserSid: 'S-1-5-90-0-3', LogonType: 2 }, on], [4624, 5, { TargetUserName: 'UMFD-3', TargetDomainName: 'Font Driver Host', TargetUserSid: 'S-1-5-96-0-3', LogonType: 2 }, on],
    [4624, 6, { TargetUserName: 'svc_app', TargetDomainName: 'CORP', LogonType: 5 }, on], [4624, 7, { TargetUserName: 'ana', TargetDomainName: 'CORP', LogonType: 2, IpAddress: '127.0.0.1' }, on]]);
  assert.deepStrictEqual(Array.from(L.hide), [H, H, 0, H, H, H, H, 0]);
});
test('missing fields don\'t stop anything', async () => {
  const { Collect } = await load();
  for (const id of [4768, 4769, 4770, 4771, 4776, 4624, 4625, 4648, 4672]) assert.doesNotThrow(() => build(Collect, [[id, 0, {}], [id, 1, { TargetUserName: 'ana' }], [id, 2, { Status: 'what', TicketEncryptionType: 'N/A', LogonGuid: 'x', IpAddress: 'not an address', TargetLogonId: 'zz' }]]));
});
test('a forest: a computer in a child domain has one name, by address, by its own log and by its account', async () => {
  const { Collect } = await load(), EU = 'S-1-5-21-9-9-9', eu = { TargetDomainName: 'EU.EXAMPLE.LOCAL', IpAddress: '::ffff:10.9.0.5' }, dc = 'EU-BRANCHES-DC01.eu.example.local';
  const pc = (t, name) => [4768, t, { ...eu, TargetUserName: name, TargetSid: EU + '-1200', ServiceName: 'krbtgt', ServiceSid: EU + '-502', Status: '0x0' }, dc];
  const events = [tgt('lgrove', '10.0.0.5', 0), ticket('lgrove', '10.0.0.5', 'FILE01$', 1), tgt('WS1$', '10.0.0.5', 2), ticket('lgrove', '10.0.0.5', 'FILE01$', 3), ticket('lgrove', '10.0.0.5', 'FILE01$', 4),
    pc(10, 'WS7$'), [4769, 60, { ...eu, TargetUserName: 'ana@EU.EXAMPLE.LOCAL', ServiceName: 'EU-BRANCHES-DC0$', ServiceSid: EU + '-1000', Status: '0x0' }, dc],
    [4624, 70, { TargetUserName: 'ana', TargetDomainName: 'EU', TargetUserSid: EU + '-1104', LogonType: 2, WorkstationName: 'WS7', IpAddress: '127.0.0.1' }, 'ws7.eu.example.local'],
    [4624, 80, { TargetUserName: 'ana', TargetDomainName: 'EU', TargetUserSid: EU + '-1104', LogonType: 3, AuthenticationPackageName: 'NTLM', WorkstationName: 'WS7', IpAddress: '10.9.0.5' }, dc], pc(90, 'WS7$')];
  let p = Object.keys(paths(build(Collect, events))).filter((x) => /ana/.test(x)).sort();
  assert.deepStrictEqual(p, ['WS7 > EU\\ana > EU-BRANCHES-DC01', 'WS7 > EU\\ana > WS7'], 'one computer, and the controller\'s name whole again');
  p = Object.keys(paths(build(Collect, events.concat([tgt('WS7$', '10.0.0.7', 100), ticket('bob', '10.0.0.7', 'FILE01$', 101), tgt('WS7$', '10.0.0.7', 102)])))).filter((x) => /ana|bob/.test(x)).sort();
  assert.ok(p.includes('WS7 > bob > FILE01') && !p.includes('WS7 > EU\\ana > EU-BRANCHES-DC01'), 'two domains with a WS7 each aren\'t taken for one: ' + p.join());
});
