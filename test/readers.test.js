// The same events, in every shape people export them in, must come out the same.
const test = require('node:test'), assert = require('node:assert'), zlib = require('node:zlib');
const { load, paths } = require('./help.js');
const file = (text, name) => { const f = new Blob([text]); f.name = name || 'x'; return f; };
let events, want, synth;
const shape = (L) => ({ n: L.n, paths: paths(L), domain: L.domain, joins: L.joins, counts: L.counts, priv: L.privileged });
test.before(async () => {
  synth = await import('../tools/synth.mjs');
  events = synth.domain({ seed: 5, users: 60, days: 3 }).events;
  const { Readers } = await load();
  want = shape((await Readers.open([file(synth.toCSV(events))])).log);
  assert.ok(want.n > 3000 && want.joins.ticket > 50);
});
const same = async (text, opt, name) => { const { Readers } = await load(); const r = await Readers.open([].concat(text).map((x) => file(x, name)), opt); assert.deepStrictEqual(r.stats.errors, []); assert.deepStrictEqual(shape(r.log), want); return r; };

test('event XML, one event per line, and newest first', async () => { await same(events.map(synth.toXML).join('\n')); await same(events.slice().reverse().map(synth.toXML).join('\r\n')); });
test('event XML with no line breaks, inside <Events>', async () => { await same('<?xml version="1.0"?>\n<Events>' + events.map(synth.toXML).join('') + '</Events>'); });
test('JSON lines, a JSON array, and pretty-printed JSON', async () => {
  await same(events.map(synth.toJSON).join('\n'));
  await same('[' + events.map(synth.toJSON).join(',\n') + ']');
  await same(JSON.stringify(events.slice(0).map((e) => JSON.parse(synth.toJSON(e))), null, 2));
});
test('winlogbeat and Elastic', async () => { const w = (e) => ({ '@timestamp': new Date(e.t * 1000).toISOString(), winlog: { event_id: e.id, computer_name: e.host, record_id: e.rec, channel: 'Security', event_data: e.f } }); await same(events.map((e) => JSON.stringify(w(e))).join('\n')); await same(events.map((e) => JSON.stringify({ _index: 'x', _source: w(e) })).join('\n')); });
test('Splunk: exported JSON and CSV that carry _raw', async () => {
  await same(events.map((e) => JSON.stringify({ preview: false, result: { _raw: synth.toXML(e), source: 'XmlWinEventLog:Security' } })).join('\n'));
  await same('"_time","_raw",user\n' + events.map((e) => '"x","' + synth.toXML(e).replace(/"/g, '""') + '",nobody').join('\n'));
});
test('Sentinel: SecurityEvent, where ticket encryption is only in EventData', async () => {
  const cols = ['TimeGenerated [UTC]', 'EventID', 'Computer', 'EventRecordId', 'Channel', 'TargetUserName', 'ServiceName', 'IpAddress', 'EventData'];
  const row = (e) => [new Date(e.t * 1000).toISOString(), e.id, e.host, e.rec, 'Security', e.f.TargetUserName || '', e.f.ServiceName || '', e.f.IpAddress || '', '<EventData xmlns="x">' + Object.entries(e.f).map(([k, v]) => '<Data Name="' + k + '">' + v.replace(/&/g, '&amp;') + '</Data>').join('') + '</EventData>'];
  const { log: L } = await same(cols.join(',') + '\n' + events.map((e) => row(e).map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(',')).join('\n'));
  assert.ok(Array.from(L.enc).some((x) => x === 18));
});
test('columns with names of their own', async () => {
  const mine = synth.toCSV(events).replace(/^[^\n]*/, (h) => h.replace('TargetUserName', 'acct').replace('IpAddress', 'client ip').replace('TicketEncryptionType', 'tkt_enc'));
  const { Fields, Readers } = await load();
  const { names, unknown } = Fields.parseNames('user=acct\naddress = client ip\nencryption=tkt_enc\nbogus=1');
  assert.deepStrictEqual(unknown, ['bogus']);
  await same(mine, { names });
  const without = (await Readers.open([file(mine)])).log;
  assert.notStrictEqual(without.n, want.n);
});
test('gzip, UTF-16, and one log split over files', async () => {
  const csv = synth.toCSV(events), k = csv.split('\n'), h = k[0], half = 1 + (k.length >> 1);
  await same(zlib.gzipSync(csv)); await same(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(csv, 'utf16le')]));
  await same([h + '\n' + k.slice(half).join('\n'), k.slice(0, half).join('\n')]);
});
test('records that are in two files count once', async () => { const { Readers } = await load(), csv = synth.toCSV(events), r = await Readers.open([file(csv), file(csv)]); assert.deepStrictEqual(shape(r.log).paths, want.paths); assert.ok(r.log.notes.duplicates > 0); });

const rendered = `02/11/2022 07:29:07 PM
LogName=Security
EventCode=4769
ComputerName=dc1.corp.example.local
RecordNumber=77
Keywords=Audit Success
Message=A Kerberos service ticket was requested.

Account Information:
	Account Name:		lgrove@CORP.EXAMPLE.LOCAL
	Account Domain:		CORP.EXAMPLE.LOCAL
	Logon GUID:		{154B8810-5DFB-8AB3-16CA-210CAFC92120}

Service Information:
	Service Name:		svc_sql
	Service ID:		CORP\\svc_sql

Network Information:
	Client Address:		::ffff:10.0.0.9
	Client Port:		50111

Additional Information:
	Ticket Options:		0x40800000
	Ticket Encryption Type:	0x17
	Failure Code:		0x0
	Transited Services:	-
02/11/2022 07:29:09 PM
LogName=Security
EventCode=4624
ComputerName=file1.corp.example.local
RecordNumber=9
Message=An account was successfully logged on.

Subject:
	Security ID:		NULL SID
	Account Name:		-
	Logon ID:		0x0

Logon Information:
	Logon Type:		10

New Logon:
	Security ID:		CORP\\lgrove
	Account Name:		lgrove
	Account Domain:		CORP
	Logon ID:		0x2318C78C

Network Information:
	Workstation Name:	WS1
	Source Network Address:	10.0.0.9
	Source Port:		54546

Detailed Authentication Information:
	Authentication Package:	Negotiate
`;
test('the classic text format, and the same inside a Splunk CSV\'s _raw', async () => {
  const { Readers } = await load();
  for (const f of [rendered, rendered.replace(/\n/g, '\r\n'), '_raw,host\n' + rendered.split(/(?=^02\/11)/m).map((x) => '"' + x.replace(/"/g, '""') + '",h').join('\n')]) {
    const { log: L, stats } = await Readers.open([file(f)]);
    assert.deepStrictEqual(paths(L), { '10.0.0.9 > lgrove > svc_sql': 1, '10.0.0.9 > lgrove > FILE1': 1 });
    assert.strictEqual(L.enc[0], 23); assert.strictEqual(L.lt[1], 10); assert.ok(stats.bareTime, 'says the times had no zone');
    assert.strictEqual(L.t[0], Date.UTC(2022, 1, 11, 19, 29, 7) / 1000);
  }
});
test('Splunk\'s extracted fields, where the subject and target share a name', async () => {
  const { Readers } = await load();
  const { log: L } = await Readers.open([file('_time,EventCode,ComputerName,Account_Name,Account_Domain,Logon_Type,Source_Network_Address,Workstation_Name\n1700000000,4624,file1.corp.example.local,"-\nlgrove","-\nCORP",3,10.0.0.9,WS1\n')]);
  assert.deepStrictEqual(paths(L), { '10.0.0.9 > lgrove > FILE1': 1 });
});

const ZK = '#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tkerberos\n';
test('Zeek kerberos.log and ntlm.log, tabs and JSON', async () => {
  const { Readers, Rules, Collect } = await load();
  const f = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'request_type', 'client', 'service', 'success', 'error_msg', 'from', 'till', 'cipher', 'forwardable', 'renewable', 'auth_ticket_sha256', 'new_ticket_sha256'];
  const h = (c) => c.repeat(64);
  const rows = [
    ['1700000000.5', 'C1', '10.0.0.5', '5000', '10.0.0.1', '88', 'AS', 'lgrove/CORP.EXAMPLE.LOCAL', 'krbtgt/CORP.EXAMPLE.LOCAL', 'T', '-', '-', '-', 'aes256-cts-hmac-sha1-96', 'T', 'T', '-', h('1')],
    ['1700000001.5', 'C2', '10.0.0.5', '5001', '10.0.0.1', '88', 'TGS', 'lgrove/CORP.EXAMPLE.LOCAL', 'cifs/file01.corp.example.local', 'T', '-', '-', '-', 'aes256-cts-hmac-sha1-96', 'T', 'T', h('1'), h('2')],
    ['1700000002.5', 'C3', '10.0.0.5', '5002', '10.0.0.1', '88', 'TGS', 'lgrove/CORP.EXAMPLE.LOCAL', 'MSSQLSvc/sql01.corp.example.local:1433', 'T', '-', '-', '-', 'rc4-hmac', 'T', 'T', h('1'), h('3')],
    ['1700000003.5', 'C4', '10.0.0.5', '5003', '10.0.0.9', '445', 'AP', '-', '-', '-', '-', '-', '-', '-', '-', '-', h('2'), '-'],
    ['1700000004.5', 'C5', '10.0.0.7', '5004', '10.0.0.1', '88', 'AS', 'mira/CORP.EXAMPLE.LOCAL', 'krbtgt/CORP.EXAMPLE.LOCAL', 'F', 'KDC_ERR_PREAUTH_FAILED', '-', '-', '-', '-', '-', '-', '-']];
  const nt = ZK.replace('kerberos', 'ntlm') + '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tusername\thostname\tdomainname\tserver_nb_computer_name\tsuccess\n1700000009\tC9\t10.0.0.5\t1\t10.0.0.9\t445\tlgrove\tWS5\tCORP\tFILE01\tT\n';
  const json = rows.map((r) => JSON.stringify(Object.fromEntries(r.map((v, i) => [f[i], v === 'T' ? true : v === 'F' ? false : v === '-' ? undefined : f[i] === 'ts' ? +v : v])))).join('\n');
  for (const krb of [ZK + '#fields\t' + f.join('\t') + '\n' + rows.map((r) => r.join('\t')).join('\n') + '\n', json]) {
    const { log: L, stats } = await Readers.open([file(krb), file(nt)]);
    assert.deepStrictEqual(stats.errors, []);
    const p = paths(L);
    assert.strictEqual(p['WS5 > lgrove > FILE01'], 2, 'the ticket and the NTLM sign-in, both from the machine NTLM named');
    assert.strictEqual(p['WS5 > lgrove > mssqlsvc/SQL01'], 1); assert.strictEqual(p['10.0.0.7 > mira > krbtgt'], 1);
    const i = L.svc.indexOf(L.places.indexOf('FILE01'));
    assert.ok(L.flags[i] & Collect.FLAG.USED, 'the ticket\'s hash turned up in use'); assert.ok(L.flags[i] & Collect.FLAG.ZEEK);
    assert.deepStrictEqual(L.counts, {}, 'Zeek rows are never called Windows events');
    assert.strictEqual(Rules.failure(L.status[L.user.indexOf(L.accounts.indexOf('mira'))]), 'password');
  }
});

test('what isn\'t a sign-in log is refused with a reason, and the rest still open', async () => {
  const { Readers } = await load();
  const r = await Readers.open([file(Uint8Array.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]), 'x.pcap'), file('hello', 'a.txt'), file('a,b\n1,2\n', 'b.csv'), file(ZK.replace('kerberos', 'conn') + '#fields\tts\tuid\tconn_state\n', 'conn.log'), file(synth.toCSV(events), 'ok.csv')]);
  assert.deepStrictEqual(r.stats.errors.map((e) => e.name), ['x.pcap', 'a.txt', 'b.csv', 'conn.log']);
  assert.match(r.stats.errors[0].message, /packet capture/); assert.match(r.stats.errors[2].message, /Your field names/);
  assert.strictEqual(r.log.n, want.n);
});
test('broken lines are counted, not fatal', async () => {
  const { Readers } = await load(), l = events.slice(0, 50).map(synth.toJSON);
  l.splice(10, 0, '{"Event":{"System":{"EventID":4769,', 'garbage', '{}');
  const r = await Readers.open([file(l.join('\n'))]);
  assert.strictEqual(r.stats.records, 50); assert.ok(r.stats.bad >= 2);
  const x = await Readers.open([file(events.slice(0, 5).map(synth.toXML).join('\n') + '\n<Event><System><EventID>4769</Ev')]);
  assert.strictEqual(x.stats.records, 5); assert.strictEqual(x.stats.bad, 1);
});

test('a file the browser won\'t let it read is told apart from one that isn\'t a log', async () => {
  const { Session } = await load(), no = () => Promise.reject(new DOMException('The I/O read operation failed.', 'NotReadableError'));
  const locked = { name: 'locked.evtx', size: 9, slice() { return this; }, arrayBuffer: no, stream: no }, other = new Blob(['hello']); other.name = 'hello.txt';
  const r = await Session.create().add([locked, other], {});
  assert.deepStrictEqual(r.map((e) => [e.name, e.denied]), [['locked.evtx', true], ['hello.txt', false]]);
});
