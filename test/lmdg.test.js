'use strict';
// tools/lmdg.mjs: sign-ins taken out of a pile of event logs, and nothing lost or changed on the way
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const T0 = Date.UTC(2024, 9, 22) / 1000;
test('LMDG: every person\'s sign-in is kept as it was, computers\' once an hour, labelled records whole', async () => {
  const { read, pack, unpack } = await import('../tools/lmdg.mjs'), { EvtxWriter } = await import('../tools/make_evtx.mjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lmdg-')), logs = path.join(dir, 'Hosts_Logs'), labels = path.join(dir, 'Labeled_Malicious_Events'); fs.mkdirSync(logs); fs.mkdirSync(labels);
  try {
    const event = (user, t, rec) => ({ id: 4769, t, host: 'DC01.corp.example', rec, f: { TargetUserName: user + '@CORP', TargetDomainName: 'CORP', ServiceName: 'FILE01$', TicketOptions: '0x40810000', TicketEncryptionType: '0x12', IpAddress: '::ffff:10.0.0.5', IpPort: String(50000 + rec), Status: '0x0' } });
    const w = new EvtxWriter(path.join(logs, 'DC01_Security_log.evtx'));
    for (let i = 0; i < 600; i++) w.add(event(i % 2 ? 'ana' : 'WS-1$', T0 + i * 10, 100 + i));
    w.add({ id: 4634, t: T0 + 6001, host: 'DC01.corp.example', rec: 700, f: { TargetUserName: 'ana', TargetLogonId: '0x3e7' } }); w.add(event('ana', T0 - 20 * 86400, 701)); w.close();
    const cut = new EvtxWriter(path.join(logs, 'WS-1_Security_log.evtx')); cut.add(event('ben', T0, 5)); cut.close(); fs.appendFileSync(path.join(logs, 'WS-1_Security_log.evtx'), 'half a chunk'); fs.writeFileSync(path.join(logs, 'notes.txt'), 'x');
    fs.writeFileSync(path.join(labels, 'Host-DC01_Log-Security_Sc-4_Ver-1_Tri-2_Stp-5_StpSucc-1.csv'), 'RecordId,EventID,TimeCreated\n700,4634,2024-10-22T01:40:01.000000\n999,4688,2024-10-22T01:40:01.000000\n');
    const d = await read(logs, labels), back = unpack(pack(d));
    assert.deepStrictEqual(back.events, d.events); assert.deepStrictEqual(back.marked, d.marked);
    const who = (u) => d.events.filter((e) => e[5].TargetUserName === u + '@CORP');
    assert.deepStrictEqual([who('ana').length, who('WS-1$').length, who('ben').length, d.early], [300, 2, 1, 1]);
    assert.deepStrictEqual([who('ana')[0].slice(1, 4), who('ana')[0][5].IpPort, who('WS-1$')[0][5].IpPort], [[4769, 101, (T0 + 10) * 1000], '50101', undefined]);
    assert.deepStrictEqual([d.labels.length, d.found, d.off, d.marked[0].slice(0, 3), d.marked[0][5].TargetUserName, d.labels[0].attack, d.labels[0].step], [2, 1, 0, ['DC01', 700, 4634], 'ana', '4.1.2', 5]);
    await assert.rejects(read(labels, labels), /No \*_Security_log/);
  } finally { fs.rmSync(dir, { recursive: true }); }
});
