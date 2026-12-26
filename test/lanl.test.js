// The converter for Los Alamos' public logs, on made-up rows in their two formats.
const test = require('node:test'), assert = require('node:assert');
const load = import('../tools/lanl.mjs');

test('2015: sign-in rows become 4624 and 4625, the rest is left out', async () => {
  const { row2015 } = await load;
  const e = row2015('151036,U748@DOM1,U748@DOM1,C17693,C305,NTLM,Network,LogOn,Success');
  assert.deepStrictEqual([e.EventID, e.TargetUserName, e.WorkstationName, e.Computer, e.LogonType, e.AuthenticationPackageName, e.TimeCreated], [4624, 'U748', 'C17693', 'C305', 3, 'NTLM', '2000-01-02T17:57:16.000Z']);
  assert.strictEqual(row2015('5,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Fail').EventID, 4625);
  assert.strictEqual(row2015('5,U1@DOM1,U1@DOM1,C1,C2,?,?,TGS,Success'), null);
  assert.strictEqual(row2015('5,C1$@DOM1,C1$@DOM1,C1,C2,Kerberos,Network,LogOn,Success'), null, 'computer accounts');
  assert.strictEqual(row2015('5,C1$@DOM1,C1$@DOM1,C1,C2,Kerberos,Network,LogOn,Success', { all: true }).EventID, 4624);
  assert.strictEqual(row2015('90000,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success', { max: 86400 }), null, 'after the days asked for');
});

test('2017: tickets keep the name of the machine that asked, and read into the log', async () => {
  const { row2017 } = await load, { Readers } = await require('./help.js').load();
  const rows = [
    { EventID: 4768, UserName: 'User1', DomainName: 'Domain002', ServiceName: 'krbtgt', Source: 'Comp1', LogHost: 'ActiveDirectory', Status: '0x0', Time: 2 },
    { EventID: 4769, UserName: 'User1@DOMAIN002', DomainName: 'Domain002', ServiceName: 'Comp9$', Source: 'Comp1', LogHost: 'ActiveDirectory', Status: '0x0', Time: 3 },
    { EventID: 4688, UserName: 'User1', LogHost: 'Comp1', Time: 3 },
  ].map((r) => row2017(JSON.stringify(r))).filter(Boolean);
  assert.strictEqual(rows.length, 2);
  const { log: L } = await Readers.open([new File([rows.map((r) => JSON.stringify(r)).join('\n')], 'lanl.jsonl')], {});
  assert.deepStrictEqual([L.n, L.places[L.src[1]], L.accounts[L.user[1]], L.places[L.svc[1]]], [2, 'COMP1', 'user1', 'COMP9']);
});
