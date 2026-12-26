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

test('the whole test in one command: reads the zipped file, finds the red team, names nobody', async () => {
  const { test2015, thin, redRows, readDays, readRed, pack, unpack } = await load, fs = require('node:fs'), os = require('node:os'), path = require('node:path'), zlib = require('node:zlib');
  const rows = [], day = 86400;
  for (let d = 0; d < 9; d++) for (let u = 0; u < 30; u++) for (let h = 0; h < 6; h++) {
    const t = d * day + 30000 + h * 3000 + u * 7, who = 'U' + u + '@DOM1';
    for (let k = 0; k < 4; k++) rows.push([t + k * 5, `${t + k * 5},${who},${who},C${u},C${900 + (u + h) % 5},Kerberos,Network,LogOn,Success`]);
    rows.push([t, `${t},C${u}$@DOM1,C${u}$@DOM1,C${u},C900,Kerberos,Network,LogOn,Success`], [t, `${t},${who},${who},C${u},C${u},?,?,TGS,Success`]);
  }
  const red = [];
  for (let k = 0; k < 25; k++) { const t = 8 * day + 50000 + k * 20; rows.push([t, `${t},U3@DOM1,U3@DOM1,C17693,C${500 + k},NTLM,Network,LogOn,Success`]); red.push(`${t},U3@DOM1,C17693,C${500 + k}`); }
  red.push(`${day},U9@DOM1,C17693,C1`);
  rows.push([10 * day, `${10 * day},U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success`]);
  rows.sort((a, b) => a[0] - b[0]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lanl-')), a = path.join(dir, 'auth.txt.gz'), r = path.join(dir, 'redteam.txt.gz');
  fs.writeFileSync(a, zlib.gzipSync(rows.map((x) => x[1]).join('\n') + '\n')); fs.writeFileSync(r, zlib.gzipSync(red.join('\n') + '\n'));
  const all = await test2015(a, r), out = all.runs[0];
  assert.deepStrictEqual([all.runs.map((x) => x.days), out.red.sign_ins, out.red.paths, out.red.not_in_what_was_read, all.red_team_rows_by_day], [['1 to 9', '1 to 16'], 26, 25, 1, { 2: 1, 9: 25 }]);
  assert.strictEqual(out.red.high + out.red.medium, 25, JSON.stringify(out));
  assert.strictEqual(out.ordinary.high + out.ordinary.medium, 0);
  assert.deepStrictEqual([out.leads_40_or_more.first_red_team_one_is_number, out.leads_40_or_more.red_team_ones_are_numbers], [1, [1]]);
  assert.ok(out.kept < all.sign_ins / 3, 'repeats are kept once an hour');
  assert.doesNotMatch(JSON.stringify(all), /U\d|C\d/);
  const plain = (x) => x.runs.map((y) => ({ ...y, kept: 0, seconds: 0 }));
  assert.deepStrictEqual(plain(await test2015(a, r, { gap: 0 })), plain(all), 'thinning changes no score');
  const small = path.join(dir, 'days.bin.gz'); fs.writeFileSync(small, pack(await readDays(a, 1, 16), readRed(r)));
  assert.deepStrictEqual(plain(await test2015(small)), plain(all), 'packed, it gives the same');
  assert.throws(() => unpack(Buffer.from('{"format":"x"}\n')), /not a packed file/);
  assert.deepStrictEqual((await test2015(a, r, { from: 3, to: 9 })).runs.map((x) => x.days), ['3 to 9']);
  await assert.rejects(test2015(a, r, { from: 20, to: 21 }), /no sign-ins/);
  await assert.rejects(test2015(path.join(dir, 'nope.gz'), r), /ENOENT/);
  fs.rmSync(dir, { recursive: true });
  const keep = thin(3600), e = { EventID: 4624, TargetUserName: 'a' };
  assert.deepStrictEqual([keep(0, e), keep(3599, e), keep(3600, e), keep(3601, { ...e, EventID: 4625 }), redRows('1,U1@D,C1,C2\nx').length], [true, false, true, true, 1]);
});
