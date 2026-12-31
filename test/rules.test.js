// Every rule: a case where it fires, and the ordinary case beside it where it must not.
const test = require('node:test'), assert = require('node:assert');
const { load, data, build, tgt, ticket, logon, badPassword, tagsOf, T0, HOUR, DAY } = require('./help.js');
const run = async (events, opt) => { const { Collect, Rules } = await load(), L = build(Collect, events), J = Rules.judge(L, opt || {}); return { L, J, tags: (like) => tagsOf(L, J, like), score: (like) => Math.max(0, ...Array.from(J.score).filter((_, c) => (L.places[L.convSrc[c]] + ' > ' + L.accounts[L.convUser[c]] + ' > ' + L.places[L.convSvc[c]]).includes(like))) }; };
const days = (n, f) => Array.from({ length: n }, (_, d) => f(d * DAY, d)).flat();
// an ordinary person: signs in each morning, and uses two servers and a service
const usual = (u, ip, n) => days(n || 5, (d) => [tgt(u, ip, d), ticket(u, ip, 'FILE01$', d + 5), ticket(u, ip, 'APP01$', d + 9), ticket(u, ip, 'svc_sql', d + 60)]);
const RC4 = { TicketEncryptionType: '0x17' };

test('asrep-roast fires on pre-authentication type 0, more with RC4', async () => {
  const r = await run([tgt('kiosk', '10.0.0.66', 0, { PreAuthType: '0', ...RC4 })]);
  assert.deepStrictEqual(r.tags(), ['asrep-roast', 'roast-rc4']);
  const { openPaths, Rules } = await load(), { log } = await openPaths([data('asrep-roast.evtx')]);
  assert.deepStrictEqual(tagsOf(log, Rules.judge(log, {})), ['asrep-roast', 'roast-rc4']);
});
test('asrep-roast stays quiet for ordinary sign-ins, computers, and accounts you listed', async () => {
  assert.deepStrictEqual((await run([tgt('ana', '10.0.0.5', 0), tgt('WS1$', '10.0.0.5', 0, { PreAuthType: '0' }), tgt('ana', '10.0.0.5', 3, { PreAuthType: '15' })])).tags(), []);
  assert.deepStrictEqual((await run([tgt('Kiosk', '10.0.0.66', 0, { PreAuthType: '0' })], { expected: new Set(['kiosk']) })).tags(), []);
});
test('an old printer that does it every day is a note, not an alarm', async () => {
  const r = await run(days(6, (d) => [tgt('mfp', '10.0.0.50', d, { PreAuthType: '0' })]).concat([tgt('mfp', '10.0.0.66', 5 * DAY + 100, { PreAuthType: '0' })]));
  assert.deepStrictEqual(r.tags('10.0.0.50'), ['no-preauth']);
  assert.ok(r.tags('10.0.0.66').includes('asrep-roast'), 'from anywhere else it still counts');
});

const roast = (u, ip, n, t, x) => Array.from({ length: n }, (_, i) => ticket(u, ip, 'svc_' + i, t + i * 2, x));
test('kerberoast fires on 3 service accounts with RC4, or 6 with AES, in five minutes', async () => {
  assert.deepStrictEqual((await run(roast('ana', '10.0.0.5', 3, 0, RC4))).tags(), ['kerberoast', 'roast-rc4']);
  assert.deepStrictEqual((await run(roast('ana', '10.0.0.5', 6, 0))).tags(), ['kerberoast']);
});
test('kerberoast ignores fewer, slower, computer accounts, computers\' services, and one service many times', async () => {
  assert.deepStrictEqual((await run(roast('ana', '10.0.0.5', 2, 0, RC4))).tags(), []);
  assert.deepStrictEqual((await run(roast('ana', '10.0.0.5', 5, 0))).tags(), []);
  assert.deepStrictEqual((await run(Array.from({ length: 8 }, (_, i) => ticket('ana', '10.0.0.5', 'svc_' + i, i * 400, RC4)))).tags(), []);
  assert.deepStrictEqual((await run(roast('WS1$', '10.0.0.5', 9, 0, RC4))).tags(), []);
  assert.deepStrictEqual((await run(Array.from({ length: 9 }, (_, i) => ticket('ana', '10.0.0.5', 'APP' + i + '$', i, RC4)))).tags(), []);
  assert.deepStrictEqual((await run(Array.from({ length: 9 }, (_, i) => ticket('ana', '10.0.0.5', 'svc_a', i, RC4)))).tags(), []);
});
test('kerberoast ignores monitoring that does it every day', async () => {
  const r = await run(days(4, (d) => roast('svc_mon', '10.0.0.9', 8, d)).concat(roast('ana', '10.0.0.5', 8, 3 * DAY + 60)));
  assert.ok(!r.tags('svc_mon').includes('kerberoast')); assert.ok(r.tags('ana').includes('kerberoast'));
});

const aes = (n, svc) => Array.from({ length: n }, (_, i) => ticket('u' + (i % 7), '10.0.1.' + (i % 7 + 1), svc, i * 900));
test('rc4-change needs a history of AES for that service', async () => {
  assert.ok((await run(aes(12, 'svc_sql').concat([ticket('ana', '10.0.0.5', 'svc_sql', 12000, RC4)]))).tags('ana').includes('rc4-change'));
  assert.ok(!(await run(aes(5, 'svc_sql').concat([ticket('ana', '10.0.0.5', 'svc_sql', 12000, RC4)]))).tags('ana').includes('rc4-change'), 'too little history');
  const old = await run(Array.from({ length: 30 }, (_, i) => ticket('u' + i % 5, '10.0.1.1', 'svc_old', i * 900, RC4)));
  assert.deepStrictEqual(old.tags(), [], 'a service that always gets RC4 is only old');
});
test('rc4-change also covers a person\'s own sign-in', async () => {
  const r = await run(days(6, (d) => [tgt('ana', '10.0.0.5', d)]).concat([tgt('ana', '10.0.0.5', 5 * DAY + 50, RC4)]));
  assert.deepStrictEqual(r.tags(), ['rc4-change']);
});
test('rc4-rare: a little-used service, in a log that is nearly all AES', async () => {
  assert.ok((await run(aes(320, 'svc_sql').concat([ticket('ana', '10.0.0.5', 'svc_rare', 400 * 900, RC4)]))).tags('svc_rare').includes('rc4-rare'));
  assert.ok(!(await run(aes(100, 'svc_sql').concat([ticket('ana', '10.0.0.5', 'svc_rare', 400 * 900, RC4)]))).tags('svc_rare').includes('rc4-rare'));
});

const many = (n, f) => Array.from({ length: n }, (_, i) => f('user' + i, i));
test('spray and user-enum are told apart by the failure code, whatever event carries it', async () => {
  assert.deepStrictEqual((await run(many(12, (u, i) => badPassword(u, '10.0.0.66', i * 5)))).tags(), ['spray']);
  assert.deepStrictEqual((await run(many(12, (u, i) => tgt(u, '10.0.0.66', i * 5, { Status: '0x6', PreAuthType: '-' })))).tags(), ['user-enum']);
  assert.deepStrictEqual((await run(many(12, (u, i) => tgt(u, '10.0.0.66', i * 5, { Status: '0x12', PreAuthType: '-' })))).tags(), ['spray'], 'disabled accounts exist');
  for (const [sub, want] of [['0xc000006a', 'spray'], ['0xc0000064', 'user-enum']]) {
    assert.deepStrictEqual((await run(many(12, (u, i) => [4625, i * 5, { TargetUserName: u, TargetDomainName: 'CORP', Status: '0xc000006d', SubStatus: sub, LogonType: 3, IpAddress: '10.0.0.66' }, 'file01.corp.example.local']))).tags(), [want]);
    assert.deepStrictEqual((await run(many(12, (u, i) => [4776, i * 5, { TargetUserName: u, Workstation: 'KALI', Status: sub }]))).tags(), [want]);
  }
});
test('spray ignores a few typos, slow failures, one account over and over, and a busy shared server', async () => {
  assert.deepStrictEqual((await run(many(9, (u, i) => badPassword(u, '10.0.0.66', i * 5)))).tags(), []);
  assert.deepStrictEqual((await run(many(4, (u, i) => badPassword(u, '10.0.0.66', i)))).tags(), []);
  assert.deepStrictEqual((await run(many(30, (u, i) => badPassword(u, '10.0.0.66', i * 600)))).tags(), []);
  assert.deepStrictEqual((await run(Array.from({ length: 60 }, (_, i) => badPassword('ana', '10.0.0.66', i * 5)))).tags(), ['guessing'], 'that\'s guessing, not spraying');
  const ts = await run(many(60, (u, i) => tgt(u, '10.0.0.40', i * 10)).concat(many(12, (u, i) => badPassword(u, '10.0.0.40', 605 + i * 10))));
  assert.ok(!ts.tags().includes('spray'), 'a terminal server where 12 of 60 people mistyped');
});
test('five accounts in ten seconds is a script, whatever mix of wrong and unknown', async () => {
  assert.deepStrictEqual((await run(many(5, (u, i) => badPassword(u, '10.0.0.66', i)))).tags(), ['spray']);
  const r = await run(many(7, (u, i) => tgt(u, '10.0.0.66', i * 0.1, { Status: '0x6', PreAuthType: '-' })).concat([badPassword('adm', '10.0.0.66', 1), badPassword('bob', '10.0.0.66', 1.1), tgt('mira', '10.0.0.66', 1.2)]));
  assert.deepStrictEqual([r.tags('user1'), r.tags('adm'), r.tags('mira')], [['user-enum'], ['spray'], ['spray-hit']]);
});
test('spray-hit marks the account that got in, not the machine\'s own user', async () => {
  const r = await run([tgt('owner', '10.0.0.66', 0)].concat(many(14, (u, i) => badPassword(u, '10.0.0.66', 600 + i * 5)), [tgt('mira', '10.0.0.66', 640), tgt('owner', '10.0.0.66', 660), tgt('late', '10.0.0.66', 700), tgt('elsewhere', '10.0.0.7', 650)]));
  assert.ok(r.tags('mira').includes('spray-hit')); assert.ok(r.tags('late').includes('spray-hit'));
  assert.ok(!r.tags('owner').includes('spray-hit')); assert.deepStrictEqual(r.tags('elsewhere'), []);
});
test('the kerbrute sample: names tried, and the ones that got in', async () => {
  const { openPaths, Rules } = await load(), { log } = await openPaths([data('kerbrute.evtx')]), t = tagsOf(log, Rules.judge(log, {}));
  assert.ok(t.includes('spray') && t.includes('asrep-roast'), t.join());
  const { log: L2 } = await openPaths([data('no-such-users.evtx')]);
  assert.ok(tagsOf(L2, Rules.judge(L2, {})).includes('user-enum'));
});

test('first-time rules need three days of history, and an account seen on three earlier days', async () => {
  const fresh = (d) => [tgt('ana', '10.0.9.9', d), ticket('ana', '10.0.9.9', 'HR01$', d + 5)];
  let r = await run(usual('ana', '10.0.0.5', 5).concat(fresh(4 * DAY + 100)));
  assert.deepStrictEqual(r.tags('10.0.9.9 > ana > HR01'), ['new-machine', 'new-service']);
  assert.deepStrictEqual(r.tags('10.0.0.5'), [], 'nothing about what it always does');
  r = await run(usual('ana', '10.0.0.5', 2).concat(fresh(DAY + 100)));
  assert.deepStrictEqual(r.tags(), [], 'in a short log everything is new, so nothing is');
  assert.strictEqual(r.J.info.starts, null);
  r = await run(usual('ana', '10.0.0.5', 5).concat([tgt('newhire', '10.0.0.8', 4 * DAY), ticket('newhire', '10.0.0.8', 'FILE01$', 4 * DAY + 3)]));
  assert.deepStrictEqual(r.tags('newhire'), [], 'someone who just started');
});
test('an address with no name in a network the account already uses isn\'t new', async () => {
  const r = await run(usual('ana', '10.0.0.5', 5).concat([tgt('ana', '10.0.0.77', 4 * DAY + 100)]));
  assert.ok(!r.tags('10.0.0.77').includes('new-machine'));
});
test('an older log as the baseline gives a short one its history', async () => {
  const { Collect, Rules } = await load(), old = build(Collect, usual('ana', '10.0.0.5', 6)), state = Rules.judge(old, {}).state;
  const now = build(Collect, [ticket('ana', '10.0.0.5', 'FILE01$', 6 * DAY), tgt('ana', '10.0.9.9', 6 * DAY + 5), ticket('ana', '10.0.9.9', 'HR01$', 6 * DAY + 9)]);
  assert.deepStrictEqual(tagsOf(now, Rules.judge(now, {})), []);
  const J = Rules.judge(now, { state });
  assert.deepStrictEqual(tagsOf(now, J, '10.0.9.9 > ana > HR01'), ['new-machine', 'new-service']); assert.deepStrictEqual(tagsOf(now, J, 'FILE01'), []);
  assert.ok(J.info.history > 4 * DAY);
  assert.deepStrictEqual(tagsOf(now, Rules.judge(now, { state })), tagsOf(now, J), 'judging twice gives the same: the baseline isn\'t used up');
});

const reach = (u, ip, n, t, gap) => Array.from({ length: n }, (_, i) => ticket(u, ip, 'SRV' + String(i).padStart(2, '0') + '$', t + i * (gap || 20)));
test('fan-out is judged against the account\'s own busiest hour', async () => {
  const r = await run(usual('ana', '10.0.0.5', 5).concat(reach('ana', '10.0.0.5', 12, 4 * DAY + 100)));
  assert.ok(r.tags('ana').includes('fan-out')); assert.ok(r.score('ana') >= 30);
  assert.ok(!(await run(usual('ana', '10.0.0.5', 5).concat(reach('ana', '10.0.0.5', 7, 4 * DAY + 100)))).tags('ana').includes('fan-out'), 'a few more than usual');
  assert.ok(!(await run(usual('ana', '10.0.0.5', 5).concat(reach('ana', '10.0.0.5', 14, 4 * DAY + 100, 1500)))).tags('ana').includes('fan-out'), 'spread over a day');
});
test('fan-out ignores a backup account that does it every night, from its first night on', async () => {
  assert.deepStrictEqual((await run(days(6, (d) => reach('svc_backup', '10.0.0.9', 30, d)))).tags(), []);
});
test('fan-out with no history takes more servers and gives fewer points', async () => {
  assert.deepStrictEqual((await run(reach('ana', '10.0.0.5', 15, 0))).tags(), []);
  const r = await run(reach('ana', '10.0.0.5', 25, 0)); assert.deepStrictEqual(r.tags(), ['fan-out']); assert.strictEqual(r.score('ana'), 20);
});

const nt = { AuthenticationPackageName: 'NTLM', WorkstationName: 'WS1' };
test('ntlm-switch: NTLM to a server the account always reaches with Kerberos', async () => {
  const base = days(5, (d) => [logon('ana', '10.0.0.5', 'FILE01', d), logon('ana', '10.0.0.5', 'FILE01', d + 900)]);
  assert.ok((await run(base.concat([logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + 2000, nt)]))).tags('ana').includes('ntlm-switch'));
  assert.deepStrictEqual((await run(days(5, (d) => [logon('ana', '10.0.0.5', 'NAS01', d, nt), logon('ana', '10.0.0.5', 'NAS01', d + 900, nt)]))).tags(), [], 'a server that only does NTLM');
  assert.ok(!(await run(base.slice(0, 2).concat([logon('ana', '10.0.0.5', 'FILE01', 2000, nt)]))).tags().includes('ntlm-switch'), 'too little to go on');
});

const crowd = (n) => days(3, (d) => Array.from({ length: n }, (_, i) => [tgt('p' + i, '10.0.2.' + (i + 1), d + i), ticket('p' + i, '10.0.2.' + (i + 1), 'FILE01$', d + i + 5)]).flat());
test('no-tgt: a ticket with nothing before it, when everyone else has theirs', async () => {
  const r = await run(crowd(20).concat([ticket('ghost', '10.0.0.66', 'FILE01$', 2 * DAY)]));
  assert.deepStrictEqual(r.tags('ghost'), ['no-tgt']); assert.deepStrictEqual(r.tags('p1 '), []);
});
test('no-tgt stays quiet early in the log, when a controller\'s log is missing, after a renewal, and for a forwarded ticket', async () => {
  assert.deepStrictEqual((await run([ticket('ghost', '10.0.0.66', 'FILE01$', 0), ticket('ghost', '10.0.0.66', 'FILE01$', 5 * HOUR)])).tags(), [], 'the log may simply start too late');
  const gap = await run(crowd(20).filter((e) => !(e[0] === 4768 && /^p1?[0-6]$/.test(e[2].TargetUserName))).concat([ticket('ghost', '10.0.0.66', 'FILE01$', 2 * DAY)]));
  assert.strictEqual(gap.J.info.tgtLog, 'gaps'); assert.ok(!gap.tags().includes('no-tgt'));
  assert.deepStrictEqual((await run(crowd(20).concat([[4770, 2 * DAY - 60, { TargetUserName: 'ana@CORP.EXAMPLE.LOCAL', TargetDomainName: 'CORP.EXAMPLE.LOCAL', ServiceName: 'krbtgt', IpAddress: '::ffff:10.0.0.5' }], ticket('ana', '10.0.0.5', 'FILE01$', 2 * DAY)]))).tags('ana'), []);
  assert.deepStrictEqual((await run(crowd(20).concat([tgt('ana', '10.0.0.5', 2 * DAY - 90), ticket('ana', '10.0.0.5', 'krbtgt', 2 * DAY - 60), ticket('ana', '10.0.1.20', 'FILE01$', 2 * DAY)]))).tags('ana'), []);
});

test('context tags add 5 and nothing more', async () => {
  const r = await run([logon('adm', '10.0.0.5', 'FILE01', 1, { TargetLogonId: '0xabc' }), [4672, 1, { SubjectUserName: 'adm', SubjectLogonId: '0xabc' }, 'file01.corp.example.local'], ticket('web', '10.0.0.8', 'svc_sql', 2, { TransmittedServices: 'http/web01' }), [4648, 3, { TargetUserName: 'bob', TargetDomainName: 'CORP', TargetServerName: 'APP01' }, 'ws1.corp.example.local'], logon('cat', '10.0.0.5', 'FILE01', 9)]);
  assert.deepStrictEqual([r.tags('adm'), r.tags('web'), r.tags('bob'), r.tags('cat')], [['privileged'], ['delegation'], ['explicit-creds'], []]); assert.strictEqual(r.score(''), 5);
});
test('scores stop at 100, and no rule reaches high on its own', async () => {
  const { Rules } = await load();
  for (const r of Object.values(Rules.RULES)) { assert.ok(r.points < Rules.HIGH); assert.ok(r.why.length > 20 && r.limit.length > 20, r.name + ' explains itself'); }
  assert.deepStrictEqual([0, 5, 39, 40, 59, 60, 100].map(Rules.level), ['none', 'low', 'low', 'medium', 'medium', 'high', 'high']);
});
test('the made-up company: the intrusion is found, and nothing ordinary scores high', async () => {
  const { domain, toCSV } = await import('../tools/synth.mjs'), { Readers, Rules } = await load();
  const f = new Blob([toCSV(domain({ seed: 7 }).events)]); f.name = 'x';
  const { log: L } = await Readers.open([f]), J = Rules.judge(L, {}), bad = tagsOf(L, J, '10.20.41.77').concat(tagsOf(L, J, 'WS-147 > '));
  for (const t of ['asrep-roast', 'kerberoast', 'rc4-change', 'spray', 'user-enum', 'spray-hit', 'fan-out', 'no-tgt', 'ntlm-switch', 'new-machine']) assert.ok(bad.includes(t), t);
  for (let c = 0; c < J.score.length; c++) if (J.score[c] >= 60) assert.ok(['10.20.41.77', 'WS-147'].includes(L.places[L.convSrc[c]]), L.accounts[L.convUser[c]]);
});

// ---- one account, many passwords; many servers in seconds
const wrong = (u, ip, n, t, gap) => Array.from({ length: n }, (_, i) => badPassword(u, ip, t + i * (gap || 5)));
test('guessing: one account and ten failures in ten minutes, whatever they come from', async () => {
  let r = await run(usual('ana', '10.0.0.5').concat(wrong('ana', '10.0.0.66', 10, 5 * DAY)));
  assert.deepStrictEqual([r.tags('10.0.0.66 > ana'), r.score('10.0.0.66 > ana'), r.tags('10.0.0.5 > ana')], [['guessing'], 40, []]);
  assert.deepStrictEqual((await run(wrong('ana', '10.0.0.66', 9, 0))).tags(), [], 'nine is a bad morning');
  assert.deepStrictEqual((await run(wrong('ana', '10.0.0.66', 30, 0, 120))).tags(), [], 'thirty in an hour is an old password in a phone');
  r = await run(Array.from({ length: 12 }, (_, i) => badPassword('ana', '10.0.0.' + (60 + i), i * 5)));
  assert.deepStrictEqual([r.tags(), r.J.findings.length, r.J.findings[0].d.from.size], [['guessing'], 1, 12], 'a new address each time doesn\'t help');
  assert.deepStrictEqual((await run(Array.from({ length: 40 }, (_, i) => badPassword('ana', '10.0.0.66', i * 5, { Status: '0x12' })))).tags(), [], 'a locked account being knocked on, with no wrong password, isn\'t guessing');
  assert.deepStrictEqual((await run(days(4, (d) => wrong('svc_old', '10.0.0.9', 40, d)))).tags(), [], 'the same service with an old password every day is a chore, not an attack');
});
test('guessing-hit: getting in within the hour, from an address new to the account', async () => {
  const before = usual('ana', '10.0.0.5').concat(wrong('ana', '10.0.0.66', 20, 5 * DAY));
  let r = await run(before.concat([tgt('ana', '10.0.0.66', 5 * DAY + 200)]));
  assert.ok(r.tags('10.0.0.66 > ana').includes('guessing-hit') && r.score('10.0.0.66 > ana') >= 70, r.tags('10.0.0.66 > ana') + ' ' + r.score('10.0.0.66 > ana'));
  r = await run(before.concat([tgt('ana', '10.0.0.5', 5 * DAY + 200)]));
  assert.ok(!r.tags().includes('guessing-hit'), 'her own machine, as ever');
  r = await run(before.concat([tgt('ana', '10.0.0.66', 5 * DAY + 3 * HOUR)]));
  assert.ok(!r.tags().includes('guessing-hit'), 'three hours later');
  r = await run(usual('ana', '10.0.0.5').concat(wrong('ana', '10.0.0.5', 12, 5 * DAY), [tgt('ana', '10.0.0.5', 5 * DAY + 100)]));
  assert.ok(!r.tags().includes('guessing-hit'), 'someone back from holiday, at their own desk');
});
test('sweep: ten servers in ten seconds', async () => {
  let r = await run(reach('ana', '10.0.0.66', 10, 0, 1));
  assert.deepStrictEqual([r.tags(), r.score('ana'), r.J.findings.length, r.J.findings[0].d.servers.size], [['sweep'], 40, 1, 10]);
  assert.ok(!(await run(reach('ana', '10.0.0.66', 9, 0, 1))).tags().includes('sweep'));
  assert.ok(!(await run(reach('ana', '10.0.0.66', 12, 0, 2))).tags().includes('sweep'), 'twelve in 22 seconds');
  assert.deepStrictEqual((await run(days(4, (d) => reach('svc_mon', '10.0.0.8', 30, d, 0.2)))).tags(), [], 'a monitor does that every day');
  r = await run(reach('ana', '10.0.0.66', 40, 0, 0.5));
  assert.deepStrictEqual([r.tags(), r.score('ana')], [['sweep'], 40], 'one burst is counted once, not as fan-out too');
});

// ---- what's new to an account, not only what's a lot; and one machine with many accounts
const known = (who, n) => who.flatMap((u, i) => usual(u, '10.0.1.' + (i + 1), n || 9));
const team = many(8, (u) => u);
test('many-accounts: five accounts that belong elsewhere, one machine, one day', async () => {
  const hop = (n, t, gap) => team.slice(0, n).map((u, i) => ticket(u, '10.9.9.9', 'SRV0' + i + '$', t + i * (gap || 600))), owner = usual('owen', '10.9.9.9', 9);
  let r = await run(known(team).concat(owner, hop(6, 5 * DAY)));
  assert.ok(r.tags('10.9.9.9').includes('many-accounts') && r.score('10.9.9.9') >= 40, r.tags('10.9.9.9') + ' ' + r.score('10.9.9.9'));
  assert.deepStrictEqual([r.J.findings.length, r.J.findings[0].d.accounts.size, r.score('10.0.1.')], [1, 6, 0]);
  assert.ok((await run(known(team).concat(hop(6, 5 * DAY)))).score('10.9.9.9') < 40, 'a machine the log had never seen: maybe it\'s a new terminal server');
  assert.ok(!(await run(known(team).concat(hop(4, 5 * DAY)))).tags().includes('many-accounts'), 'four');
  assert.ok(!(await run(known(team).concat(hop(6, 5 * DAY, 10 * HOUR)))).tags().includes('many-accounts'), 'one every ten hours');
  assert.ok(!(await run(known(team).concat(hop(6, DAY)))).tags().includes('many-accounts'), 'on day two everything is new');
  r = await run(known(team).concat(days(9, (d) => Array.from({ length: 12 }, (_, i) => ticket('office' + i, '10.9.9.9', 'FILE01$', d + i * 60))), hop(6, 5 * DAY)));
  assert.ok(!r.tags().includes('many-accounts'), 'a terminal server that twelve others use');
});
test('what began in a burst of new accounts doesn\'t become normal by lasting', async () => {
  const hop = (t, svc) => team.map((u, i) => ticket(u, '10.9.9.9', svc + i + '$', t + i * 600));
  const r = await run(known(team).concat(hop(5 * DAY, 'SRV0'), hop(8 * DAY, 'APPX')));
  assert.ok(r.tags('10.9.9.9 > user3 > APPX3').includes('many-accounts'), r.tags('10.9.9.9 > user3 > APPX3') + '');
});
test('a burst over the servers an account always uses counts for less than one over new ones', async () => {
  const slow = days(6, (d) => reach('ana', '10.0.0.5', 12, d, 4000)), at = 6 * DAY;
  let r = await run(slow.concat(reach('ana', '10.0.0.5', 12, at, 0.5)));
  assert.ok(!r.tags().includes('sweep'), 'its own twelve, only quickly');
  r = await run(slow.concat(Array.from({ length: 12 }, (_, i) => ticket('ana', '10.0.0.5', 'NEW' + i + '$', at + i * 0.5))));
  assert.ok(r.tags('NEW1').includes('sweep'), 'twelve it had never used');
});
test('first times say nothing for an account that has them every other day', async () => {
  const roam = (d) => [tgt('ana', '10.' + (d / DAY + 1) + '.0.7', d + 60), ticket('ana', '10.' + (d / DAY + 1) + '.0.7', 'SRV' + d / DAY + '$', d + 90)];
  const r = await run(usual('ana', '10.200.0.5', 9).concat(days(9, roam))); assert.deepStrictEqual(r.tags('ana'), []);
  const once = await run(usual('ana', '10.200.0.5', 9).concat(roam(6 * DAY))); assert.deepStrictEqual(once.tags('ana').sort(), ['new-machine', 'new-service']);
});
test('guessing from the account\'s own machine counts for half', async () => {
  const r = await run(usual('ana', '10.0.0.5').concat(wrong('ana', '10.0.0.5', 15, 5 * DAY))); assert.deepStrictEqual([r.tags('ana'), r.score('ana')], [['guessing'], 20]);
});

// ---- what a real network taught (docs/test-results.md)
test('a logon script: when everyone who comes through one machine sweeps the same servers, that\'s the machine', async () => {
  const script = (d, k) => many(3, (u, i) => reach(u + 'd' + k, '10.0.0.9', 12, d + i * 900, 0.5)).flat();
  assert.deepStrictEqual((await run(days(4, script))).tags(), []);
  assert.ok((await run(days(2, script))).tags().includes('sweep'), 'two days are no habit');
  const r = await run(days(4, script).concat(reach('ana', '10.0.0.66', 12, 3 * DAY, 0.5))); assert.deepStrictEqual([r.tags('10.0.0.66'), r.score('10.0.0.66')], [['sweep'], 40], 'from anywhere else it still counts');
});
test('where twenty people sweep a dozen servers, only a big sweep stands out', async () => {
  const all = many(22, (u, i) => reach(u, '10.0.1.' + i, 11, (i % 4) * DAY + i * 600, 0.5)).flat();
  const r = await run(all.concat(reach('ana', '10.9.9.9', 25, 3 * DAY, 0.2))); assert.deepStrictEqual([r.score('user3'), r.score('ana')], [15, 40]);
});
test('one scan with pauses in it is one lead', async () => {
  const r = await run(Array.from({ length: 5 }, (_, k) => Array.from({ length: 12 }, (_, i) => ticket('ana', '10.0.0.66', 'S' + k + 'X' + i + '$', k * 300 + i * 0.5))).flat());
  assert.deepStrictEqual([r.J.findings.filter((f) => f.rule === 'sweep' && f.convs.length).length, r.J.findings.find((f) => f.rule === 'sweep').d.servers.size], [1, 60]);
});
test('the same accounts failing on five machines at once is a service that\'s down', async () => {
  const down = (n, who) => many(n, (_, k) => many(12, (u, i) => badPassword(who ? u + 'at' + k : u, '10.0.2.' + k, k * 60 + i * 3))).flat();
  assert.deepStrictEqual([(await run(down(6))).score(''), (await run(down(4))).score('')], [20, 45]);
  assert.strictEqual((await run(down(6, true))).score(''), 45, 'different accounts on each: someone is sharing the work out');
});
test('the same failures aren\'t counted as spraying and as guessing', async () => {
  const r = await run(many(12, (u, i) => wrong(u, '10.0.0.66', i ? 1 : 12, i * 3, 1)).flat()); assert.deepStrictEqual([r.tags('user0'), r.score('user0')], [['spray'], 45]);
});
test('guessing: where it happens to twenty people, thirty failures count and ten don\'t', async () => {
  const slips = many(22, (u, i) => wrong(u, '10.0.1.' + i, 12, (i % 4) * DAY + i * 900)).flat();
  const r = await run(slips.concat(wrong('ana', '10.9.9.9', 40, 3 * DAY + 7 * HOUR))); assert.deepStrictEqual([r.score('user3'), r.score('ana')], [20, 40]);
});
test('a burst that goes on for days isn\'t sudden', async () => {
  const r = await run(Array.from({ length: 4 * 48 }, (_, k) => many(1, () => ticket('u' + k, '10.0.0.9', 'SRV' + (k % 40) + '$', k * 1800))).flat(1).concat(Array.from({ length: 4 * 24 * 25 }, (_, k) => ticket('v' + (k % 60), '10.0.0.9', 'SRV' + (k % 40) + '$', k * 144))));
  assert.ok(!r.tags().includes('fan-out'), r.tags() + '');
});

test('guessing at a front door, or at an account that only lives on that machine, counts for half', async () => {
  const portal = days(4, (d) => many(3, (u, i) => wrong(u + 'd' + d / DAY, '10.0.0.9', 12, d + i * 1200)).flat());
  assert.strictEqual((await run(portal)).score('10.0.0.9'), 20, 'three people a day mistype on the web portal');
  const at = (user, from) => Array.from({ length: 15 }, (_, i) => [4625, i * 5, { TargetUserName: user, TargetDomainName: 'WS-7', LogonType: 3, AuthenticationPackageName: 'NTLM', WorkstationName: from, IpAddress: '-', Status: '0xc000006d', SubStatus: '0xc000006a' }, 'ws-7.corp.example.local']);
  assert.deepStrictEqual([(await run(at('admin', 'WS-7'))).score('admin'), (await run(at('admin', 'WS-9'))).score('admin')], [20, 40]);
});
test('many-accounts takes in the accounts nobody had seen before, once it\'s going', async () => {
  const hop = team.slice(0, 6).map((u, i) => ticket(u, '10.9.9.9', 'SRV0' + i + '$', 5 * DAY + i * 600)), stranger = ticket('stranger', '10.9.9.9', 'SRV09$', 5 * DAY + 2000);
  const r = await run(known(team).concat(usual('owen', '10.9.9.9', 9), hop, [stranger])); assert.ok(r.tags('stranger').includes('many-accounts'), r.tags('stranger') + ''); assert.ok(!r.tags('owen').includes('many-accounts'));
});

test('accounts that came in a big burst don\'t make the next burst look ordinary', async () => {
  const crew = many(32, (u) => 'p' + u), hop = (from, n, t) => crew.slice(from, from + n).map((u, i) => ticket(u, '10.9.9.9', 'X' + from + i + '$', t + i * 600));
  const r = await run(known(crew, 11).concat(usual('owen', '10.9.9.9', 11), hop(0, 24, 5 * DAY), hop(24, 6, 8 * DAY)));
  assert.ok(r.tags('10.9.9.9 > puser26').includes('many-accounts'), r.tags('10.9.9.9 > puser26') + '');
});

// ---- quiet moves: valid passwords, no failures, nothing in a hurry (docs/test-results.md)
// people who each have a computer, sign in there every day and use the same two servers
const office = (n, who) => (who || ['ana', 'ben', 'cleo', 'dov', 'eva', 'finn']).flatMap((u, i) => days(n || 6, (d) => [[4768, d - 60 + i, { TargetUserName: 'WS-' + (i + 1) + '$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', TicketEncryptionType: '0x12', PreAuthType: '2', IpAddress: '::ffff:10.0.1.' + (i + 1) }], tgt(u, '10.0.1.' + (i + 1), d + i * 60), ticket(u, '10.0.1.' + (i + 1), 'FILE01$', d + i * 60 + 5), ticket(u, '10.0.1.' + (i + 1), 'APP01$', d + i * 60 + 9)]));
const go = (u, from, to, t) => [tgt(u, '10.0.1.' + from, t), ticket(u, '10.0.1.' + from, 'WS-' + to + '$', t + 1)];
test('an ordinary office has nothing to say', async () => { const r = await run(office()); assert.deepStrictEqual([r.tags(), r.L.places.includes('WS-1')], [[], true]); });
test('sideways: once onto somebody else\'s computer is a note, not a lead', async () => {
  const r = await run(office().concat(go('ana', 1, 2, 4 * DAY + HOUR)));
  assert.deepStrictEqual([r.tags('WS-1 > ana > WS-2'), r.score('WS-1 > ana > WS-2')], [['sideways'], 15]);
  assert.deepStrictEqual((await run(office().concat(go('ana', 1, 2, 4 * DAY + HOUR), go('ana', 1, 2, 5 * DAY + HOUR)))).J.score.filter((x) => x > 0).length, 1, 'the same path again');
  assert.deepStrictEqual((await run(office().concat(go('ana', 1, 2, HOUR)))).tags(), [], 'nothing is known on the first day');
});
test('sideways leaves out the help desk, shared computers and servers', async () => {
  const desk = days(4, (d) => go('ana', 1, 2 + (d / DAY + 1) % 5, d + 5 * HOUR)); assert.ok(!(await run(office().concat(desk))).tags().includes('sideways'), 'four computers on four days');
  const shared = days(5, (d) => ['ben', 'cleo', 'dov', 'eva'].flatMap((u, i) => go(u, i + 2, 1, d + 3 * HOUR + i * 60))); assert.ok(!(await run(office().concat(shared, go('finn', 6, 1, 5 * DAY + 4 * HOUR)))).tags('finn').includes('sideways'), 'four others are on it every day');
});
test('borrowed: an account that has a computer, used from another person\'s to get into a third', async () => {
  const r = await run(office().concat(go('ben', 1, 3, 4 * DAY + HOUR))); assert.deepStrictEqual([r.tags('WS-1 > ben > WS-3'), r.score('WS-1 > ben > WS-3')], [['borrowed', 'new-machine', 'sideways'], 55]);
  const home = await run(office().concat(go('ben', 1, 2, 4 * DAY + HOUR))); assert.deepStrictEqual([home.tags('WS-1 > ben > WS-2'), home.score('WS-1 > ben > WS-2')], [['borrowed', 'new-machine'], 35], 'from a colleague\'s desk to his own computer isn\'t a lead by itself');
  const server = await run(office().concat([tgt('ben', '10.0.1.1', 4 * DAY + HOUR), ticket('ben', '10.0.1.1', 'FILE01$', 4 * DAY + HOUR + 1)])); assert.ok(!server.tags().includes('borrowed'), 'at a colleague\'s desk, to a server');
});
test('stepping-stone: reached, and then used to reach the next one, is one lead', async () => {
  const at = 4 * DAY + HOUR, r = await run(office().concat(go('ana', 1, 2, at), go('ben', 2, 3, at + HOUR), go('cleo', 3, 4, at + 2 * HOUR))), f = r.J.findings.filter((x) => x.rule === 'stepping-stone');
  assert.deepStrictEqual([f.length, f[0].convs.length, f[0].d.route.map((x) => x.join(' > '))], [1, 3, ['WS-1 > ana > WS-2', 'WS-2 > ben > WS-3', 'WS-3 > cleo > WS-4']]);
  assert.deepStrictEqual(['WS-1 > ana > WS-2', 'WS-2 > ben > WS-3', 'WS-3 > cleo > WS-4'].map((k) => r.score(k)), [40, 40, 40]);
  assert.ok(!(await run(office().concat(go('ana', 1, 2, 3 * DAY + HOUR), go('ben', 2, 3, 4 * DAY + 5 * HOUR)))).tags().includes('stepping-stone'), 'more than a day later');
  assert.ok(!(await run(office().concat(go('ben', 2, 3, at), go('ana', 1, 2, at + HOUR)))).tags().includes('stepping-stone'), 'left before anybody arrived');
  assert.ok(!(await run(office().concat(go('ana', 1, 2, at), go('ben', 2, 1, at + HOUR)))).tags().includes('stepping-stone'), 'there and back is two people helping each other');
});
test('quiet moves need no three days of history, and use an older log\'s', async () => {
  const at = 2 * DAY + HOUR, moves = go('ana', 1, 2, at).concat(go('ben', 2, 3, at + HOUR));
  assert.ok((await run(office(3).concat(moves))).tags().includes('stepping-stone'), 'on the third day');
  assert.ok(!(await run(moves)).tags().length, 'an hour of log');
  const { Collect, Rules } = await load(), before = Rules.judge(build(Collect, office(4)), {}), J = Rules.judge(build(Collect, office(1).concat(go('ana', 1, 2, HOUR), go('ben', 2, 3, 2 * HOUR)).map(([id, t, f, h]) => [id, t + 4 * DAY, f, h])), { state: before.state });
  assert.ok(J.findings.some((f) => f.rule === 'stepping-stone'), 'with four days read first');
});
test('bad-company: a quiet first time on a machine where three others are in trouble', async () => {
  const roasts = (n) => ['ben', 'cleo', 'dov', 'eva'].slice(0, n).flatMap((u, i) => roast(u, '10.9.9.9', 8, 4 * DAY + i * HOUR)), quiet = ticket('finn', '10.9.9.9', 'APP01$', 4 * DAY + 6 * HOUR);
  let r = await run(office().concat(roasts(3), [quiet])); assert.deepStrictEqual([r.tags('10.9.9.9 > finn'), r.score('10.9.9.9 > finn')], [['bad-company', 'new-machine'], 40]);
  assert.ok(!(await run(office().concat(roasts(2), [quiet]))).tags().includes('bad-company'), 'two others');
  r = await run(office().concat(days(6, (d) => many(12, (u, i) => [ticket(u, '10.9.9.9', 'APP01$', d + i * 60)]).flat()), roasts(3), [quiet])); assert.ok(!r.tags().includes('bad-company'), 'a gateway that twelve others use');
  r = await run(office().concat(usual('owen', '10.9.9.9', 6), roasts(3))); assert.ok(!r.tags('owen').includes('bad-company'), 'whoever was there before it began');
});
test('a burst that reaches people\'s computers is counted once', async () => {
  const staff = many(30, (u) => u), r = await run(office(6, staff).concat(staff.slice(1, 26).flatMap((u, i) => go('user2', 1, i + 2, 4 * DAY + HOUR + i * 60)))); assert.deepStrictEqual(r.tags('WS-1 > user2 > WS-9'), ['fan-out', 'new-machine']);
});
test('quiet moves: what isn\'t new, isn\'t one person\'s, or happens on every desk', async () => {
  const at = 4 * DAY + HOUR;
  assert.deepStrictEqual((await run(office().concat(go('ana', 1, 2, HOUR), [ticket('ana', '10.0.1.99', 'WS-2$', at)]))).tags('10.0.1.99 > ana > WS-2').includes('sideways'), false, 'it had been on that computer before, from elsewhere');
  const everywhere = [2, 3, 4, 5, 6].flatMap((i) => days(6, (d) => [tgt('svc_agent', '10.0.1.' + (i + 10), d), [4768, d - 60, { TargetUserName: 'WS-' + (i + 10) + '$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', IpAddress: '::ffff:10.0.1.' + (i + 10) }]]));
  assert.ok(!(await run(office().concat(everywhere, go('ana', 1, 12, at)))).tags('ana').includes('sideways'), 'five machines with the same service account on them are nobody\'s computers');
  const shares = days(5, (d) => [tgt('ben', '10.0.1.1', d + 2 * HOUR)]); assert.ok(!(await run(office(6).concat(shares, go('ben', 1, 3, at + 3 * HOUR)))).tags('WS-1 > ben').includes('borrowed'), 'at that desk five days out of six');
  const staff = many(30, (u) => u), tour = staff.slice(1, 26).flatMap((u, i) => go('user0', 1, i + 2, at + i * 1200)), next = go('user1', 2, 30, at + 10 * HOUR);
  assert.ok(!(await run(office(6, staff).concat(tour, next))).tags('user1').includes('stepping-stone'), 'an inventory of 25 computers is no first step');
  assert.ok((await run(office(6, staff).concat(tour.slice(0, 4), next))).tags('user1').includes('stepping-stone'));
});
test('one person\'s computer stays that on the map, however many accounts an intruder brings', async () => {
  const { DomainMap } = await load(), at = 4 * DAY + HOUR, r = await run(office().concat(...['ana', 'cleo', 'dov', 'eva', 'finn'].map((u, i) => go(u, 1, 2, at + i * 600))));
  assert.deepStrictEqual([DomainMap.kinds(r.L).get('WS-2'), DomainMap.kinds(r.L, r.J.info.desks).get('WS-2'), r.J.info.desks.includes('FILE01')], ['server', 'workstation', false]);
});

// ---- a stolen account that only goes where its owner always goes: what gives it away is when, how and how often
// people at work: signed in at 8, something new opened every twenty minutes, home by 4
const worker = (u, ip, n) => days(n || 6, (d) => [tgt(u, ip, d)].concat(Array.from({ length: 24 }, (_, i) => ticket(u, ip, 'SRV' + i + '$', d + 60 + i * 1200))));
test('two-places: a new machine, while the usual one is still in use', async () => {
  const at = 5 * DAY + 2 * HOUR + 300, away = [ticket('ana', '10.9.9.9', 'SRV1$', at)];
  let r = await run(worker('ana', '10.0.0.5').concat(away)); assert.deepStrictEqual([r.tags('10.9.9.9 > ana'), r.score('10.9.9.9 > ana')], [['new-machine', 'two-places'], 15]); assert.deepStrictEqual(r.tags('10.0.0.5'), []);
  r = await run(worker('ana', '10.0.0.5').concat([ticket('ana', '10.9.9.9', 'OTHER$', at)])); assert.equal(r.score('10.9.9.9 > ana'), 25, 'a note adds nothing');
  r = await run(worker('ana', '10.0.0.5').filter(([, t]) => t < at || t > at + HOUR).concat(away)); assert.deepStrictEqual(r.tags('10.9.9.9 > ana'), ['new-machine'], 'nobody at the usual one for an hour');
  r = await run(worker('ana', '10.0.0.5').concat([ticket('ana', '10.9.9.9', 'SRV1$', 5 * DAY + 12 * HOUR)])); assert.ok(!r.tags('10.9.9.9 > ana').includes('two-places'), 'the owner has gone home');
  const same = Array.from({ length: 20 }, (_, i) => ticket('ana', '10.0.0.5', 'SRV1$', 5 * DAY + 60 + i * 900)); r = await run(worker('ana', '10.0.0.5', 5).concat([tgt('ana', '10.0.0.5', 5 * DAY)], same, away));
  assert.ok(!r.tags('10.9.9.9 > ana').includes('two-places'), 'a computer that repeats itself is nobody at work');
});
test('two-places goes by how many places are usual for the account', async () => {
  const at = 5 * DAY + 2 * HOUR + 300, away = [ticket('ana', '10.9.9.9', 'SRV1$', at)], one = worker('ana', '10.0.0.5'), two = worker('ana', '10.0.0.6');
  assert.equal((await run(one.concat(two, away))).score('10.9.9.9 > ana'), 15, 'always in two, now in three');
});
test('two-places leaves out going from one machine to the other, and machines many people share', async () => {
  const at = 5 * DAY + 2 * HOUR + 300, name = (h, ip) => days(6, (d) => [[4768, d - 60, { TargetUserName: h + '$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', IpAddress: '::ffff:' + ip }]]);
  const hop = await run(name('JUMP', '10.9.9.9').concat(worker('ana', '10.0.0.5'), [ticket('ana', '10.0.0.5', 'JUMP$', at - 30), ticket('ana', '10.9.9.9', 'SRV1$', at)])); assert.ok(hop.tags('JUMP > ana').includes('new-machine') && !hop.tags('JUMP > ana').includes('two-places'), hop.tags('JUMP > ana') + '');
  const shared = await run(worker('ana', '10.0.0.5').concat(many(6, (u) => usual(u, '10.9.9.9', 6)).flat(), [ticket('ana', '10.9.9.9', 'SRV1$', at)])); assert.ok(!shared.tags('10.9.9.9 > ana').includes('two-places'));
});
test('odd-hours: an arrival four hours from any it has kept, and more on a new machine with a name', async () => {
  const base = worker('ana', '10.0.0.5', 8), night = 7 * DAY - 7 * HOUR;
  let r = await run(base.concat([ticket('ana', '10.0.0.5', 'SRV1$', night)])); assert.deepStrictEqual([r.tags(), r.score('SRV1')], [['odd-hours'], 10]);
  r = await run(base.concat([ticket('ana', '10.0.0.5', 'SRV1$', 7 * DAY - 2 * HOUR)])); assert.deepStrictEqual(r.tags(), [], 'two hours early');
  r = await run(base.slice(0, 25 * 3).concat([ticket('ana', '10.0.0.5', 'SRV1$', 3 * DAY - 7 * HOUR)])); assert.deepStrictEqual(r.tags(), [], 'three days say little');
  r = await run(base.concat([ticket('ana', '10.9.9.9', 'SRV1$', night)])); assert.equal(r.score('10.9.9.9 > ana'), 25, 'an address may be home');
  r = await run(base.concat([[4768, night - 60, { TargetUserName: 'WS-9$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', IpAddress: '::ffff:10.9.9.9' }], ticket('ana', '10.9.9.9', 'SRV1$', night)])); assert.equal(r.score('WS-9 > ana'), 40);
});
test('odd-hours: a computer left on isn\'t somebody arriving', async () => {
  const left = Array.from({ length: 30 }, (_, i) => ticket('ana', '10.0.0.5', 'SRV1$', 6 * DAY + 8 * HOUR + i * 1800)); assert.deepStrictEqual((await run(worker('ana', '10.0.0.5', 7).concat(left))).tags(), []);
});
const calls = (u, n, t) => Array.from({ length: n }, (_, i) => logon(u, '10.0.0.5', 'FILE01', t + i * 20));
test('surge: the same server far more than ever before', async () => {
  const base = days(5, (d) => calls('ana', 6, d)); let r = await run(base.concat(calls('ana', 120, 4 * DAY + 2 * HOUR))); assert.deepStrictEqual([r.tags(), r.score('ana')], [['surge'], 0]); assert.deepStrictEqual([r.J.tags.flat()[0].d.n, r.J.tags.flat()[0].d.usual], [120, 6]);
  assert.deepStrictEqual((await run(base.concat(calls('ana', 40, 4 * DAY + 2 * HOUR)))).tags(), [], 'forty is a busy hour');
  assert.deepStrictEqual((await run(days(5, (d) => calls('ana', 30, d)).concat(calls('ana', 120, 4 * DAY + 2 * HOUR)))).tags(), [], 'four times a busy account\'s usual');
  assert.deepStrictEqual((await run(days(8, (d) => calls('ana', d >= 4 * DAY ? 120 : 6, d)))).tags(), [], 'four days running is a new habit');
});
test('logon-type: a way the account never used, or never here', async () => {
  const net = days(5, (d) => [logon('ana', '10.0.0.5', 'FILE01', d)]), rdp = (h, t) => logon('ana', '10.0.0.5', h, t, { LogonType: 10 });
  let r = await run(net.concat([rdp('FILE01', 4 * DAY + HOUR)])); assert.deepStrictEqual([r.tags(), r.score('ana')], [['logon-type'], 20]);
  r = await run(net.concat(days(5, (d) => [rdp('TS01', d + 600)]), [rdp('FILE01', 4 * DAY + HOUR)])); assert.deepStrictEqual([r.tags(), r.score('FILE01')], [['logon-type'], 10], 'new here only');
  assert.deepStrictEqual((await run(net.concat([logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + HOUR, { LogonType: 7 })]))).tags(), [], 'an unlock');
  assert.deepStrictEqual((await run(net.slice(0, 2).concat([rdp('FILE01', DAY + HOUR)]))).tags(), [], 'too little to go on');
  assert.deepStrictEqual((await run(net.concat([rdp('NEW01', 4 * DAY + HOUR)]))).tags(), ['new-service'], 'a new server, which is one new thing and not two');
  assert.deepStrictEqual((await run(net.concat([logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + HOUR, { LogonType: 8 }), logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + HOUR + 9, { LogonType: 4 })]))).tags(), [], 'other changes of type happen all day');
  r = await run(net.concat([logon('ana', '10.9.9.9', 'FILE01', 4 * DAY + HOUR, { LogonType: 10 })])); assert.equal(r.score('10.9.9.9 > ana'), 35, 'from a new machine too, it stays just under a lead');
  assert.deepStrictEqual((await run(net.concat([logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + HOUR, { LogonType: 2 })]))).tags(), [], 'at the keyboard isn\'t from another machine, whatever the log says');
  assert.deepStrictEqual((await run(days(5, (d) => [rdp('FILE01', d)]).concat([logon('ana', '10.0.0.5', 'FILE01', 4 * DAY + HOUR)]))).tags(), [], 'the network sign-in beside a remote desktop');
});
test('the quiet-account rules carry over from an older log', async () => {
  const { Collect, Rules } = await load(), older = Rules.judge(build(Collect, worker('ana', '10.0.0.5', 6)), {}), later = worker('ana', '10.0.0.5', 1).concat([ticket('ana', '10.9.9.9', 'SRV1$', 2 * HOUR + 300), ticket('ana', '10.0.0.5', 'SRV1$', 17 * HOUR)]).map(([id, t, f, h]) => [id, t + 6 * DAY, f, h]);
  const L = build(Collect, later); assert.deepStrictEqual(tagsOf(L, Rules.judge(L, {})), []); assert.deepStrictEqual(tagsOf(L, Rules.judge(L, { state: older.state })), ['new-machine', 'odd-hours', 'two-places']);
});
test('many-places: a jump in how many places, against what\'s usual for that account', async () => {
  const at = 5 * DAY + 3 * HOUR, from = (n, t, u) => Array.from({ length: n }, (_, i) => ticket(u || 'svc_x', '10.0.' + i + '.9', 'SRV1$', t + i * 60)), base = (n) => days(5, (d) => from(n, d));
  const f = (r) => r.J.findings.filter((x) => x.rule === 'many-places').map((x) => [x.d.n, x.d.usual]);
  assert.deepStrictEqual(f(await run(base(1).concat(from(6, at)))), [[6, 1]]);
  assert.deepStrictEqual(f(await run(base(4).concat(from(6, at)))), [], 'always in four, now in six');
  assert.deepStrictEqual(f(await run(base(4).concat(from(12, at)))), [[12, 4]], 'always in four, now in twelve');
  assert.deepStrictEqual(f(await run(base(1).concat(from(4, at)))), [], 'four at once is not many');
  assert.deepStrictEqual(f(await run(base(1).concat(from(6, at), from(6, at + DAY), from(6, at + 2 * DAY)))), [], 'three days of it is a new habit');
  assert.deepStrictEqual(f(await run(from(6, HOUR))), [], 'nothing is known on the first day');
});
test('piling-up: three different kinds of quiet sign from one account on one machine, within a day', async () => {
  const net = days(8, (d) => [logon('ana', '10.0.0.5', 'FILE01', d), logon('ana', '10.0.0.5', 'FILE02', d + 3 * HOUR)]), night = 7 * DAY - 7 * HOUR, late = logon('ana', '10.9.9.9', 'FILE01', night), rdp = (t) => logon('ana', '10.9.9.9', 'FILE02', t, { LogonType: 10 });
  let r = await run(net.concat([late, rdp(night + 6 * HOUR)])); assert.deepStrictEqual([r.tags('FILE01'), r.score('10.9.9.9 > ana > FILE01'), r.tags('10.9.9.9 > ana > FILE02'), r.score('10.9.9.9 > ana > FILE02')], [['new-machine', 'odd-hours', 'piling-up'], 50, ['logon-type', 'new-machine', 'piling-up'], 60]);
  const f = r.J.findings.filter((x) => x.rule === 'piling-up'); assert.deepStrictEqual([f.length, f[0].convs.length, Array.from(f[0].d.kinds).sort()], [1, 2, ['at an odd hour', 'in another way than usual', 'somewhere new']]);
  r = await run(net.concat([late])); assert.deepStrictEqual([r.tags('10.9.9.9').includes('piling-up'), r.score('10.9.9.9')], [false, 25], 'two kinds');
  r = await run(net.concat([logon('ana', '10.9.9.9', 'NEW01', 6 * DAY + HOUR), rdp(6 * DAY + 2 * HOUR)])); assert.ok(!r.tags().includes('piling-up'), 'a new machine and a new server are one kind');
  r = await run(net.concat([logon('ana', '10.9.9.9', 'FILE01', 5 * DAY - 7 * HOUR), rdp(6 * DAY + 2 * HOUR)])); assert.ok(!r.tags().includes('piling-up'), 'more than a day apart');
});
const dcLogon = (u, ip, t, x) => [4624, t, { TargetUserName: u, TargetDomainName: 'CORP', LogonType: 10, AuthenticationPackageName: 'Kerberos', WorkstationName: '-', IpAddress: ip, TargetLogonId: '0x' + (9000 + Math.round(t)).toString(16), LogonGuid: '{00000000-0000-0000-0000-000000000000}', ...x }];
test('dc-remote: remote desktop onto a controller, from a machine that never did that', async () => {
  const base = usual('ana', '10.0.0.5', 6).concat(days(6, (d) => [tgt('adm', '10.0.0.9', d), dcLogon('adm', '10.0.0.9', d + 5)]));
  let r = await run(base.concat([dcLogon('adm', '10.0.0.5', 5 * DAY + HOUR)])); assert.deepStrictEqual([r.tags('10.0.0.5 > adm'), r.score('10.0.0.5 > adm')], [['dc-remote'], 30]);
  assert.equal((await run(base.concat([dcLogon('adm', '10.9.9.9', 5 * DAY + HOUR)]))).score('10.9.9.9 > adm'), 45, 'and from somewhere new to the account it is a lead');
  assert.ok(!r.tags('10.0.0.9').includes('dc-remote'), 'the machine that always does');
  assert.ok(!(await run(base.concat([dcLogon('adm', '10.0.0.5', 5 * DAY + HOUR, { LogonType: 3 })]))).tags().includes('dc-remote'), 'over the network everybody does');
  assert.ok(!(await run([tgt('adm', '10.0.0.5', 0), dcLogon('adm', '10.0.0.5', HOUR)])).tags().includes('dc-remote'), 'an hour of log');
});
test('new-account: turns up late, and has no business being everywhere', async () => {
  const base = usual('ana', '10.0.0.5', 9), at = 7 * DAY + HOUR;
  let r = await run(base.concat([tgt('newbie', '10.0.0.7', at), ticket('newbie', '10.0.0.7', 'FILE01$', at + 5)])); assert.deepStrictEqual([r.tags('newbie'), r.score('newbie'), r.tags('ana')], [['new-account'], 10, []]);
  r = await run(base.concat(Array.from({ length: 11 }, (_, i) => ticket('itadm', '10.0.0.7', 'X' + i + '$', at + i * 60)))); assert.ok(r.tags('itadm').includes('fan-out') && r.score('itadm') === 40, r.score('itadm') + '');
  assert.ok(!(await run(base.concat([tgt('newbie', '10.0.0.7', 2 * DAY)]))).tags().includes('new-account'), 'on the third day everybody is still turning up');
  assert.ok(!(await run(base.concat(days(3, (d) => [ticket('newbie', '10.0.0.7', d ? 'APP01$' : 'FILE01$', 6 * DAY + d)])))).tags('newbie > APP01').includes('new-account'), 'only its first day');
});
test('stranger: a computer with no computer account, where the others have one', async () => {
  const pc = (i) => 'PC' + i, joined = many(25, (u, i) => days(6, (d) => [[4768, d + i, { TargetUserName: pc(i) + '$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', IpAddress: '::ffff:10.0.2.' + (i + 1) }], tgt(u, '10.0.2.' + (i + 1), d + 60 + i), ticket(u, '10.0.2.' + (i + 1), 'FILE01$', d + 90 + i)])).flat();
  const check = (u, ws, t) => [4776, t, { PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0', TargetUserName: u, Workstation: ws, Status: '0x0' }];
  let r = await run(joined.concat([check('user3', 'KALI', 5 * DAY + HOUR)])); assert.ok(r.tags('KALI').includes('stranger')); assert.ok(!r.tags('PC').includes('stranger'));
  assert.ok(!(await run(joined.concat([check('user3', 'PC7', 5 * DAY + HOUR)]))).tags().includes('stranger'), 'one of ours');
  assert.ok(!(await run(joined.concat(days(4, (d) => [check('user3', 'BYOD', d + 2 * HOUR)])))).tags().includes('stranger'), 'there on four days');
  assert.ok(!(await run(usual('ana', '10.0.0.5', 6).concat([check('ana', 'KALI', 5 * DAY + HOUR)]))).tags().includes('stranger'), 'a log with no computer accounts can\'t say');
});
test('new-account: says nothing where many accounts turn up late', async () => {
  const at = 7 * DAY + HOUR, crowd = many(25, (u, i) => [ticket(u, '10.0.3.' + (i + 1), 'FILE01$', at + i * 60)]).flat(), burst = (n) => Array.from({ length: n }, (_, i) => ticket('itadm', '10.0.0.7', 'X' + i + '$', at + i * 60));
  let r = await run(usual('ana', '10.0.0.5', 9).concat(crowd, burst(11))); assert.deepStrictEqual(r.tags(), [], 'eleven servers, by one of many newcomers');
  r = await run(usual('ana', '10.0.0.5', 9).concat(crowd, burst(21))); assert.deepStrictEqual([r.tags('itadm'), r.score('itadm')], [['fan-out'], 20], 'twenty, as for any account without a past');
});
// a service account's ordinary week: the server it runs on asks for it, and it reaches a file server
const HAND = { LogonType: 10 }, atServer = (u, host, t, type) => logon(u, '-', host, t, { LogonType: type });
test('service-by-hand: a service account at the keyboard or over remote desktop, which it never did', async () => {
  const svc = (u) => days(6, (d) => [logon(u, '10.0.0.40', 'FILE01', d), logon(u, '10.0.0.40', 'APP01', d + 60)]), at = 5 * DAY + 2 * HOUR;
  let r = await run(svc('svc_erp').concat([logon('svc_erp', '10.0.0.40', 'APP01', at, HAND)])); assert.deepStrictEqual([r.tags('APP01'), r.score('APP01'), r.tags('FILE01')], [['service-by-hand'], 40, []]);
  r = await run(svc('svc_erp').concat([atServer('svc_erp', 'APP01', at, 2)])); assert.ok(r.tags().includes('service-by-hand'), 'typed at the server itself');
  assert.ok(!(await run(svc('ana').concat([logon('ana', '10.0.0.40', 'APP01', at, HAND)]))).tags().includes('service-by-hand'), 'a person');
  assert.ok(!(await run(svc('mservices').concat([logon('mservices', '10.0.0.40', 'APP01', at, HAND)]))).tags().includes('service-by-hand'), 'only has the word in it');
  assert.ok(!(await run(svc('svc_erp').concat([logon('svc_erp', '10.0.0.40', 'APP01', at)]))).tags().length, 'over the network, as always');
  assert.ok(!(await run(svc('svc_erp').concat([logon('svc_erp', '10.0.0.40', 'APP01', DAY, HAND), logon('svc_erp', '10.0.0.40', 'APP01', at, HAND)]))).tags().includes('service-by-hand'), 'done before');
  assert.ok(!(await run([logon('svc_erp', '10.0.0.40', 'APP01', HOUR, HAND)])).tags().includes('service-by-hand'), 'an hour of log');
  // known by its tickets, or by what Windows does with it, whatever it's called
  r = await run(svc('erpuser').concat([ticket('ana', '10.0.0.5', 'erpuser', 60), logon('erpuser', '10.0.0.40', 'APP01', at, HAND)])); assert.ok(r.tags('> CORP\\erpuser').concat(r.tags('erpuser')).includes('service-by-hand'), 'has tickets of its own');
  r = await run(days(6, (d) => [atServer('erpuser', 'APP01', d, 5), logon('erpuser', '10.0.0.40', 'FILE01', d + 9)]).concat([logon('erpuser', '10.0.0.40', 'FILE01', at, HAND)])); assert.deepStrictEqual([r.tags('FILE01').includes('service-by-hand'), r.score('10.0.0.40 > erpuser > FILE01')], [true, 20], 'started by Windows on five days: a hint');
});
test('service-by-hand: after three days it\'s a habit', async () => {
  const base = days(12, (d) => [logon('svc_erp', '10.0.0.40', 'FILE01', d)]), rdp = (d) => logon('svc_erp', '10.0.0.40', 'S' + d, d * DAY + HOUR, HAND), r = await run(base.concat([5, 6, 7, 8, 9].map(rdp)));
  assert.deepStrictEqual([5, 6, 7, 8, 9].map((d) => r.tags('> S' + d).includes('service-by-hand')), [true, true, true, false, false]); assert.strictEqual(r.J.findings.filter((f) => f.rule === 'service-by-hand').length, 1, 'three servers, one lead');
});
test('service-at-desk: a service account from a computer one person uses', async () => {
  const pc = (n, ip, t) => [4768, t, { TargetUserName: n + '$', TargetDomainName: 'CORP', ServiceName: 'krbtgt', Status: '0x0', IpAddress: '::ffff:' + ip }];
  const base = days(6, (d) => [pc('WS1', '10.0.0.5', d), pc('APP01', '10.0.0.40', d), tgt('ana', '10.0.0.5', d + 9), ticket('ana', '10.0.0.5', 'FILE01$', d + 20), tgt('svc_erp', '10.0.0.40', d + 9), ticket('svc_erp', '10.0.0.40', 'FILE01$', d + 30)]), at = 5 * DAY + 2 * HOUR;
  let r = await run(base.concat([tgt('svc_erp', '10.0.0.5', at), ticket('svc_erp', '10.0.0.5', 'FILE01$', at + 5)])); assert.deepStrictEqual([r.tags('WS1 > svc_erp > FILE01'), r.score('WS1 > svc_erp > FILE01')], [['new-machine', 'service-at-desk'], 40]);
  assert.ok(!r.tags('APP01 > svc_erp').length, 'its own server');
  assert.ok(!(await run(base.concat(days(6, (d) => [tgt('bob', '10.0.0.41', d)]), [tgt('bob', '10.0.0.5', at), ticket('bob', '10.0.0.5', 'FILE01$', at + 5)]))).tags().includes('service-at-desk'), 'another person');
  assert.ok(!(await run(base.concat(days(6, (d) => [ticket('svc_erp', '10.0.0.5', 'FILE01$', d + 50)])))).tags().includes('service-at-desk'), 'does it every day');
});
test('woke-up: weeks of quiet, and more than it ever was away', async () => {
  const ana = usual('ana', '10.0.0.5', 50), bob = (l) => l.map((d) => ticket('bob', '10.0.0.6', 'FILE01$', d * DAY + 300)), of = async (l, more) => { const r = await run(ana.concat(bob(l), more || [])), g = []; r.J.tags.forEach((x) => x.forEach((y) => { if (y.id === 'woke-up') g.push([y.points, y.d.days]); })); return g; };
  assert.deepStrictEqual(await of([0, 1, 2, 3, 20]), [[10, 17]]); assert.deepStrictEqual(await of([0, 1, 2, 3, 40]), [[25, 37]]);
  assert.deepStrictEqual(await of([0, 1, 2, 3, 13]), [], 'ten days'); assert.deepStrictEqual(await of([0, 10, 25]), [], 'it\'s often away'); assert.deepStrictEqual(await of([0, 30, 31, 32]), [[25, 30]]);
  assert.deepStrictEqual(await of([0, 1, 2, 3, 40], many(9, (u, i) => [ticket(u, '10.0.3.' + (i + 1), 'FILE01$', i), ticket(u, '10.0.3.' + (i + 1), 'FILE01$', 39 * DAY + i)]).flat()), [], 'ten came back in the same days');
  const hole = usual('ana', '10.0.0.5', 5).concat(bob([0, 1, 4, 40]), [tgt('ana', '10.0.0.5', 40 * DAY)]), r = await run(hole); assert.ok(!r.tags().includes('woke-up'), 'the log was empty, not the account quiet');
});
test('woke-up: a wrong password isn\'t a return, and an older log counts', async () => {
  const { Collect, Rules } = await load(), old = build(Collect, usual('ana', '10.0.0.5', 30).concat([ticket('bob', '10.0.0.6', 'FILE01$', 60)])), first = Rules.judge(old, {});
  const now = (x) => Rules.judge(build(Collect, days(3, (d) => [ticket('ana', '10.0.0.5', 'FILE01$', 30 * DAY + d)]).concat(x)), { state: first.state }), ids = (J) => J.tags.flat().map((g) => g.id);
  assert.ok(ids(now([ticket('bob', '10.0.0.6', 'FILE01$', 31 * DAY)])).includes('woke-up')); assert.ok(!ids(now([badPassword('bob', '10.0.0.6', 31 * DAY)])).includes('woke-up'));
});
test('automated: a person\'s account as a scheduled task or a service', async () => {
  const base = days(6, (d) => [atServer('ana', 'WS1', d, 2), logon('ana', '10.0.0.5', 'FILE01', d + 60)]), at = 5 * DAY + HOUR;
  let r = await run(base.concat([atServer('ana', 'WS1', at, 4)])); assert.ok(r.tags().includes('automated')); assert.ok((await run(base.concat([atServer('ana', 'WS1', at, 5)]))).tags().includes('automated'));
  assert.ok(!(await run(base.concat([atServer('ana', 'WS1', DAY, 4), atServer('ana', 'WS1', at, 4)]))).tags().includes('automated'), 'she has a script');
  assert.ok(!(await run(days(6, (d) => [logon('svc_x', '10.0.0.5', 'FILE01', d)]).concat([atServer('svc_x', 'FILE01', at, 4)]))).tags().includes('automated'), 'nobody used it by hand');
});
