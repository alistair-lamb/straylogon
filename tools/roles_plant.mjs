// Are service accounts used by hand, accounts that were asleep, and people's accounts turned into scheduled tasks found?
// Plants made-up ones in made-up companies that also have the ordinary versions of all that, and counts both:
//   node tools/roles_plant.mjs [companies]
// In every company some people go on holiday for two or three weeks, a dozen contractors drop in now and then, a job runs
// once a month, an administrator uses a service account by hand once and from their own desk once, and two people schedule
// a script. How often that really happens is a guess, so this compares versions of the rules and isn't a false alarm rate.
import { toCSV } from './synth.mjs';
import { company } from './noisy.mjs';
import { Readers, Rules, Story } from './node.mjs';
const HOUR = 3600, DAY = 86400, DAYS = 45, START = Date.UTC(2026, 8, 7) / 1000, each = Number(process.argv[2]) || 8;
const SVC = ['svc_report', 'svc_erp', 'svc_web', 'svc_build', 'svc_hr', 'svc_crm'];
const KINDS = ['a service account, over remote desktop to a server it uses', 'a service account, from somebody\'s computer', 'an account asleep for a month, from somebody else\'s computer', 'the same, from its own computer', 'somebody\'s account, as a scheduled task'];
const best = KINDS.map(() => []), tags = KINDS.map(() => ({})), odd = {}, why = {}; let leads = 0, new40 = 0;
for (let seed = 1; seed <= each; seed++) {
  const C = company(900 + seed, DAYS, START), { people, rnd, chance } = C, take = (l) => l.splice(Math.floor(rnd() * l.length), 1)[0], who = (e) => String(e.f.TargetUserName).split('@')[0], work = (d) => { while (!people[0].ip[d] || !people[1].ip[d]) d++; return d; };
  const pool = people.slice(), gone = new Map(), mine = new Map(), okay = new Map(), note = (m, k, ip, ws, user, svc) => { for (const s of [ip, ws]) m.set([s, user, svc].join('|').toLowerCase(), k); };
  const away = (p, a, b) => gone.set(p.user, [START + a * DAY, START + b * DAY]);
  const at = (d, h) => START + d * DAY + (h || 9 + 7 * rnd()) * HOUR, svcOn = {}; for (const e of C.events) if (e.id === 4768 && SVC.includes(who(e))) svcOn[who(e)] = e.f.IpAddress.replace('::ffff:', '');
  const ask = (user, ip, svc, t) => { C.more({ id: 4768, t, host: C.dc, f: { TargetUserName: user, TargetDomainName: 'TALLOWFINCH', ServiceName: 'krbtgt', Status: '0x0', TicketEncryptionType: '0x12', PreAuthType: '2', IpAddress: '::ffff:' + ip } }); C.more({ id: 4769, t: t + 1, host: C.dc, f: { TargetUserName: user + '@TALLOW.EXAMPLE', TargetDomainName: 'TALLOW.EXAMPLE', ServiceName: svc + '$', Status: '0x0', TicketEncryptionType: '0x12', IpAddress: '::ffff:' + ip, LogonGuid: '{00000000-0000-0000-0000-000000000000}', TransmittedServices: '-' } }); if (svc === 'FILE01') C.logon({ user, sid: 'S-1-5-21-9-9-9-1' }, ip, t + 2); };
  const task = (p, t) => { C.logon(p, '-', t, { LogonType: '4', on: 'FILE01' }); };
  const desk = (not) => { let q; do q = people[Math.floor(rnd() * people.length)]; while (q === not || gone.has(q.user) || new Set(q.ip.filter(Boolean)).size > 1); return q; };
  // ---- the ordinary versions
  const holiday = Array.from({ length: Math.round(people.length * 0.06) }, () => take(pool)); for (const p of holiday) { const a = 6 + Math.floor(rnd() * 20); away(p, a, a + 14 + Math.floor(rnd() * 8)); okay.set(p.user, 'holiday'); }
  for (let k = 0; k < 12; k++) for (let d = Math.floor(rnd() * 12); d < DAYS; d += 1 + Math.floor(-9 * Math.log(1 - rnd()))) if (d < DAYS) { ask('ext-' + k, '10.20.7.' + (10 + k), 'FILE01', at(d)); okay.set('ext-' + k, 'contractor'); }
  for (const d of [1, 31]) ask('svc_monthly', '10.20.1.99', 'FILE01', at(d, 2)); okay.set('svc_monthly', 'monthly job');
  const hands = SVC.slice(), adm = desk(), usedBy = take(hands), usedAt = take(hands); C.logon({ user: usedBy, sid: 'S-1-5-21-9-9-9-2' }, adm.ip[work(20)], at(work(20)), { LogonType: '10' }); ask(usedAt, adm.ip[work(25)], 'FILE02', at(work(25))); okay.set(usedBy, 'admin, by hand'); okay.set(usedAt, 'admin, from a desk');
  // people who are on FILE01 by hand most days: only of those does the log know what's usual
  const rdp = new Map(); for (const e of C.out) if (e.id === 4624 && e.f.LogonType === '10') { const u = who(e); if (!rdp.has(u)) rdp.set(u, new Set()); rdp.get(u).add(Math.floor((e.t - START) / DAY)); }
  const regulars = pool.filter((p) => rdp.has(p.user) && rdp.get(p.user).size >= 8), pull = () => { const p = take(regulars); pool.splice(pool.indexOf(p), 1); return p; };
  for (let k = 0; k < 2; k++) { const p = pull(); okay.set(p.user, 'own script'); for (let d = 22; d < DAYS; d++) task(p, at(d, 3)); }
  // ---- the intruder's
  for (let k = 0; k < 2; k++) {
    let d = work(28 + Math.floor(rnd() * 14)), u = take(hands), q = desk(), t = at(d);
    C.logon({ user: u, sid: 'S-1-5-21-9-9-9-3' }, svcOn[u], t, { LogonType: '10' }); note(mine, 0, svcOn[u], u.replace('svc_', '') + '01', u, 'FILE01'); if (u === 'svc_report') note(mine, 0, 'APP03', 'APP03', u, 'FILE01');
    if (hands.length) { u = take(hands); ask(u, q.ip[d], 'FILE02', t + HOUR); note(mine, 1, q.ip[d], q.home, u, 'FILE02'); }
    for (const own of [0, 1]) { const p = take(pool), d2 = work(38 + Math.floor(rnd() * 5)); away(p, 6, 99); const m = own ? p : desk(p); C.out.push({ keep: 1 }); C.out.pop(); const n = C.out.length; ask(p.user, m.ip[d2] || m.ip.filter(Boolean)[0], 'FILE01', at(d2)); for (let i = n; i < C.out.length; i++) C.out[i].keep = 1; note(mine, 2 + own, m.ip[d2] || m.ip.filter(Boolean)[0], m.home, p.user, 'FILE01'); }
    const p = pull(); task(p, at(d, 11)); mine.set(['file01', p.user, 'file01'].join('|').toLowerCase(), 4);
  }
  const rows = C.out.filter((e) => { const g = gone.get(who(e)); return e.keep || !g || e.t < g[0] || e.t >= g[1]; }).sort((a, b) => a.t - b.t); for (const e of rows) delete e.keep;
  const f = new Blob([toCSV(rows)]); f.name = 'x.csv'; const { log: L } = await Readers.open([f]), J = Rules.judge(L, {}), convs = [], hit = new Map();
  for (let c = 0; c < J.score.length; c++) { const src = L.places[L.convSrc[c]], user = L.accounts[L.convUser[c]], svc = L.places[L.convSvc[c]], k = mine.get([src, user.split('\\').pop(), svc].join('|').toLowerCase()); if (k !== undefined) { const key = k + '|' + user; if (!hit.has(key) || J.score[c] > J.score[hit.get(key)]) hit.set(key, c); } else convs.push({ i: c, src, user, svc, key: String(c), first: L.t[L.rows[L.start[c]]] }); }
  const seen = new Set(Array.from(hit.keys(), (x) => x.split('|')[1])); if (hit.size !== new Set(Array.from(mine, ([k, v]) => v + k.split('|')[1])).size) console.log('company ' + seed + ': ' + hit.size + ' planted accounts seen');
  for (const [key, c] of hit) { const k = Number(key[0]); best[k].push(J.score[c]); for (const g of J.tags[c]) tags[k][g.id] = (tags[k][g.id] || 0) + 1; }
  const rest = convs.filter((c) => !seen.has(c.user)), l = Story.leads(rest, J).filter((x) => x.score >= Rules.MEDIUM); leads += l.length; for (const x of l) { const w = J.tags[x.top.i].map((g) => g.id).join(' + '); why[w] = (why[w] || 0) + 1; }
  const top = new Map(); for (const c of rest) { const o = okay.get(c.user.split('\\').pop()); if (o) top.set(o + '|' + c.user, Math.max(top.get(o + '|' + c.user) || 0, J.score[c.i])); } for (const [k, v] of top) { const o = odd[k.split('|')[0]] || (odd[k.split('|')[0]] = []); o.push(v); }
}
const row = (name, l, t) => '| ' + name + ' | ' + l.filter((x) => x >= 40).length + ' of ' + l.length + ' | ' + l.filter((x) => x >= 10 && x < 40).length + ' |' + (t ? ' ' + Object.entries(t).sort((a, b) => b[1] - a[1]).map(([a, b]) => a + ' ' + b).join(', ') + ' |' : '');
console.log('| Planted | 40 or more | 10 to 39 | Tags |\n|---|---|---|---|'); KINDS.forEach((n, k) => console.log(row(n, best[k], tags[k])));
console.log('\n| The ordinary version, highest path of each account | 40 or more | 10 to 39 |\n|---|---|---|'); for (const [k, l] of Object.entries(odd)) console.log(row(k, l));
console.log('\nOrdinary leads: ' + leads + ' in ' + each + ' companies of 200 people, ' + DAYS + ' days each\n' + Object.entries(why).sort((a, b) => b[1] - a[1]).map(([a, b]) => b + ' ' + a).join('\n'));
