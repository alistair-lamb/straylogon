// Would it have found real break-ins? Replays the sign-ins of published intrusions in made-up companies, and says whether
// each one gave a lead, how soon, and how much of it: node tools/reported.mjs [companies]
// Written from other people's reports, after the rules were frozen, so they weren't made to fit. Only what the reports say
// about signing in is here, and only as the domain controllers, FILE01 and JUMP01 would log it. Gaps in a report are filled
// with the plainest guess. The companies are made up (tools/noisy.mjs).
import { toCSV } from './synth.mjs';
import { company } from './noisy.mjs';
import { Readers, Rules, Story } from './node.mjs';
const MIN = 60, HOUR = 3600, DAY = 86400, DAYS = 16, START = Date.UTC(2026, 10, 30) / 1000, each = Number(process.argv[2]) || 8;
const LOGGED = new Set(['DC01', 'DC02', 'FILE01', 'JUMP01']), ZERO = '{00000000-0000-0000-0000-000000000000}';
const SERVERS = ['FILE01', 'FILE02', 'FILE03', 'SQL01', 'SQL02', 'APP01', 'APP02', 'APP03', 'WEB01', 'WEB02', 'MAIL01', 'PRINT01', 'BACKUP01', 'HR01', 'ERP01', 'CRM01', 'WIKI01', 'BUILD01', 'DEV01', 'CAD01', 'SCCM01', 'ARCH01'];

// what an intruder can do. Each leaves what the logs would hold, and remembers which path it was
function hands(C) {
  const mine = new Map(), had = new Map(), name = new Map();
  for (const e of C.events) if (e.id === 4768 && /\$$/.test(e.f.TargetUserName) && !/^WS-/.test(e.f.TargetUserName)) name.set(e.f.TargetUserName.slice(0, -1), e.f.IpAddress.replace('::ffff:', ''));
  const ipOf = (m) => name.get(m) || m, note = (t, src, user, svc) => { const k = [src, user, svc].join('|').toLowerCase(); if (!mine.has(k)) mine.set(k, t); };
  const dc = (t, id, f) => C.more({ id, t, host: C.dc, f });
  const h = {
    mine,
    // Kerberos from src to a server; over remote desktop, a network sign-in and then a remote one
    go(t, src, user, svc, rdp) {
      const ip = ipOf(src.ip || src), from = src.name || src, p = { user, sid: 'S-1-5-21-1180699209-877415012-3182924384-9' + user.length }, k = ip + user;
      if (!(t - had.get(k) < 9 * HOUR)) { had.set(k, t); C.tgt(p, ip, t); }
      dc(t + 1, 4769, { TargetUserName: user + '@TALLOW.EXAMPLE', TargetDomainName: 'TALLOW.EXAMPLE', ServiceName: svc + '$', ServiceSid: 'S-1-5-21-1180699209-877415012-3182924384-' + (2000 + svc.length), Status: '0x0', TicketEncryptionType: '0x12', IpAddress: '::ffff:' + ip, LogonGuid: ZERO, TransmittedServices: '-' });
      if (LOGGED.has(svc)) { C.logon(p, ip, t + 2, { on: svc }); if (rdp) C.logon(p, ip, t + 3, { on: svc, LogonType: '10' }); }
      note(t, from, user, svc);
    },
    // NTLM, as remote desktop to an address or from a machine outside the domain does: the controller only sees the name it gives
    ntlm(t, ws, user, ok) { dc(t, 4776, { PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0', TargetUserName: user, Workstation: ws, Status: ok === false ? '0xc000006a' : '0x0' }); note(t, ws, user, 'NTLM'); },
    wrong(t, src, user) { dc(t, 4771, { TargetUserName: user, ServiceName: 'krbtgt/TALLOWFINCH', Status: '0x18', PreAuthType: '2', IpAddress: '::ffff:' + ipOf(src.ip || src) }); note(t, src.name || src, user, 'krbtgt'); },
    roast(t, src, user, n) { const ip = ipOf(src.ip || src); ['svc_sql01', 'svc_sql02', 'svc_web', 'svc_erp', 'svc_crm', 'svc_wiki', 'svc_report', 'svc_build', 'svc_hr'].slice(0, n).forEach((s, i) => { dc(t + i, 4769, { TargetUserName: user + '@TALLOW.EXAMPLE', TargetDomainName: 'TALLOW.EXAMPLE', ServiceName: s, Status: '0x0', TicketEncryptionType: '0x17', IpAddress: '::ffff:' + ip, LogonGuid: ZERO, TransmittedServices: '-' }); note(t + i, src.name || src, user, s); }); },
    asrep(t, src, user) { dc(t, 4768, { TargetUserName: user, TargetDomainName: 'TALLOWFINCH', ServiceName: 'krbtgt', Status: '0x0', TicketEncryptionType: '0x17', PreAuthType: '0', IpAddress: '::ffff:' + ipOf(src.ip || src) }); note(t, src.name || src, user, 'krbtgt'); },
  };
  return h;
}

const R = {
  // thedfirreport.com, December 17, 2025: valid logins, look-alike admins, days of quiet, then backups
  'Lynx, 9 days': (h, C, t0) => {
    const b = C.box, out = 'WIN-OUTSIDE'; h.ntlm(t0, out, C.victim.user); h.go(t0 + 10 * MIN, b, C.admin, 'DC01', true);
    for (const u of ['administratr', 'svc-lookalike']) for (const s of ['APP01', 'APP02', 'APP03']) h.go(t0 + DAY + C.rnd() * HOUR, 'DC01', u, s);
    h.ntlm(t0 + 5 * DAY, out, C.victim.user); C.people.slice(20, 60).forEach((p, i) => h.wrong(t0 + 5 * DAY + 20 * MIN + i, b, p.user)); SERVERS.forEach((s, i) => h.go(t0 + 5 * DAY + 40 * MIN + i * 5, b, C.admin, s));
    for (const [i, s] of ['DC01', 'APP01', 'APP02', 'DC02'].entries()) h.go(t0 + 7 * DAY + i * 15 * MIN, b, C.admin, s, true);
    for (const [i, s] of ['BACKUP01', 'FILE01', 'FILE02', 'FILE03'].entries()) h.go(t0 + 8 * DAY + i * 12 * MIN, i ? 'BACKUP01' : b, C.admin, s, true);
  },
  // thedfirreport.com, September 8, 2025: a local account, the built-in Administrator, remote desktop through a proxy
  'Play, RansomHub and DragonForce, 6 days': (h, C, t0) => {
    const b = C.box; h.go(t0 + HOUR, b, 'Administrator', 'DC01', true); for (const [i, s] of ['APP01', 'SQL01', 'BACKUP01', 'WEB01'].entries()) h.go(t0 + 2 * HOUR + i * 50 * MIN, b, 'Administrator', s, true);
    h.go(t0 + DAY + HOUR, b, 'Administrator', 'FILE01', true); h.go(t0 + DAY + 3 * HOUR, 'BACKUP01', 'Administrator', 'DC01'); h.go(t0 + 5 * DAY, b, 'Administrator', 'DC01'); for (let i = 0; i < 4; i++) h.ntlm(t0 + 5 * DAY + 2 * HOUR + i * 60, 'WIN-NEVERSEEN', 'Administrator');
  },
  // thedfirreport.com, January 29, 2024: one admin account, three hours, no scanning of accounts and no failures
  'Trigona, 3 hours': (h, C, t0) => {
    const b = C.box; h.ntlm(t0, 'WIN-OUTSIDE', C.admin); h.go(t0 + 20 * MIN, b, C.admin, 'FILE01', true); h.go(t0 + 40 * MIN, b, C.admin, 'FILE02', true);
    h.ntlm(t0 + 85 * MIN, 'WIN-OUTSIDE2', C.admin); for (const [i, s] of ['FILE01', 'FILE03', 'BACKUP01'].entries()) h.go(t0 + 95 * MIN + i * 9 * MIN, b, C.admin, s, true); h.ntlm(t0 + 150 * MIN, '6CU-OUTSIDE', C.admin);
  },
  // thedfirreport.com, August 26, 2024: roasting, one workstation, a stolen hash, then a week and a half of remote desktop
  'BlackSuit, 15 days cut to 9': (h, C, t0) => {
    const b = C.box; h.asrep(t0 + 6 * HOUR, b, 'mfp-scan'); h.roast(t0 + 6 * HOUR + 2 * MIN, b, C.victim.user, 6); h.go(t0 + 6 * HOUR + 10 * MIN, b, C.victim.user, C.second.name);
    for (const [i, s] of ['DC01', 'APP01', 'SQL01'].entries()) h.go(t0 + 7 * HOUR + i * 20 * MIN, C.second, C.admin, s); for (const [i, s] of ['FILE01', 'BACKUP01'].entries()) h.go(t0 + DAY + i * HOUR, C.second, C.admin, s, true); h.go(t0 + DAY + 3 * HOUR, 'DC01', C.admin, 'FILE01', true);
    for (const [i, s] of ['FILE01', 'APP01', 'SQL01', 'MAIL01', 'WEB01', 'HR01'].entries()) h.go(t0 + 8 * DAY + i * 14 * MIN, 'DC01', C.admin, s, true);
  },
  // CISA and FBI, AA24-109A as updated November 13, 2025: a VPN account, roasting, a new admin, out in about two hours
  'Akira, 2 hours': (h, C, t0) => {
    const v = '10.99.200.17'; h.go(t0, v, C.victim.user, 'FILE01'); h.roast(t0 + 25 * MIN, v, C.victim.user, 4); h.go(t0 + 55 * MIN, v, 'svc_report', 'SQL02', true); h.go(t0 + 70 * MIN, v, 'svc_report', 'DC01', true);
    for (const [i, s] of ['FILE01', 'FILE02', 'BACKUP01'].entries()) h.go(t0 + 90 * MIN + i * 10 * MIN, v, 'itadm', s, true);
  },
  // protect.airbus.com, Devman 2.0: an admin account from the VPN, an application server, a look-alike service account
  'Devman, 5 days': (h, C, t0) => {
    const v = '10.99.200.44'; h.go(t0, v, C.admin, 'APP02', true); h.go(t0 + 41 * MIN, 'APP02', C.admin, 'FILE01', true); h.go(t0 + 60 * MIN, 'APP02', C.admin, 'DC01', true); h.go(t0 + 3 * HOUR, 'APP02', C.admin, 'DC02', true);
    h.go(t0 + 52 * HOUR, 'DC01', 'fortibackup', 'BACKUP01'); SERVERS.concat(C.people.slice(0, 30).map((p) => p.home)).forEach((s, i) => h.go(t0 + 71 * HOUR + i * 40, 'APP02', 'fortibackup', s)); for (const [i, s] of ['FILE02', 'SQL01', 'MAIL01', 'ERP01'].entries()) h.go(t0 + 93 * HOUR + i * 20 * MIN, 'APP02', C.admin, s, true);
  },
  // ---- the five below were read and written down only after the rules were final (0.2.0-rc.4), and nothing was changed because of them
  // thedfirreport.com, Cobalt Strike and a pair of SOCKS lead to LockBit: one raised user account, then Administrator at the end
  'LockBit, 11 days cut to 8': (h, C, t0) => {
    const b = C.box, u = C.victim.user; h.go(t0 + 45 * MIN, b, u, 'DC01'); h.go(t0 + HOUR, b, u, 'FILE01'); h.go(t0 + 70 * MIN, b, u, 'FILE01', true); h.go(t0 + 2 * HOUR, b, u, 'BACKUP01'); h.go(t0 + 2.5 * HOUR, b, u, 'BACKUP01', true); h.go(t0 + 3 * HOUR, 'FILE01', u, 'DC02');
    h.go(t0 + 21 * HOUR, 'BACKUP01', u, 'DC01'); SERVERS.forEach((s, i) => h.go(t0 + 8 * DAY + i * 5 * MIN, b, 'Administrator', s));
  },
  // thedfirreport.com, Nitrogen drops Sliver and ends with BlackCat: a local admin (not in these logs), then a stolen hash
  'BlackCat, 6 days': (h, C, t0) => {
    h.ntlm(t0 + 6 * HOUR, 'APP01', C.admin); for (const [i, s] of ['APP02', 'BACKUP01', 'FILE01'].entries()) h.go(t0 + 6.5 * HOUR + i * 40 * MIN, 'APP01', C.admin, s); h.go(t0 + 6 * DAY, 'APP02', C.admin, 'BACKUP01');
    h.go(t0 + 7 * DAY, 'APP01', C.admin, 'DC01'); SERVERS.slice(0, 8).forEach((s, i) => h.go(t0 + 7 * DAY + HOUR + i * 3 * MIN, 'APP01', C.admin, s));
  },
  // thedfirreport.com, RansomHub: a slow spray at an open remote desktop, then controllers two hours after getting in
  'RansomHub, 6 days': (h, C, t0) => {
    const b = C.box, six = C.people.slice(30, 36).map((p) => p.user); for (let i = 0; i < 60; i++) h.ntlm(t0 - 4 * HOUR + i * 4 * MIN, 'WIN-SPRAYER', six[i % 6], i >= 54); h.ntlm(t0, 'DESKTOP-FAR', six[2]);
    for (const [i, s] of ['DC01', 'DC02', 'FILE01', 'APP01', 'SQL01'].entries()) h.go(t0 + 2 * HOUR + i * 25 * MIN, b, C.admin, s, true); for (const [i, s] of ['ERP01', 'HR01', 'FILE02'].entries()) h.go(t0 + 6 * HOUR + i * 20 * MIN, 'DC01', C.admin, s, true);
    for (const [i, s] of ['BACKUP01', 'FILE03'].entries()) h.go(t0 + DAY + i * HOUR, b, C.admin, s, true); for (const [i, s] of ['DC01', 'APP02', 'SQL02'].entries()) h.go(t0 + 4 * DAY + i * 30 * MIN, 'BACKUP01', C.admin, s, true); SERVERS.forEach((s, i) => h.go(t0 + 5 * DAY + HOUR + i * 20, 'APP02', C.admin, s));
  },
  // thedfirreport.com, BumbleBee and AdaptixC2, ending in Akira: two new admins, a tunnel with "kali" at the other end
  'BumbleBee to Akira, 5 days': (h, C, t0) => {
    const b = C.box; for (const [i, s] of ['APP01', 'APP02'].entries()) h.go(t0 + DAY + i * 20 * MIN, b, C.victim.user, s, true); h.go(t0 + DAY + 2 * HOUR, b, 'backup_EA', 'DC01', true); for (const [i, s] of ['SQL01', 'WEB01'].entries()) h.go(t0 + DAY + 2.5 * HOUR + i * 10 * MIN, b, 'backup_EA', s, true);
    h.ntlm(t0 + 2 * DAY, 'WORK', 'backup_EA'); h.ntlm(t0 + 2 * DAY + 5 * MIN, 'kali', 'backup_EA'); for (const [i, s] of ['FILE01', 'BACKUP01'].entries()) h.go(t0 + 2 * DAY + 2 * HOUR + i * 15 * MIN, 'DC01', 'Administrator', s, true); h.go(t0 + 4 * DAY, 'APP01', 'backup_EA', 'DC02', true);
  },
  // thedfirreport.com, Sodinokibi (REvil): in and out in four and a half hours
  'REvil, 4.5 hours': (h, C, t0) => {
    const b = C.box; h.go(t0 + 2 * HOUR, b, C.victim.user, 'MAIL01'); for (const [i, s] of ['APP01', 'SQL01', 'WEB01', 'DC01'].entries()) h.go(t0 + 2.2 * HOUR + i * 10 * MIN, b, C.admin, s); for (const [i, s] of ['FILE01', 'SQL01', 'MAIL01'].entries()) h.go(t0 + 3 * HOUR + i * 8 * MIN, 'DC01', C.admin, s, true);
    for (const [i, s] of ['FILE01', 'FILE02', 'FILE03'].entries()) h.go(t0 + 3.5 * HOUR + i * 5 * MIN, b, C.admin, s); SERVERS.concat(C.people.slice(0, 40).map((p) => p.home)).forEach((s, i) => h.go(t0 + 4 * HOUR + i * 20, 'DC01', C.admin, s));
  },
  // not from a report: the quietest one there is
  'One sign-in every other day, in working hours': (h, C, t0) => { for (let i = 0; i < 4; i++) h.go(t0 + i * 2 * DAY + C.rnd() * 3 * HOUR, C.box, C.victim.user, C.usual); },
};

const got = Object.fromEntries(Object.keys(R).map((k) => [k, []])); let ordinary = 0, logs = 0;
for (const [r, name] of Object.keys(R).entries()) for (let k = 0; k < each; k++) {
  const C = company(500 + r * 50 + k, DAYS, START), able = C.people.filter((p) => p.ip[7] && new Set(p.ip.filter(Boolean)).size === 1), who = able.splice(Math.floor(C.rnd() * able.length), 1)[0], other = able.splice(Math.floor(C.rnd() * able.length), 1)[0], third = C.pick(able);
  C.victim = who; C.box = { ip: other.ip[7], name: other.home }; C.second = { ip: third.ip[7], name: third.home }; C.admin = C.pick(['adm-ocampo', 'adm-dahl', 'adm-westby', 'adm-finch', 'adm-quist']); C.usual = 'FILE01';
  const h = hands(C), t0 = START + 7 * DAY + (9 + 9 * C.rnd()) * HOUR; R[name](h, C, t0);
  C.out.sort((a, b) => a.t - b.t); const f = new Blob([toCSV(C.out)]); f.name = 'x.csv';
  const { log: L } = await Readers.open([f]), J = Rules.judge(L, {}), convs = [], theirs = new Set(), low = (x) => String(x).toLowerCase(), nameOf = new Map([[C.box.ip, C.box.name], [C.second.ip, C.second.name]]);
  for (let c = 0; c < J.score.length; c++) { const src = L.places[L.convSrc[c]], user = L.accounts[L.convUser[c]], svc = L.places[L.convSvc[c]]; convs.push({ i: c, src, user, svc, key: String(c), first: L.t[L.rows[L.start[c]]] });
    const u = low(user.split('\\').pop()), s = low(nameOf.get(src) || src), v = low(svc); if (h.mine.has([s, u, v].join('|')) || h.mine.has([low(src), u, v].join('|')) || (/^ntlm/.test(v) && h.mine.has([s, u, 'ntlm'].join('|')))) theirs.add(c); }
  const leads = Story.leads(convs, J).filter((l) => l.score >= Rules.MEDIUM), good = leads.filter((l) => l.convs.some((c) => theirs.has(c.i)));
  let first = Infinity; for (const l of good) for (const c of l.convs) if (theirs.has(c.i) && J.score[c.i] >= 40) for (const g of J.tags[c.i]) for (const at of g.at) if (at >= t0 - 60) first = Math.min(first, at - t0);
  const hot = Array.from(theirs).filter((c) => J.score[c] >= 40), why = {}; for (const l of good) { const id = l.f >= 0 ? J.findings[l.f].rule : J.tags[l.top.i].map((g) => g.id).join(' + '); why[id] = (why[id] || 0) + 1; }
  got[name].push({ found: good.length > 0, place: leads.findIndex((l) => good.includes(l)) + 1, first: first / HOUR, hot: hot.length, all: theirs.size, why }); ordinary += leads.length - good.length; logs++;
}
const mid = (l) => l.sort((a, b) => a - b)[Math.floor(l.length / 2)];
console.log('| Break-in | Found | First sign of a lead, hours in | Of its paths, at 40 or more | What gave it away |\n|---|---|---|---|---|');
for (const [name, l] of Object.entries(got)) { const y = l.filter((x) => x.found), why = {}; for (const x of l) for (const k of Object.keys(x.why)) why[k] = (why[k] || 0) + 1; console.log('| ' + [name, y.length + ' of ' + l.length, y.length ? mid(y.map((x) => x.first)).toFixed(1) : '', Math.round(100 * l.reduce((a, x) => a + x.hot, 0) / l.reduce((a, x) => a + x.all, 0)) + '%', Object.entries(why).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, n]) => k + ' (' + n + ')').join(', ')].join(' | ') + ' |'); }
console.log('\nOrdinary leads beside them: ' + ordinary + ' in ' + logs + ' companies of 200 people, ' + DAYS + ' days each');
