// A made-up Windows domain, several days of it: about 200 people, service accounts, admins, backups, a vulnerability
// scanner, monitoring and a printer, all doing what they usually do, with an optional intrusion hidden in the last two
// days. Every name, address and SID here is invented. The same seed always gives the same events.
//   domain({ seed, users, days, start, attack, guids }) -> { events: [{ id, t, host, rec, f }], planted: [...] }
const FIRST = 'ada ben cleo dina egon fay gus hana ivo jude kira leif mona nils orla piet quin rosa sven tara umar vera wim xena yara zeno'.split(' ');
const LAST = 'abbing brandt corvin dahl eckhart fenwick grove halloran iversen jansky kessler lindqvist mercer novak ocampo pruitt quist rosario sandoval thorne ulrich varga westby yarrow zeller ashdown birch calder dorsey elmore finch'.split(' ');
export const DNS = 'tallow.example', NB = 'TALLOWFINCH', SID = 'S-1-5-21-1180699209-877415012-3182924384';
const HOUR = 3600, DAY = 86400, ZERO = '{00000000-0000-0000-0000-000000000000}';
const AES = 'AES256-CTS-HMAC-SHA1-96 AES128-CTS-HMAC-SHA1-96 RC4-HMAC-NT RC4-HMAC-NT-EXP RC4-HMAC-OLD-EXP';

export function domain(opt) {
  const o = { seed: 7, users: 200, days: 9, start: Date.UTC(2026, 10, 30) / 1000, attack: true, guids: 'needed', ...opt };
  o.users = Math.max(60, o.users);
  let a = o.seed >>> 0;
  const rnd = () => { a = (a + 0x6D2B79F5) >>> 0; let x = Math.imul(a ^ (a >>> 15), 1 | a); x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x; return ((x ^ (x >>> 14)) >>> 0) / 4294967296; };
  const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1)), pick = (l) => l[Math.floor(rnd() * l.length)], chance = (p) => rnd() < p;
  const gauss = (m, s) => m + s * Math.sqrt(-2 * Math.log(1 - rnd())) * Math.cos(2 * Math.PI * rnd());
  const some = (l, n) => { const c = l.slice(), out = []; while (out.length < n && c.length) out.push(c.splice(Math.floor(rnd() * c.length), 1)[0]); return out; };
  const hex = (n) => { let s = ''; while (s.length < n) s += Math.floor(rnd() * 65536).toString(16).padStart(4, '0'); return s.slice(0, n); };
  const newGuid = () => { const h = hex(32); return '{' + h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20) + '}'; };

  // ---- who and what
  const servers = ['DC01', 'DC02', 'FILE01', 'FILE02', 'FILE03', 'SQL01', 'SQL02', 'SQL03', 'APP01', 'APP02', 'APP03', 'APP04', 'APP05', 'WEB01', 'WEB02', 'MAIL01', 'PRINT01', 'BACKUP01', 'MON01', 'SCAN01', 'JUMP01', 'TS01', 'HR01', 'ERP01', 'ERP02', 'CRM01', 'WIKI01', 'BUILD01', 'BUILD02', 'LIC01', 'DEV01', 'DEV02', 'CAD01', 'VOIP01', 'SCCM01', 'ARCH01']
    .map((name, i) => ({ name, ip: '10.20.1.' + (10 + i), dc: i < 2 ? i : i % 2 }));
  const S = Object.fromEntries(servers.map((s) => [s.name, s]));
  const logged = new Set(['DC01', 'DC02', 'FILE01', 'JUMP01']);        // whose logs were collected
  const rids = new Map();
  const rid = (n) => { const k = n.toLowerCase(); if (!rids.has(k)) rids.set(k, 1100 + rids.size); return SID + '-' + rids.get(k); };
  const services = ['svc_sql01', 'svc_sql02', 'svc_sql03', 'svc_web', 'svc_erp', 'svc_crm', 'svc_wiki', 'svc_report', 'svc_build', 'svc_hr', 'svc_mail', 'svc_cad', 'svc_print', 'svc_arch'];
  const rc4Only = 'svc_legacy';                                        // an old one with no AES keys: RC4 is normal for it
  const depts = [
    { files: ['FILE01'], svcs: ['svc_erp', 'svc_sql01', 'svc_wiki'], apps: ['ERP01', 'APP01'] }, { files: ['FILE01', 'FILE02'], svcs: ['svc_crm', 'svc_sql02', 'svc_web'], apps: ['CRM01', 'APP02'] },
    { files: ['FILE02'], svcs: ['svc_hr', 'svc_wiki'], apps: ['HR01'] }, { files: ['FILE03'], svcs: ['svc_cad', 'svc_build', 'svc_wiki'], apps: ['CAD01', 'DEV01', 'BUILD01'] },
    { files: ['FILE01', 'FILE03'], svcs: ['svc_web', 'svc_report', rc4Only], apps: ['APP04', 'APP05'] },
  ];
  const people = [], taken = new Set();
  for (let i = 0; people.length < o.users; i++) {
    const f = FIRST[i % FIRST.length], l = LAST[(i * 7 + Math.floor(i / LAST.length)) % LAST.length];
    let n = f[0] + l; if (taken.has(n)) n = f.slice(0, 2) + l; if (taken.has(n)) n = f + '.' + l; if (taken.has(n)) n = f + '.' + l + (2 + Math.floor(i / 800));
    if (taken.has(n)) continue;
    taken.add(n);
    const k = people.length, ws = 'WS-' + String(101 + k).padStart(3, '0'), laptop = chance(0.3);
    people.push({ name: n, ws: { name: ws, dc: k % 2, laptop, ip: '10.20.' + (16 + (k >> 8)) + '.' + (k & 255 || 254) }, dept: depts[k % depts.length], arrive: gauss(8.6, 0.6), ts: k % 8 === 3, starts: k === o.users - 1 ? 5 : 0, ntlm: k % 40 === 9 });
  }
  const admins = ['adm-ocampo', 'adm-dahl', 'adm-varga', 'adm-westby', 'adm-finch', 'adm-quist'].map((n, i) => ({ name: n, ws: people[10 + i * 5].ws, home: some(['FILE01', 'FILE02', 'SQL01', 'APP01', 'WEB01', 'MAIL01', 'ERP01', 'SCCM01', 'JUMP01', 'PRINT01'], 5) }));
  if (!admins[0].home.includes('FILE01')) admins[0].home[0] = 'FILE01';

  // ---- what each log records
  const events = [];
  let lid = 0x3e8000;
  const lids = () => '0x' + (lid += int(7, 90)).toString(16);
  const at6 = (ip) => '::ffff:' + ip;
  const push = (id, t, host, f) => { if (t < o.start + o.days * DAY) events.push({ id, t: Math.round(t * 1000) / 1000, host: host + '.' + DNS, f }); };
  const dcOf = (m) => 'DC0' + ((chance(0.93) ? m.dc : 1 - m.dc) + 1);
  const port = () => String(int(49200, 65500));
  function tgt(user, m, t, x) {
    x = x || {};
    const st = x.status || 0, enc = st ? '0xffffffff' : x.rc4 ? '0x17' : '0x12';
    push(4768, t, x.dc || dcOf(m), { TargetUserName: user, TargetDomainName: x.realm || (user.endsWith('$') ? DNS.toUpperCase() : NB), TargetSid: st === 6 ? 'S-1-0-0' : rid(user), ServiceName: st ? 'krbtgt/' + NB : 'krbtgt', ServiceSid: st ? 'S-1-0-0' : SID + '-502',
      TicketOptions: x.options || '0x40810010', Status: '0x' + st.toString(16), TicketEncryptionType: enc, PreAuthType: x.pre !== undefined ? x.pre : st ? '-' : '2', IpAddress: at6(m.ip), IpPort: port(), ClientAdvertizedEncryptionTypes: x.etypes || AES, SessionKeyEncryptionType: enc });
  }
  const badPassword = (user, m, t, code) => push(4771, t, dcOf(m), { TargetUserName: user, TargetSid: rid(user), ServiceName: 'krbtgt/' + NB, TicketOptions: '0x40810010', Status: '0x' + (code || 0x18).toString(16), PreAuthType: '2', IpAddress: at6(m.ip), IpPort: port() });
  // a service ticket, and what the server logs when it's used
  function ask(user, m, service, t, x) {
    x = x || {};
    const machine = !!S[service] || /^WS-/.test(service), g = o.guids === 'all' || (machine && logged.has(service)) ? newGuid() : ZERO;
    const enc = x.enc || (service === rc4Only ? '0x17' : '0x12');
    push(4769, t, x.dc || dcOf(m), { TargetUserName: user + '@' + DNS.toUpperCase(), TargetDomainName: DNS.toUpperCase(), ServiceName: machine ? service + '$' : service, ServiceSid: rid(service), TicketOptions: x.options || '0x40810000', TicketEncryptionType: enc, IpAddress: at6(m.ip), IpPort: port(), Status: '0x0', LogonGuid: g, TransmittedServices: x.via || '-', ClientAdvertizedEncryptionTypes: x.etypes || AES, SessionKeyEncryptionType: x.etypes ? enc : '0x12' });
    if (machine && logged.has(service) && !service.startsWith('DC') && !x.unused) { const k = x.uses || int(1, 3); for (let i = 0; i < k; i++) logon(user, m, service, t + 0.02 + (i ? rnd() * 2.5 * HOUR : rnd() * 0.05), { guid: g, admin: x.admin, type: x.type }); }
  }
  function logon(user, m, server, t, x) {
    const id = lids(), ntlm = !!x.ntlm;
    push(4624, t, server, { SubjectUserSid: 'S-1-0-0', SubjectUserName: '-', SubjectDomainName: '-', SubjectLogonId: '0x0', TargetUserSid: rid(user), TargetUserName: user, TargetDomainName: ntlm ? NB : DNS.toUpperCase(), TargetLogonId: id, LogonType: String(x.type || 3), LogonProcessName: ntlm ? 'NtLmSsp ' : 'Kerberos', AuthenticationPackageName: ntlm ? 'NTLM' : 'Kerberos', WorkstationName: ntlm ? m.name || '-' : '-', LogonGuid: x.guid || ZERO, TransmittedServices: '-', LmPackageName: ntlm ? 'NTLM V2' : '-', KeyLength: ntlm ? '128' : '0', ProcessName: '-', IpAddress: m.ip, IpPort: port(), ElevatedToken: x.admin ? '%%1842' : '%%1843' });
    if (x.admin) push(4672, t + 0.001, server, { SubjectUserSid: rid(user), SubjectUserName: user, SubjectDomainName: NB, SubjectLogonId: id, PrivilegeList: 'SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeRestorePrivilege\r\n\t\t\tSeTakeOwnershipPrivilege\r\n\t\t\tSeDebugPrivilege\r\n\t\t\tSeImpersonatePrivilege' });
  }
  function ntlm(user, m, server, t, x) {
    x = x || {};
    push(4776, t, dcOf(m), { PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0', TargetUserName: user, Workstation: m.name || x.ws || 'UNKNOWN', Status: x.status || '0x0' });
    if (server && logged.has(server) && !x.status) logon(user, m, server, t + 0.03, { ntlm: true, admin: x.admin });
  }

  // ---- the ordinary days
  const weekday = (d) => { const w = new Date((o.start + d * DAY) * 1000).getUTCDay(); return w > 0 && w < 6; };
  const jitter = (s) => rnd() * s;
  for (let d = 0; d < o.days; d++) {
    const T0 = o.start + d * DAY, work = weekday(d);
    // machines renew themselves around the clock; laptops get a new address most days
    const boxes = servers.concat(people.filter((p) => d >= p.starts).map((p) => p.ws));
    for (const m of boxes) {
      if (m.laptop && (d === 0 || chance(0.7))) { do m.ip = '10.20.' + (o.users > 400 ? int(64, 95) : 40) + '.' + int(2, 250); while (boxes.some((x) => x !== m && x.ip === m.ip)); }
      const on = S[m.name] ? int(0, 3) * HOUR : 7.5 * HOUR + jitter(HOUR);
      if (!S[m.name] && !work && !chance(0.12)) continue;
      for (let t = T0 + on + jitter(900); t < T0 + (S[m.name] ? DAY : 18.5 * HOUR); t += 9.2 * HOUR + jitter(1500)) {
        tgt(m.name + '$', m, t); ask(m.name + '$', m, m.name, t + 0.3); ask(m.name + '$', m, 'DC0' + (m.dc + 1), t + 0.5);
        if (chance(0.5)) ask(m.name + '$', m, 'DC0' + (2 - m.dc), t + 2);
        if (chance(0.3)) ask(m.name + '$', m, 'SCCM01', t + 40 + jitter(300));
      }
    }
    for (const p of people) {
      if (d < p.starts || (!work && !chance(0.04))) continue;
      const m = p.ws, came = T0 + (work ? p.arrive : 11) * HOUR + gauss(0, 900), left = came + (work ? 8.7 : 1.5) * HOUR + gauss(0, 1500);
      if (chance(0.05)) { const k = int(1, 3); for (let i = 0; i < k; i++) badPassword(p.name, m, came - 40 + i * 9); }
      const session = (t, full) => {
        tgt(p.name, m, t); ask(p.name, m, 'DC0' + (m.dc + 1), t + 0.4);
        for (const f of p.dept.files) if (full || chance(0.4)) ask(p.name, m, f, t + 2 + jitter(20));
        if (full) { ask(p.name, m, 'MAIL01', t + 20 + jitter(200)); if (chance(0.5)) ask(p.name, m, 'PRINT01', t + jitter(4 * HOUR)); }
        for (const x of p.dept.svcs) if (chance(full ? 0.75 : 0.25)) ask(p.name, m, x, t + 60 + jitter(3 * HOUR));
        for (const x of p.dept.apps) if (chance(full ? 0.6 : 0.2)) ask(p.name, m, x, t + 60 + jitter(3 * HOUR));
      };
      session(came, true);
      if (work && chance(0.75)) session(came + 4.3 * HOUR + gauss(0, 1200), false);
      if (p.ntlm) for (let i = 0; i < 3; i++) ntlm(p.name, m, null, came + jitter(left - came));         // an app that never learned Kerberos
      if (p.ts && work && chance(0.7)) { const t = came + jitter(5 * HOUR); if (chance(0.06)) badPassword(p.name, S.TS01, t - 12); tgt(p.name, S.TS01, t); ask(p.name, S.TS01, 'DC02', t + 0.5); ask(p.name, S.TS01, p.dept.files[0], t + 3); ask(p.name, S.TS01, 'ERP02', t + 30); }
      // real life: something new now and then
      if (chance(0.02)) ask(p.name, m, pick(['FILE02', 'FILE03', 'WEB02', 'ARCH01', 'DEV02', 'svc_arch', 'svc_print']), came + jitter(left - came));
      if (work && chance(0.006)) { const q = pick(people).ws, t = came + jitter(left - came); tgt(p.name, q, t); ask(p.name, q, p.dept.files[0], t + 3); }
      if (chance(0.006)) ntlm(p.name, m, chance(0.5) ? 'FILE01' : null, came + jitter(left - came));       // typed an address instead of a name
    }
    for (const x of admins) {
      if (!work) continue;
      const t = T0 + 9 * HOUR + jitter(1.5 * HOUR);
      tgt(x.name, x.ws, t); ask(x.name, x.ws, 'DC0' + (x.ws.dc + 1), t + 0.5, { admin: true });
      for (const s of x.home) if (chance(0.85)) ask(x.name, x.ws, s, t + 30 + jitter(6 * HOUR), { admin: true, type: s === 'JUMP01' ? 10 : 3 });
      if (chance(0.5)) { const u = t + jitter(5 * HOUR); tgt(x.name, S.JUMP01, u); for (const s of some(x.home, 2)) ask(x.name, S.JUMP01, s, u + 5 + jitter(600), { admin: true }); }
      for (const p of some(people, int(0, 2))) ask(x.name, x.ws, p.ws.name, t + jitter(6 * HOUR), { admin: true });   // helping someone with their machine
    }
    // patch evening: one admin works through the servers. It should stand out a little, and not more
    if (d === 4) { const t = T0 + 19 * HOUR; tgt('adm-varga', S.JUMP01, t); some(servers.filter((s) => !s.name.startsWith('DC')).map((s) => s.name), 24).forEach((s, i) => ask('adm-varga', S.JUMP01, s, t + 60 + i * 120 + jitter(60), { admin: true })); }
    // the machinery with names of its own
    { const t = T0 + 22 * HOUR + jitter(300), m = S.BACKUP01; tgt('svc_backup', m, t); servers.filter((s) => s.name !== 'BACKUP01').forEach((s, i) => ask('svc_backup', m, s.name, t + 20 + i * 140 + jitter(40), { admin: true, uses: 1 })); }
    { const t = T0 + 1 * HOUR + jitter(300), m = S.SCAN01; tgt('svc_scan', m, t); servers.forEach((s, i) => ask('svc_scan', m, s.name, t + 5 + i * 22 + jitter(9), { admin: true, uses: 2 })); }
    for (const h of [3, 12.5, 21.9]) { const t = T0 + h * HOUR + jitter(200), m = S.MON01; tgt('svc_mon', m, t); servers.forEach((s, i) => ask('svc_mon', m, s.name, t + 2 + i * 1.5, { uses: 1 })); services.slice(0, 9).forEach((s, i) => ask('svc_mon', m, s, t + 80 + i * 2)); }
    for (const [who, from, what] of [['svc_report', 'APP03', ['svc_sql02', 'FILE01']], ['svc_erp', 'ERP01', ['svc_sql01', 'FILE01']], ['svc_web', 'WEB01', ['svc_sql02']], ['svc_build', 'BUILD01', ['FILE03', 'svc_arch']], ['svc_hr', 'HR01', ['svc_sql03']], ['svc_crm', 'CRM01', ['svc_sql02']]])
      for (let t = T0 + jitter(HOUR); t < T0 + DAY; t += 9.5 * HOUR + jitter(600)) { tgt(who, S[from], t); for (const w of what) ask(who, S[from], w, t + 1 + jitter(60)); }
    for (let t = T0 + 8 * HOUR + jitter(600); t < T0 + 18 * HOUR; t += HOUR) if (work && chance(0.8)) ask('WEB02$', S.WEB02, 'svc_sql03', t, { via: 'http/web02.' + DNS });
    if (work) for (const h of [8, 12, 15]) tgt('mfp-scan', { ip: '10.20.5.50', dc: 0 }, T0 + h * HOUR + jitter(900), { pre: '0' });   // a printer from before pre-authentication was cool
    if (d === 2) for (let i = 0; i < 26; i++) badPassword(people[31].name, S.MAIL01, T0 + 8 * HOUR + i * 420 + jitter(60), 0x18);     // changed the password, forgot the phone
  }

  // ---- the intrusion
  const planted = [];
  if (o.attack) {
    const D = o.start + (o.days - 2) * DAY, box = { ip: '10.20.41.77', dc: 0 }, tool = { etypes: 'RC4-HMAC-NT AES256-CTS-HMAC-SHA1-96', options: '0x40800010' };
    let t = D + 14 * HOUR + 300;
    const wrong = some(FIRST.flatMap((f) => LAST.map((l) => f + l[0])), 64);
    for (const w of wrong) tgt(w, box, t += 1.5 + jitter(3), { status: 6, dc: 'DC01', options: '0x40800010' });
    planted.push({ what: 'user-enum', from: box.ip, accounts: wrong.length });
    const hit = people.find((p) => /brandt/.test(p.name)) || people[1];
    t = D + 14.35 * HOUR;
    const sprayed = some(people.filter((p) => p !== hit).map((p) => p.name), 47);
    sprayed.splice(33, 0, null);
    for (const w of sprayed) { t += 2 + jitter(4); if (w === null) tgt(hit.name, box, t, { ...tool, dc: 'DC01' }); else push(4771, t, 'DC01', { TargetUserName: w, TargetSid: rid(w), ServiceName: 'krbtgt/' + NB, TicketOptions: '0x40800010', Status: '0x18', PreAuthType: '2', IpAddress: at6(box.ip), IpPort: port() }); }
    planted.push({ what: 'spray', from: box.ip, accounts: 47, hit: hit.name });
    tgt('kiosk-lobby', box, D + 14.6 * HOUR, { pre: '0', rc4: true, etypes: 'RC4-HMAC-NT', options: '0x50800000', dc: 'DC01' });
    planted.push({ what: 'asrep-roast', from: box.ip, account: 'kiosk-lobby' });
    t = D + 22 * HOUR + 41 * 60;
    tgt(hit.name, box, t, { ...tool, dc: 'DC01' });
    services.concat(rc4Only).forEach((s, i) => ask(hit.name, box, s, t += 1.2 + jitter(3), { ...tool, dc: 'DC01', enc: [1, 4, 7, 9, 12].includes(i) || s === rc4Only ? '0x17' : '0x12' }));
    planted.push({ what: 'kerberoast', from: box.ip, account: hit.name, services: services.length + 1 });
    const foot = people[46].ws;
    t = D + DAY + 2 * HOUR + 600;
    tgt(foot.name + '$', foot, t - 1200); tgt('svc_report', foot, t);
    const spread = some(servers.filter((s) => !/^DC|APP03/.test(s.name)).map((s) => s.name), 23); if (!spread.includes('FILE01')) spread.push('FILE01');
    for (const s of spread) ask('svc_report', foot, s, t += 12 + jitter(30), { uses: 1 });
    planted.push({ what: 'fan-out', from: foot.name, account: 'svc_report', servers: spread.length });
    t = D + DAY + 3 * HOUR + 300;
    for (const s of ['FILE01', 'DC01', 'BACKUP01', 'svc_sql01']) ask('adm-ocampo', foot, s, t += 25 + jitter(40), { admin: true, options: '0x40810000' });
    planted.push({ what: 'no-tgt', from: foot.name, account: 'adm-ocampo' });
    ntlm('adm-ocampo', foot, 'FILE01', t + 900, { admin: true });
    planted.push({ what: 'ntlm-switch', from: foot.name, account: 'adm-ocampo', to: 'FILE01' });
  }
  events.sort((x, y) => x.t - y.t);
  const rec = {};
  for (const e of events) e.rec = rec[e.host] = (rec[e.host] || 1000000 + e.host.charCodeAt(3) * 7919) + 1;
  return { events, planted };
}

// ---- the same events as the exports people have
export const COLUMNS = ['TimeCreated', 'EventID', 'Computer', 'EventRecordID', 'TargetUserName', 'TargetDomainName', 'TargetSid', 'TargetUserSid', 'ServiceName', 'ServiceSid', 'TicketOptions', 'Status', 'SubStatus', 'TicketEncryptionType', 'SessionKeyEncryptionType', 'ClientAdvertizedEncryptionTypes', 'PreAuthType', 'IpAddress', 'IpPort', 'LogonGuid', 'TransmittedServices', 'Workstation', 'WorkstationName', 'LogonType', 'AuthenticationPackageName', 'TargetLogonId', 'SubjectUserName', 'SubjectLogonId', 'TargetServerName', 'ProcessName'];
const iso = (t) => new Date(Math.round(t * 1000)).toISOString();
const cell = (v) => (v === undefined ? '' : /[",\r\n]/.test(v) ? '"' + String(v).replace(/"/g, '""') + '"' : v);
export const toCSV = (events) => COLUMNS.join(',') + '\n' + events.map((e) => COLUMNS.map((c) => cell(c === 'TimeCreated' ? iso(e.t) : c === 'EventID' ? e.id : c === 'Computer' ? e.host : c === 'EventRecordID' ? e.rec : e.f[c])).join(',')).join('\n') + '\n';
const xe = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
export const toXML = (e) => "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>" + e.id + '</EventID><Version>2</Version><Level>0</Level><Task>14337</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime=\'' + iso(e.t) + "'/><EventRecordID>" + e.rec + "</EventRecordID><Correlation/><Execution ProcessID='700' ThreadID='4100'/><Channel>Security</Channel><Computer>" + e.host + '</Computer><Security/></System><EventData>' + Object.entries(e.f).map(([k, v]) => "<Data Name='" + k + "'>" + xe(v) + '</Data>').join('') + '</EventData></Event>';
export const toJSON = (e) => JSON.stringify({ Event: { System: { EventID: e.id, TimeCreated: { '#attributes': { SystemTime: iso(e.t) } }, EventRecordID: e.rec, Channel: 'Security', Computer: e.host }, EventData: e.f } });
