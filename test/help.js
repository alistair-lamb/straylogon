// What the tests share: the page's own scripts, and a short way to write events.
const path = require('node:path');
exports.load = () => import('../tools/node.mjs');
exports.data = (f) => path.join(__dirname, 'data', f);
const T0 = Date.UTC(2026, 10, 2, 8) / 1000;
exports.T0 = T0; exports.HOUR = 3600; exports.DAY = 86400;
const DC = 'dc01.corp.example.local', SID = 'S-1-5-21-1-2-3-';
exports.DC = DC; exports.SID = SID;
// events: [id, seconds from the start, fields, host]
exports.build = (Collect, events) => { const c = Collect.create(); let rec = 1; for (const [id, t, f, host, x] of events) c.add(id, T0 + t, { host: host || DC, rec: rec++, f, ...x }); return c.finish(); };
exports.tgt = (user, ip, t, x) => [4768, t, { TargetUserName: user, TargetDomainName: 'CORP', TargetSid: SID + '1104', ServiceName: 'krbtgt', ServiceSid: SID + '502', Status: '0x0', TicketEncryptionType: '0x12', PreAuthType: '2', IpAddress: '::ffff:' + ip, ...x }];
exports.ticket = (user, ip, service, t, x) => [4769, t, { TargetUserName: user + '@CORP.EXAMPLE.LOCAL', TargetDomainName: 'CORP.EXAMPLE.LOCAL', ServiceName: service, Status: '0x0', TicketEncryptionType: '0x12', IpAddress: '::ffff:' + ip, LogonGuid: '{00000000-0000-0000-0000-000000000000}', TransmittedServices: '-', ...x }];
exports.logon = (user, ip, host, t, x) => [4624, t, { TargetUserName: user, TargetDomainName: 'CORP', LogonType: 3, AuthenticationPackageName: 'Kerberos', WorkstationName: '-', IpAddress: ip, LogonGuid: '{00000000-0000-0000-0000-000000000000}', TargetLogonId: '0x' + (1000 + Math.round(t)).toString(16), ...x }, host.toLowerCase() + '.corp.example.local'];
exports.badPassword = (user, ip, t, x) => [4771, t, { TargetUserName: user, ServiceName: 'krbtgt/CORP', Status: '0x18', PreAuthType: '2', IpAddress: '::ffff:' + ip, ...x }];
// the paths of a log as "source > account > service", with how many rows still count on each
exports.paths = (L) => { const o = {}; for (let c = 0; c < L.convSrc.length; c++) { let n = 0; for (let q = L.start[c]; q < L.start[c + 1]; q++) if (!(L.flags[L.rows[q]] & 32)) n++; o[L.places[L.convSrc[c]] + ' > ' + L.accounts[L.convUser[c]] + ' > ' + L.places[L.convSvc[c]]] = n; } return o; };
exports.tagsOf = (L, J, like) => { const s = new Set(); for (let c = 0; c < L.convSrc.length; c++) { const k = L.places[L.convSrc[c]] + ' > ' + L.accounts[L.convUser[c]] + ' > ' + L.places[L.convSvc[c]]; if (!like || k.includes(like)) for (const g of J.tags[c]) s.add(g.id); } return Array.from(s).sort(); };
